#
# SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
#
# SPDX-License-Identifier: Apache-2.0
#
"""
Short text summary of a crash report, for the terminal.
"""

from __future__ import annotations

import textwrap
from typing import Iterator

from rich.text import Text

from ..corefile.riscv import mcause_name
from ..corefile.riscv_trace import TRACE_HISTORY_STEPS
from .checks.address import AddressClassRule
from .checks.backtrace import CALLERS_END_TEXT, trace_callers, trace_frame_text
from .checks.breakpoint import BreakpointKindRule
from .checks.category import CrashCategoryRule
from .checks.trace import TraceCaptureRule, anchored_core
from .report import (
    CHECK_CONFIRMED,
    CHECK_FOUND,
    CHECK_NOT_ENOUGH_DATA,
    DISASM_ROW_RE,
    NOT_AVAILABLE,
    STACK_OK,
    TRACE_CALL,
    TRACE_CONTEXT_SWITCH,
    TRACE_ECALL,
    TRACE_FAULT,
    TRACE_GAP_UNTRACED,
    TRACE_INTERRUPT,
    TRACE_LOOP,
    TRACE_RETURN,
    TRACE_START,
    TRACE_TAIL_CALL,
    TRACE_TRAP_RETURN,
    AnalysisReport,
    CheckResult,
    CodePlace,
    Frame,
    TraceBranch,
    TraceEntry,
    TraceFrame,
    no_source,
    source_problem,
)
from .sections import app_section_at

# Deeper trace steps are drawn at this depth, so that runaway recursion stays readable
MAX_TRACE_DEPTH = 16

WIDTH = 100
INDENT = ' ' * 14
# Frames shown for the crashed task, and source lines around the crash line
MAX_SUMMARY_FRAMES = 5
SOURCE_CONTEXT = 2
# IDF functions between the code that called abort() or assert() and the crash PC
PANIC_PATH_FUNCTIONS = ('panic_abort', 'esp_system_abort', 'abort', '__assert_func')

# Terminal styles for the confidence levels. A warning code gets WARNING_STYLE.
LABEL_STYLES = {CHECK_CONFIRMED: 'green', CHECK_FOUND: 'yellow', CHECK_NOT_ENOUGH_DATA: 'dim'}
WARNING_STYLE = 'yellow'
HEADLINE_STYLE = 'bold red'
HEADING_STYLE = 'magenta'
FAULT_ROW_STYLE = 'yellow'
CRASH_SITE_STYLE = 'cyan'


def label(value: str | None) -> str:
    """Make a stored value readable, for example sp_outside_bounds -> sp outside bounds."""
    return '' if value is None else value.replace('_', ' ')


def _labeled(label_text: str, style: str, text: str) -> Text:
    # pad to the indent, and keep one space when the label fills it by itself
    head = '  ' + label_text.ljust(len(INDENT) - 3) + ' '
    line = Text(textwrap.fill(text, width=WIDTH, initial_indent=head, subsequent_indent=INDENT))
    line.stylize(style, 2, 2 + len(label_text))
    return line


def frame_text(frame: Frame) -> str:
    text = f'{frame.function}()' if frame.function else f'0x{frame.pc:08x}'
    if frame.file:
        text += f' at {frame.file}' + (f':{frame.line}' if frame.line else '')
    return text


def _site_text(report: AnalysisReport, frame: Frame) -> str:
    """The crash site. A PC in data, such as a buffer called through a pointer, is named by the variable there."""
    section = app_section_at(report, frame.pc) if frame.function else None
    if section is not None and section.kind != 'code':
        return f'{frame.function} (data, {section.name})'
    return frame_text(frame)


def source_lines(frame: Frame, elf_path: str | None = None) -> list[Text]:
    """
    Lines around the frame line, read from the local source file. When the file
    cannot be used, one line says why, so that a missing file is not mistaken for
    a frame that has no source at all. Silent when the output asked for no source.
    """
    if not frame.line or no_source():
        return []
    problem = source_problem(frame.source_path, elf_path)
    if problem is not None:
        # only worth saying when the debug info named a file in the first place
        return [Text(f'  source not shown because {frame.file} {problem}')] if frame.file else []
    path = frame.source_path
    try:
        with open(str(path), encoding='utf-8', errors='replace') as f:
            text = f.read().splitlines()
    except OSError:
        return []
    if frame.line > len(text):
        return []
    first = max(1, frame.line - SOURCE_CONTEXT)
    last = min(len(text), frame.line + SOURCE_CONTEXT)
    width = len(str(last))
    lines = []
    for n in range(first, last + 1):
        line = Text(f'  {">" if n == frame.line else " "} {n:>{width}} | {text[n - 1].rstrip()}')
        if n == frame.line:
            line.stylize(FAULT_ROW_STYLE, 2)
        lines.append(line)
    return lines


def restates_headline(check: CheckResult, traced: bool = False) -> bool:
    """
    Results the terminal does not need, they stay in the JSON report.
    The category is shown in the headline, unless it was guessed from a frame.
    A PC in the app code is the normal case. With traced, the trace section shows
    that the core dump holds a trace from this ELF.
    """
    if check.rule == CrashCategoryRule.id and check.result != CHECK_NOT_ENOUGH_DATA:
        # the headline carries the category, but not the reason it is missing
        return not any(i.startswith('frame:') for i in check.evidence_ids)
    if check.rule == TraceCaptureRule.id:
        return traced and check.result == CHECK_CONFIRMED
    return check.rule == AddressClassRule.id and check.value == 'elf_code'


def _function(place: CodePlace | None) -> str:
    if place is None:
        return 'untraced code'
    if place.function:
        return f'{place.function}()'
    return f'{place.data} (data)' if place.data else f'0x{place.pc:08x}'


def _callee(step: TraceEntry) -> str:
    """The function a call goes to. A call into untraced code names it from the code of the call."""
    if step.dest is None and step.untraced_dest is not None:
        return f'{_function(step.untraced_dest)} (untraced)'
    return _function(step.dest)


def _source(word: str, place: CodePlace | None) -> str:
    if place is None or not place.file:
        return ''
    return f' {word} {place.file}' + (f':{place.line}' if place.line else '')


def _trace_frame_text(frame: TraceFrame) -> str:
    return trace_frame_text(frame, f'{_function(frame.site)}{_source("at", frame.site)}')


def _step_text(step: TraceEntry) -> str:
    """One step of the trace outline. A call names its call site, every other step where execution went on."""
    kind, site, dest = step.kind, step.site, step.dest
    detail = f' ({step.detail})' if step.detail else ''
    if kind == TRACE_CALL:
        return f'-> {_callee(step)}{_source("from", site)}'
    if kind == TRACE_TAIL_CALL:
        return f'~> {_function(dest)}{_source("from", site)}'
    if kind == TRACE_RETURN:
        return f'<- {_function(dest)}{_source("at", dest)}{detail}'
    if kind == TRACE_FAULT:
        if step.interrupt:
            name = f'interrupt {step.cause}'
        else:
            name = (mcause_name(step.cause) if step.cause is not None else None) or 'exception'
        return f'!! {name} in {_function(site)}{_source("at", site)}'
    if kind == TRACE_INTERRUPT:
        return f'-> interrupt {step.cause} in {_function(site)}{_source("at", site)}'
    if kind == TRACE_ECALL:
        return f'-> ecall in {_function(site)}{_source("at", site)}'
    if kind == TRACE_TRAP_RETURN:
        return f'<- {_function(dest)}{_source("at", dest)}, trap return{detail}'
    if kind == TRACE_CONTEXT_SWITCH:
        return f'~> task switch to {_function(dest)}{_source("at", dest)}{detail}'
    if kind == TRACE_START:
        return f'start in {_function(dest)}{_source("at", dest)}'
    if step.detail == TRACE_GAP_UNTRACED:
        return '-- code outside the traced range ran'
    # a gap detail is the reason code of the decoder
    return f'-- trace lost here{detail.replace("_", " ")}'


def _branches_text(branches: list[TraceBranch], fault: CodePlace | None) -> str:
    """The branches of the function the fault is in, as in 'branches in f(): line 64 taken, line 70 not taken'."""
    parts = []
    for b in branches:
        site = b.site
        if site.file and site.line:
            where = f'line {site.line}' if fault is not None and site.file == fault.file else f'{site.file}:{site.line}'
        else:
            where = f'0x{site.pc:08x}'
        parts.append(f'{where} {"taken" if b.taken else "not taken"}')
    noun = 'branch' if len(branches) == 1 else 'branches'
    return f'{noun} in {_function(fault)}: {", ".join(parts)}'


def _trace_rows(steps: list[TraceEntry]) -> Iterator[tuple[int, str]]:
    """(depth, text) for each line of the outline. A call that returns before anything else happens is one line."""
    i = 0
    while i < len(steps):
        step = steps[i]
        after = steps[i + 1] if i + 1 < len(steps) else None
        if step.kind == TRACE_LOOP:
            yield step.depth, f'{step.count} times:'
            yield from ((depth + 1, text) for depth, text in _trace_rows(step.body))
        elif step.kind == TRACE_CALL and after is not None and after.kind == TRACE_RETURN and after.depth == step.depth and not after.detail:
            yield step.depth, f'-> {_callee(step)}{_source("from", step.site)}, returned'
            i += 1
        else:
            yield step.depth, _step_text(step)
        i += 1


def trace_lines(report: AnalysisReport, steps: int = TRACE_HISTORY_STEPS) -> list[Text]:
    """The last steps of the crashed core's hardware trace, when it ends in this crash."""
    core = anchored_core(report)
    if core is None or steps <= 0 or not core.history:
        return []
    shown = core.history[-steps:]
    earlier = (core.omitted or 0) + len(core.history) - len(shown)
    lines = [
        Text(
            f'Execution before the crash (hardware trace, core {core.core}, {core.without_loss or 0:,} instructions without loss):',
            style=HEADING_STYLE,
        )
    ]
    if earlier:
        lines.append(Text(f'  ... {earlier:,} earlier steps'))
    rows = list(_trace_rows(shown))
    fault = core.fault()
    if core.branches and fault is not None and shown[-1] is fault:
        rows.insert(-1, (fault.depth, _branches_text(core.branches, fault.site)))
    lowest = min(depth for depth, _ in rows)
    for depth, text in rows:
        indent = '  ' + '  ' * min(depth - lowest, MAX_TRACE_DEPTH)
        line = Text(indent + text)
        if text.startswith('!! '):
            line.stylize(FAULT_ROW_STYLE, len(indent))
        lines.append(line)
    assert report.trace is not None
    for other in report.trace.cores:
        if not other.crashed and other.end is not None:
            lines.append(
                Text(f'  the trace of core {other.core} ends in {_function(other.end)}{_source("at", other.end)}, not aligned in time with core {core.core}')
            )
    return lines


def summary_text(report: AnalysisReport, elf_path: str | None = None, trace_history: int = TRACE_HISTORY_STEPS) -> Text:
    """
    The crash headline, where it happened, the source and disassembly around it, the
    last steps of the hardware trace, the findings and the warnings, with terminal
    styles. elf_path is used to skip changed source files. trace_history is how many
    trace steps to show, and 0 shows none.
    """
    crash = report.crash
    category = next((c.value for c in report.checks if c.rule == CrashCategoryRule.id), None)
    # a breakpoint can be a watchpoint, say which one when a rule found out
    category = next((c.value for c in report.checks if c.rule == BreakpointKindRule.id and c.value), category)
    reason = crash.reason or label(NOT_AVAILABLE)
    lines = [Text(), Text(f'Crash: {reason}' + (f' ({label(category)})' if category else ''), style=HEADLINE_STYLE)]

    task = report.crashed_task()
    task_text = f"task '{task.name}' ({task.id})" if task and task.name else (task.id if task else f'task {label(NOT_AVAILABLE)}')
    where = [
        f'core {crash.core}' if crash.core is not None else f'core {label(NOT_AVAILABLE)}',
        task_text,
        f'PC {crash.pc:#010x}' if crash.pc is not None else f'PC {label(NOT_AVAILABLE)}',
    ]
    if crash.bad_address is not None:
        where.append(f'bad address {crash.bad_address:#010x}')
    lines.append(Text('  ' + ', '.join(where)))
    if task is not None and task.stack.status != NOT_AVAILABLE:
        stack = task.stack
        stack_line = f'  stack {label(stack.status)}'
        if stack.status == STACK_OK and stack.start is not None and stack.end is not None and stack.sp is not None:
            stack_line += f' (SP uses {stack.end - stack.sp} of {stack.end - stack.start} bytes)'
        lines.append(Text(stack_line))
    if report.elf.match != 'match':
        lines.append(Text(f'  ELF match: {label(report.elf.match)}'))
    if task is not None and task.frames:
        traced = trace_callers(report)
        # the backtrace frames the trace does not show are left to the trace-backtrace finding
        frames = task.frames if traced is None or traced.wrong is None else task.frames[: traced.agreed + 1]
        trace_frames = traced.frames if traced is not None else []
        # the crash site is the first frame outside the IDF panic path, if it has a source line
        site = next((i for i, f in enumerate(frames) if f.function not in PANIC_PATH_FUNCTIONS), None)
        trace_site = None
        if site is None:
            # the backtrace ends in the panic path, and the trace shows the code that called into it
            outside = (i for i, t in enumerate(trace_frames) if t.kind == TRACE_CALL and t.site and t.site.line and t.site.function not in PANIC_PATH_FUNCTIONS)
            trace_site = next(outside, None)
        # only the crash site is styled, so the one line to read stands out from the callers
        if trace_site is not None:
            called = trace_frames[trace_site - 1].site if trace_site else None
            name = called.function if called is not None else frames[-1].function
            lines.append(Text.assemble(f'  {name}() was called from ', (_trace_frame_text(trace_frames[trace_site]), CRASH_SITE_STYLE)))
            callers, trace_frames = [], trace_frames[trace_site + 1 :]
        else:
            if site is None or not (frames[site].file and frames[site].line):
                site = 0
            lead = f'  {frames[site - 1].function}() was called from ' if site else '  in '
            lines.append(Text.assemble(lead, (_site_text(report, frames[site]), CRASH_SITE_STYLE)))
            lines.extend(source_lines(frames[site], elf_path))
            callers = frames[site + 1 :]
        if callers:
            lines.append(Text('Called from:', style=HEADING_STYLE))
            lines.extend(Text(f'  {frame_text(fr)}') for fr in callers[: MAX_SUMMARY_FRAMES - 1])
            if len(callers) >= MAX_SUMMARY_FRAMES:
                lines.append(Text(f'  ... {len(callers) - MAX_SUMMARY_FRAMES + 1} more'))
        if traced is not None and trace_frames:
            lines.append(Text('Called from, as the hardware trace shows:', style=HEADING_STYLE))
            lines.extend(Text(f'  {_trace_frame_text(fr)}') for fr in trace_frames[:MAX_SUMMARY_FRAMES])
            if len(trace_frames) > MAX_SUMMARY_FRAMES:
                lines.append(Text(f'  ... {len(trace_frames) - MAX_SUMMARY_FRAMES} more'))
            lines.append(Text(f'  ... {CALLERS_END_TEXT[traced.end]}'))

    disassembly = report.disassembly
    if disassembly is not None:
        title = f' ({disassembly.title})' if disassembly.title else ''
        lines.append(Text(f'Disassembly around 0x{disassembly.address:08x}{title}:', style=HEADING_STYLE))
        for row in disassembly.text.splitlines():
            line = Text(f'  {row}')
            match = DISASM_ROW_RE.match(row)
            # the row the window was built around
            if match and int(match.group(2), 16) == disassembly.address:
                line.stylize(FAULT_ROW_STYLE, 2 + match.start(2))
            lines.append(line)

    trace = trace_lines(report, trace_history)
    lines.extend(trace)

    lines.append(Text('Findings:', style=HEADING_STYLE))
    # confirmed first, so the strongest conclusion leads
    findings = sorted((c for c in report.checks if not restates_headline(c, bool(trace))), key=lambda c: c.result != CHECK_CONFIRMED)
    if findings:
        lines.extend(_labeled(f'[{label(c.result)}]', LABEL_STYLES.get(c.result, ''), c.summary) for c in findings)
    else:
        lines.append(Text('  none'))

    if report.warnings:
        lines.append(Text('Warnings:', style=HEADING_STYLE))
        lines.extend(_labeled(f'[{label(w.code)}]', WARNING_STYLE, w.message) for w in report.warnings)
    else:
        lines.append(Text.assemble(('Warnings:', HEADING_STYLE), ' none'))
    return Text('\n').join(lines)
