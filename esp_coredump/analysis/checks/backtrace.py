#
# SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
#
# SPDX-License-Identifier: Apache-2.0
#
"""
Rule (RISC-V): the callers the hardware trace shows against the backtrace GDB read from the stack.

The call stack the trace shows at the fault is checked against the backtrace GDB
read from the stack. The trace continues a backtrace that ends early, and names
the frame where a backtrace goes on with frames the trace does not show.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..report import TRACE_ECALL, TRACE_INTERRUPT, AnalysisReport, Frame, Task, TraceCore, TraceFrame, Warn
from ..sections import code_section
from .base import Rule, join_and, place_name
from .trace import anchored_core

# TraceCallers.end values, saying why the trace shows no older frame
CALLERS_NOT_TRACED = 'not_traced'  # the trace starts, loses trace or switches tasks below the oldest frame
CALLERS_UNTRACED = 'untraced'  # code outside the traced range made the oldest call
CALLERS_SCHEDULER = 'scheduler'  # a trap handler that ran the scheduler resumed the older frames, which can be another task's
# Why the trace shows no older frame, as the finding and the summary say it
CALLERS_END_TEXT = {
    CALLERS_NOT_TRACED: 'older callers are not in the trace',
    CALLERS_UNTRACED: 'code outside the traced range made the oldest call',
    CALLERS_SCHEDULER: 'older frames can belong to another task, as a trap handler below them ran the scheduler',
}

# Callers a finding names, the summary lists them all
MAX_LISTED_CALLERS = 3


@dataclass
class TraceCallers:
    """The callers the hardware trace shows past the backtrace frames it agrees with."""

    core: TraceCore
    task: Task
    agreed: int  # index of the last backtrace frame the trace agrees with
    frames: list[TraceFrame]  # the trace frames older than it, newest first
    wrong: int | None  # index of the backtrace frame after it, which the trace does not show, or None when the backtrace ends there
    end: str  # why the trace shows no older frame


def trace_callers(report: AnalysisReport) -> TraceCallers | None:
    """
    The callers the hardware trace shows and the backtrace from the core dump does not,
    where the backtrace ends early or goes on with frames the trace does not show. A
    backtrace frame agrees when its pc is the return address of the trace frame at the
    same depth. None when the backtrace has every frame the trace shows.
    """
    core = anchored_core(report)
    task = report.crashed_task()
    if core is None or task is None or not task.frames:
        return None
    frames: list[TraceFrame] = []
    end = CALLERS_NOT_TRACED
    for frame in core.stack:
        if frame.unsure:
            end = CALLERS_SCHEDULER
            break
        if frame.returns_to is None:
            end = CALLERS_UNTRACED
            break
        frames.append(frame)
    groups = _stack_frames(task.frames)
    agreed = 0
    while agreed < len(frames) and agreed + 1 < len(groups) and task.frames[groups[agreed + 1][0]].pc == frames[agreed].returns_to:
        agreed += 1
    if agreed == len(frames):
        return None
    wrong = groups[agreed + 1][0] if agreed + 1 < len(groups) else None
    if wrong is None and any(w.code == Warn.FRAMES_TRUNCATED and task.id in w.ids for w in report.warnings):
        # the report keeps only the first frames of a long backtrace
        return None
    return TraceCallers(core, task, groups[agreed][-1], frames[agreed:], wrong, end)


def _stack_frames(frames: list[Frame]) -> list[list[int]]:
    """The indexes of the backtrace frames by stack frame. GDB shows an inlined function as a frame with the pc of its caller."""
    groups: list[list[int]] = []
    for i, frame in enumerate(frames):
        if groups and frames[groups[-1][-1]].pc == frame.pc and frames[groups[-1][-1]].function != frame.function:
            groups[-1].append(i)
        else:
            groups.append([i])
    return groups


def trace_frame_text(frame: TraceFrame, place: str) -> str:
    """A trace frame around the text of its site, like 'f()' or 'interrupt 19 taken in f()'."""
    if frame.kind == TRACE_INTERRUPT:
        return f'interrupt {frame.cause} taken in {place}'
    if frame.kind == TRACE_ECALL:
        return f'an ecall in {place}'
    return place


def _caller_text(frame: TraceFrame) -> str:
    """A trace frame, like 'f() (main/app.c:12)' or 'interrupt 19 taken in f() (main/app.c:12)'."""
    return trace_frame_text(frame, 'untraced code' if frame.site is None else place_name(frame.site))


class TraceBacktraceRule(Rule):
    id = 'trace-backtrace.v1'
    architectures = ('riscv',)

    def run(self, report):
        callers = trace_callers(report)
        if callers is None:
            return []
        task, frames = callers.task, callers.frames
        last = task.frames[callers.agreed]
        evidence = [callers.core.id, task.id, last.id] + [f.id for f in frames]
        names = [_caller_text(f) for f in frames[:MAX_LISTED_CALLERS]]
        if len(frames) > MAX_LISTED_CALLERS:
            names.append(f'{len(frames) - MAX_LISTED_CALLERS} more')
        listed = join_and(names)
        older = '1 older caller' if len(frames) == 1 else f'{len(frames)} older callers'
        calls = 'the call' if len(frames) == 1 else 'each call'
        shown = f'The hardware trace shows {older} that had not returned at the fault, {listed}. It shows {calls}, and no return from it.'
        end = CALLERS_END_TEXT[callers.end]
        shown += f' {end[0].upper()}{end[1:]}.'
        after = f'frame {callers.agreed}, {place_name(last)}'
        if callers.wrong is None:
            return [self.confirmed(f'The backtrace from the core dump ends at {after}. {shown}', evidence, 'backtrace', 'backtrace_ends')]
        wrong = task.frames[callers.wrong]
        evidence.append(wrong.id)
        head = f'After {after}, the backtrace from the core dump goes on to frame {callers.wrong} at 0x{wrong.pc:08x}'
        if wrong.function is None and code_section(report, wrong.pc) is None and report.rom is not None:
            evidence.append('fact:rom-elf')
            text = f'{head}, which is in no executable section of the app ELF or of {report.rom.name}, so GDB read a wrong return address there. {shown}'
            return [self.confirmed(text, evidence, 'backtrace', 'backtrace_differs')]
        text = (
            f'{head}{f" in {wrong.function}()" if wrong.function else ""}, which the hardware trace does not show. {shown} '
            'A stack that code overwrote, or code without unwind information, makes GDB read a wrong return address. Code '
            'that leaves functions without returning, like longjmp or a C++ exception, leaves frames in the trace that are gone.'
        )
        return [self.found(text, evidence, 'backtrace', 'backtrace_differs')]
