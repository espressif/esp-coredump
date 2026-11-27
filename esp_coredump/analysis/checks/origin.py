#
# SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
#
# SPDX-License-Identifier: Apache-2.0
#
"""
Rule (RISC-V): where the register the fault depends on got its value, by the hardware trace.

The register is the base of the faulting load or store, or the register a wild jump went
through. esp-riscv-trace walks the trace back from the fault to the last instruction that
wrote it, and on to the registers that value was computed from, until a constant or a load.
A loaded value is followed to the store that wrote it, when the trace shows every store in
between.

The result is 'confirmed' when the trace ends in this crash and the walk crossed nothing it
cannot prove. The trace lists the retired instructions in order, so the last writer of a
register is a fact, in whatever function it ran.

The result is 'found' when the walk crossed an interrupt, exception or ecall handler, a call
to untraced code or a decoder warning, or when the value a store wrote could not be compared
with the one loaded. The value survives these by the calling convention and the trap handler,
which the trace does not show.

It is 'not_enough_data' when the walk ends before it finds a writer of the first register, for
example because the trace starts after it, trace was lost or untraced code ran.
"""

from __future__ import annotations

from .. import origin_types
from ..report import AnalysisReport, OriginStep, TraceCore
from .base import Rule, address_text, place_text
from .trace import anchored_core

SURVIVED = 'but the trace does not show that the value survived it.'
# What each crossed event that the register survives only by convention adds to the text.
# A trap entry is not one, because the trap handler finds the register as the interrupted code left it.
CROSSED_TEXT = {
    origin_types.CROSSED_INTERRUPT: f'An interrupt handler ran between a write and its use. It returned to where it was taken, {SURVIVED}',
    origin_types.CROSSED_EXCEPTION: f'An exception handler ran between a write and its use. It returned to where it was taken, {SURVIVED}',
    origin_types.CROSSED_SYSCALL: f'An ecall handler ran between a write and its use. It returned after the ecall, {SURVIVED}',
    origin_types.CROSSED_UNTRACED_CALL: f'Untraced code was called between a write and its use. The register is one a call keeps, {SURVIVED}',
    origin_types.CROSSED_WARNING: 'The decoder warned about the trace between a write and its use.',
    origin_types.CROSSED_UNCHECKED: 'The trace records no data, and the value the store wrote could not be worked out to compare with the one loaded.',
}

# Why a walk found no writer, with {reg}, {site} and {detail} filled in. _stop words the stops that need the trace counts
STOP_TEXT = {
    origin_types.STOP_WINDOW: f'no instruction in the last {origin_types.WINDOW_EVENTS:,} trace events before the fault writes it',
    origin_types.STOP_UNTRACED: 'code outside the traced range ran after {site}, and it can have written {reg}',
    origin_types.STOP_CONTEXT_SWITCH: 'a task switch resumed this code at {site}, so {reg} holds what the task switch restored',
    origin_types.STOP_SCHEDULER: (
        'a trap handler that ran the scheduler returned to {site}, where it can have resumed another task, so {reg} can hold what that task held'
    ),
    origin_types.STOP_SYSCALL: 'the handler of the ecall at {site} returns its result in {reg}',
    origin_types.STOP_UNSUPPORTED: 'the instruction {detail} at {site} ran in between, and the registers it writes are not known',
    origin_types.STOP_UNREADABLE: 'the code at {site} ran in between, and no ELF holds it',
    origin_types.STOP_STEPS: f'the walk stops after {origin_types.MAX_STEPS} steps',
}


def origin_root(report: AnalysisReport, register: str | None = None) -> OriginStep | None:
    """The first origin step, when the trace ends in this crash and shows a writer, and it is for register if given."""
    core = anchored_core(report)
    return None if core is None else _root(core, register)


def value_path(report: AnalysisReport, value: int, register: str | None = None) -> list[OriginStep] | None:
    """
    The origin steps from the register the fault depends on down to the instruction
    that formed value, when the value reached the fault unchanged through copies and
    loads of what a store wrote, and that register is register if given. None when
    the trace does not show that.
    """
    core = anchored_core(report)
    if core is None:
        return None
    root = _root(core, register)
    if root is None:
        return None
    steps = {s.id: s for s in core.origin}
    path = [root]
    # a load has a source only when the walk followed it to the store that wrote it
    while path[-1].kind in (origin_types.COPIED, origin_types.LOADED) and path[-1].sources:
        path.append(steps[path[-1].sources[0]])
    if any(step.value != value for step in path):
        return None
    return path


def constant_origin(report: AnalysisReport, value: int) -> list[OriginStep] | None:
    """The value path down to the instruction that set value as a constant, see value_path."""
    path = value_path(report, value)
    return path if path is not None and path[-1].kind == origin_types.SET else None


def caveats(steps: list[OriginStep]) -> list[str]:
    """What the steps crossed that the trace does not prove the value survived, as sentences in order."""
    crossed: list[str] = []
    for step in steps:
        crossed.extend(c for c in step.crossed if c in CROSSED_TEXT and c not in crossed)
    return [CROSSED_TEXT[c] for c in crossed]


def _root(core: TraceCore, register: str | None) -> OriginStep | None:
    root = core.origin[0] if core.origin else None
    if root is None or root.kind == origin_types.UNKNOWN or (register is not None and root.register != register):
        return None
    return root


def _relation(step: OriginStep) -> str:
    writer = step.site.function if step.site else None
    user = step.use.function if step.use else None
    if not step.relation or not user or user == writer:
        return ''
    return f', before returning to {user}()' if step.relation == origin_types.CALLEE else f', before calling {user}()'


def _clause(report: AnalysisReport, step: OriginStep, steps: dict[str, OriginStep]) -> str:
    """One step that has a writer, like 'a4 = 0x00000000 was loaded by lw a4,0(a5) at ...'."""
    reg = step.register
    value_text = f' = 0x{step.value:08x}' if step.value is not None else ''
    if step.value_symbol:
        value_text += f', the address of {step.value_symbol},'
    at = f'{step.instruction} at {place_text(step.site)}{_relation(step)}'
    kind = step.kind
    if kind == origin_types.LOADED:
        stored = ''
        if step.store is not None:
            same = step.site is not None and step.store.function == step.site.function
            where = address_text(step.store) if same else place_text(step.store)
            stored = f', where {step.store_instruction} at {where} stored it'
        return f'{reg}{value_text} was loaded by {at} from {_memory(report, step)}{stored}'
    if kind == origin_types.SET:
        return f'{reg}{value_text} was set by {at}'
    if kind == origin_types.COPIED:
        source = steps[step.sources[0]].register if step.sources else 'another register'
        return f'{reg}{value_text} was copied from {source} by {at}'
    if kind == origin_types.COMPUTED:
        names = [steps[s].register for s in step.sources]
        return f'{reg}{value_text} was computed from {" and ".join(names)} by {at}'
    if kind == origin_types.LINKED:
        return f'{reg}{value_text} is the return address written by the call {at}'
    if kind == origin_types.READ:
        return f'{reg}{value_text} was read by {at}'
    return f'{reg}{value_text} was written by {at}'


def _memory(report: AnalysisReport, step: OriginStep) -> str:
    if step.address is None:
        return 'the stack'
    text = f'0x{step.address:08x}'
    if step.symbol:
        return f'{text} ({step.symbol})'
    area = next((a for a in report.memory_areas if a.id == step.area_id), None)
    if area is not None and area.kind == 'task_stack':
        task = next((t for t in report.tasks if t.id == area.task_id), None)
        if task is not None and task.name:
            return f"{text}, on the stack of task '{task.name}'"
        return f'{text}, on a task stack'
    return text


def _stop(step: OriginStep, core: TraceCore) -> str:
    stop = step.stop
    if stop == origin_types.STOP_TRACE_START:
        count = f'{core.instructions:,} instructions' if core.instructions is not None else 'not long'
        return f'no instruction in the trace writes it, and the trace starts {count} before the fault. A larger CONFIG_ESP_RISCV_TRACE_BUFFER_SIZE records more'
    if stop == origin_types.STOP_LOST:
        since = f', {core.without_loss:,} instructions before the fault' if core.without_loss is not None else ''
        return f'no instruction writes it after the trace was last lost ({step.detail}){since}'
    if stop is None or stop not in STOP_TEXT:
        # a step whose stop or kind value-origin.v1 has no name for, which trace.py leaves without a stop
        return 'the walk stopped for a reason this version of esp-coredump does not describe'
    return STOP_TEXT[stop].format(reg=step.register, site=place_text(step.site), detail=step.detail)


class ValueOriginRule(Rule):
    id = 'value-origin.v1'
    architectures = ('riscv',)

    def run(self, report):
        core = anchored_core(report)
        if core is None or not core.origin:
            return []
        steps = {s.id: s for s in core.origin}
        root = core.origin[0]
        evidence = [core.id]
        fault = core.fault()
        if fault is not None:
            evidence.append(fault.id)
        task = report.crashed_task()
        if task is not None:
            evidence.append(task.id)
        if root.kind == origin_types.UNKNOWN:
            return [
                self.not_enough_data(
                    f'The hardware trace does not show where {root.register} got its value, because {_stop(root, core)}.',
                    evidence + [root.id],
                    subject=root.register,
                )
            ]

        clauses = []
        sentences = []
        for step in core.origin:
            evidence.append(step.id)
            if step.area_id is not None:
                evidence.append(step.area_id)
            if step.kind == origin_types.UNKNOWN:
                sentences.append(f'It does not show where {step.register} got its value, because {_stop(step, core)}.')
            elif step.kind != origin_types.POINTER:
                clauses.append(_clause(report, step, steps))
        unproven = caveats(core.origin)
        shown = [f'{"It also shows" if n else "The hardware trace shows"} that {clause}.' for n, clause in enumerate(clauses)]
        text = ' '.join(shown + sentences + unproven)
        evidence = list(dict.fromkeys(evidence))
        result = self.found if unproven else self.confirmed
        return [result(text, evidence, subject=root.register, value=root.kind)]
