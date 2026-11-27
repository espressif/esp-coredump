#
# SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
#
# SPDX-License-Identifier: Apache-2.0
#
"""
Rule (RISC-V): say where the CPU was when the interrupt watchdog fired.
IDF masks interrupts by raising the interrupt threshold, not by clearing
mstatus.MIE, and the core dump does not save the threshold. So without a
hardware trace this rule does not say if interrupts were masked.

A trace that ends in this crash shows the call that masked them. That is the first call
to xPortSetInterruptMaskFromISR(), which portDISABLE_INTERRUPTS() and critical sections
use, after the last call to vPortClearInterruptMaskFromISR(), when the trace loses
nothing after it. A nested critical section calls the mask function again but unmasks
only at its last exit, so the later calls only kept interrupts masked. A tail call
counts as a call.

Rule (RISC-V): name the loop the CPU ran in, without an interrupt, up to the watchdog
interrupt, as the trace shows it. A loop that jumps to itself sends no trace, so the
trace can not count its passes. The watchdog rule names that loop from the code.
"""

from __future__ import annotations

from .. import riscv
from ..report import TRACE_CALL, TRACE_GAP, TRACE_RETURN, TRACE_TAIL_CALL, TraceCore, TraceEntry, trace_steps
from .base import Rule, address_text, frame_place, get_fact, place_text, source_text
from .trace import anchored_core

IWDT_CAUSES = {cause: cpu for cpu, cause in enumerate(riscv.INTERRUPT_WDT_CAUSES)}
# The FreeRTOS port functions that mask interrupts and unmask them again
MASK_FUNCTION = 'xPortSetInterruptMaskFromISR'
UNMASK_FUNCTION = 'vPortClearInterruptMaskFromISR'


class InterruptWatchdogRule(Rule):
    id = 'interrupt-watchdog.v1'
    architectures = ('riscv',)

    def run(self, report):
        mcause = get_fact(report, 'fact:mcause')
        # after a software panic the saved mcause does not describe the crash
        if report.crash.kind == 'software_panic' or mcause is None or mcause.value not in IWDT_CAUSES:
            return []
        cpu = IWDT_CAUSES[mcause.value]
        pc = get_fact(report, 'fact:pc')
        if pc is None:
            return [self.not_enough_data(f'Interrupts on CPU{cpu} did not run for too long, but the PC is not available.', [mcause.id])]

        core = get_fact(report, 'fact:core')
        if core is None or core.value != cpu:
            # the saved registers are from another CPU, so they do not show where CPU{cpu} was
            return [
                self.not_enough_data(
                    f'Interrupts on CPU{cpu} did not run for too long, but the saved registers are not from CPU{cpu}.',
                    [f.id for f in (mcause, core) if f is not None],
                )
            ]
        evidence = [mcause.id, pc.id, core.id]
        frame = report.crashed_frame()
        where = frame_place(frame)
        if where:
            evidence.append(frame.id)
        else:
            where = f'0x{pc.value:08x}'
        summary = f'Interrupts on CPU{cpu} did not run for too long, so the watchdog was not fed. CPU{cpu} was running {where}.'

        traced = anchored_core(report)
        masked = _masking_call(traced) if traced is not None else None
        if traced is not None and masked is not None:
            evidence += [traced.id, masked[0].id]
        insn = get_fact(report, 'fact:pc-instruction')
        if insn is not None and riscv.is_self_jump(insn.value):
            evidence.append(insn.id)
            text = f'{summary} The instruction there jumps to itself, so the code is an endless empty loop. '
            if masked is None:
                text += (
                    'Check the path into it for interrupts left masked, for example by portDISABLE_INTERRUPTS(). '
                    'The core dump does not show how long the loop ran or what masked interrupts.'
                )
            else:
                call, direct = masked
                text += _masked_text(call)
                if direct:
                    text += ' After that call returned, the core went into the loop with no other call or trap, and the watchdog interrupt was taken there.'
            return [self.confirmed(text, evidence, value='endless_loop')]
        if masked is not None:
            text = f'{summary} {_masked_text(masked[0])} So the code since that call ran too long with interrupts masked.'
            return [self.found(text, evidence, value='long_masked_code')]
        return [
            self.found(
                f'{summary} Common causes are code that runs too long with interrupts masked, a long critical section '
                'or a long ISR. The core dump does not save the interrupt mask, so it can not show which one.',
                evidence,
                value='long_masked_code',
            )
        ]


class TraceLoopRule(Rule):
    id = 'trace-loop.v1'
    architectures = ('riscv',)

    def run(self, report):
        mcause = get_fact(report, 'fact:mcause')
        if report.crash.kind == 'software_panic' or mcause is None or mcause.value not in IWDT_CAUSES:
            return []
        cpu = IWDT_CAUSES[mcause.value]
        traced = anchored_core(report)
        if traced is None or traced.core != cpu or traced.loop is None:
            return []
        loop = traced.loop
        # one pass is no loop yet, and a jump to itself the trace shows only once
        if loop.passes < 2 or loop.start.pc == loop.end.pc:
            return []
        start, end = loop.start, loop.end
        end_text = address_text(end) if (end.file, end.line) != (start.file, start.line) else f'0x{end.pc:08x}'
        text = (
            f'The hardware trace shows CPU{cpu} in a loop when the watchdog interrupt was taken. For the last '
            f'{loop.instructions:,} instructions before it, CPU{cpu} ran only the loop from {place_text(start)} to the '
            f'jump back at {end_text}. It went round {loop.passes:,} times and took no interrupt.'
        )
        if loop.whole:
            text += ' The loop goes back to the oldest instruction the trace shows without loss, so it ran longer than that.'
        text += ' Check why the loop does not end, or why it runs with interrupts masked.'
        return [self.confirmed(text, [mcause.id, traced.id], value='loop')]


def _masking_call(core: TraceCore) -> tuple[TraceEntry, bool] | None:
    """
    The first call that masked interrupts after the last call that unmasked them, when the
    trace loses nothing after it, and whether only its return came after it.
    """
    steps = list(trace_steps(core.history))
    at = None
    for i in range(len(steps) - 2, -1, -1):
        if steps[i].kind == TRACE_GAP or _calls(steps[i], UNMASK_FUNCTION):
            break
        if _calls(steps[i], MASK_FUNCTION):
            at = i
    if at is None:
        return None
    call, after = steps[at], steps[at + 1 : -1]
    direct = len(after) == 1 and after[0].kind == TRACE_RETURN and after[0].depth == call.depth
    return call, direct


def _calls(step: TraceEntry, function: str) -> bool:
    # vPortExitCriticalMultiCore() ends in a tail call to vPortClearInterruptMaskFromISR()
    return step.kind in (TRACE_CALL, TRACE_TAIL_CALL) and step.dest is not None and step.dest.function == function


def _masked_text(call: TraceEntry) -> str:
    site = call.site
    if site is None:
        caller = 'Code outside the traced range'
    elif site.function:
        caller = f'{site.function}()'
    else:
        caller = f'The code at 0x{site.pc:08x}'
    at = source_text(site, ' at {}')
    return (
        f'The hardware trace shows what masked interrupts. {caller} called {MASK_FUNCTION}(){at}, and no call to '
        f'{UNMASK_FUNCTION}(), which unmasks them, follows it.'
    )
