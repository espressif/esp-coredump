#
# SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
#
# SPDX-License-Identifier: Apache-2.0
#
"""
Rules (RISC-V): what hardware trace the core dump holds, and whether it ends in this crash.

The trace is evidence only when the exception it ends at is the one the exception
frame saved, with the same mcause, mepc and mtval. A trace that ends anywhere else
may stop at an earlier exception that was handled, so nothing it shows is used.
When a cache error is active, ESP-IDF saves an instruction access fault, an illegal
instruction or a load access fault with the cache error mcause. The trace keeps the
original one, which then counts as the same. Some chips take a bus error some
instructions after the load or store that caused it, so the trace and the frame can
differ in mepc. The trace is then evidence when it shows that access, at the address
mtval holds.

When ESP-IDF saved mcause from the interrupt that ran the panic handler, such as the
interrupt watchdog, the trace ends at that interrupt instead. It is the same interrupt,
taken at the saved mepc. With the CLIC, ESP-IDF saves the interrupt number less the 16 local
interrupts.
"""

from __future__ import annotations

from typing import Iterable

from ...corefile.riscv import mcause_name
from ...corefile.riscv_trace import TRACE_CHIPS
from ..report import (
    ANCHOR_MATCH,
    ANCHOR_MISMATCH,
    ANCHOR_NO_FAULT,
    TRACE_BAD_NOTE,
    TRACE_CALL,
    TRACE_DECODED,
    TRACE_ELF_MISMATCH,
    TRACE_FAILED,
    TRACE_NO_DECODER,
    TRACE_NO_NOTE,
    TRACE_RETURN,
    TRACE_TAIL_CALL,
    AnalysisReport,
    TraceCore,
    TraceEntry,
    Warn,
    trace_steps,
)
from ..riscv import CLIC_CHIPS, CLIC_LOCAL_INTERRUPTS, IDF_CAUSE_NAMES, IDF_CPU1_FLAG, STORE_CAUSES, panic_interrupt
from .base import Rule, get_fact, join_and, place_text

# Steps that jump, and so can be the jump to a bad address
JUMP_KINDS = (TRACE_CALL, TRACE_RETURN, TRACE_TAIL_CALL)


def anchored_core(report: AnalysisReport) -> TraceCore | None:
    """The decoded trace of the crashed core, when it ends in this crash."""
    trace = report.trace
    if trace is None or trace.status != TRACE_DECODED:
        return None
    core = trace.crashed_core()
    return core if core is not None and core.anchor == ANCHOR_MATCH else None


def fault_jump(core: TraceCore) -> TraceEntry | None:
    """
    The call, return or jump that went to the address the CPU faulted on, which is the
    last step before the fault, with no instruction retired in between.
    """
    fault = core.fault()
    steps = list(trace_steps(core.history))
    if fault is None or fault.interrupt or fault.site is None or len(steps) < 2:
        return None
    jump = steps[-2]
    if jump.kind not in JUMP_KINDS or jump.instructions or jump.dest is None or jump.dest.pc != fault.site.pc:
        return None
    return jump


def _cores_text(cores: Iterable[int]) -> str:
    numbers = [str(n) for n in cores]
    return ('core ' if len(numbers) == 1 else 'cores ') + join_and(numbers)


def _warning_id(report: AnalysisReport, code: str) -> list[str]:
    return [w.id for w in report.warnings if w.code == code][:1]


class TraceCaptureRule(Rule):
    id = 'trace-capture.v1'
    architectures = ('riscv',)

    def run(self, report):
        trace = report.trace
        # None in a report built without the collector
        if trace is None:
            return []
        if trace.status == TRACE_NO_NOTE:
            if report.target.chip not in TRACE_CHIPS:
                return []
            return [
                self.not_enough_data(
                    'The core dump holds no hardware trace. With CONFIG_ESP_RISCV_TRACE_ENABLE, the core dump saves '
                    'the instructions each core ran before the crash, and this report shows them.',
                    subject='note',
                )
            ]
        if trace.status == TRACE_BAD_NOTE:
            return [self.not_enough_data('The trace note in the core dump can not be read.', _warning_id(report, Warn.TRACE_BAD_NOTE), 'note')]
        if trace.status == TRACE_NO_DECODER:
            return [
                self.not_enough_data(
                    'The hardware trace in the core dump is not read, because esp-riscv-trace is not installed. It needs Python 3.11 or newer.',
                    subject='decoder',
                )
            ]
        if trace.status == TRACE_FAILED and not trace.cores:
            # esp-riscv-trace failed before it read the core records, such as a version older than esp-coredump needs
            return [self.not_enough_data('esp-riscv-trace could not read the trace note in the core dump.', _warning_id(report, Warn.TRACE_FAILED), 'decoder')]
        traced = [c for c in trace.cores if c.buffer]
        evidence = [c.id for c in traced]
        if trace.status == TRACE_ELF_MISMATCH:
            return [
                self.not_enough_data(
                    'The hardware trace in the core dump was recorded by another application ELF, so it is not used.',
                    evidence + _warning_id(report, Warn.TRACE_ELF_MISMATCH),
                    'elf',
                )
            ]
        if not traced:
            return [self.not_enough_data('The trace note in the core dump holds no trace buffer.', [c.id for c in trace.cores], 'note')]
        held = f'The core dump holds the hardware trace of {_cores_text(c.core for c in traced)}'
        if trace.elf_match == 'match':
            return [self.confirmed(f'{held}, recorded by this application ELF (SHA-256 match).', evidence, 'elf', 'trace_matches_elf')]
        return [
            self.found(
                f'{held}. Its note does not record the ELF SHA-256, so it is not checked that this ELF recorded it.',
                evidence,
                'elf',
                'trace_not_checked',
            )
        ]


class TraceAnchorRule(Rule):
    id = 'trace-anchor.v1'
    architectures = ('riscv',)

    def run(self, report):
        trace = report.trace
        if trace is None or trace.status in (TRACE_NO_NOTE, TRACE_BAD_NOTE, TRACE_NO_DECODER, TRACE_ELF_MISMATCH):
            return []
        if not any(c.buffer for c in trace.cores):
            return []
        if trace.status == TRACE_FAILED:
            return [self.not_enough_data('The hardware trace could not be decoded.', _warning_id(report, Warn.TRACE_FAILED), 'decoder')]
        core = trace.crashed_core()
        if core is None:
            return [
                self.not_enough_data(
                    'The core dump does not say which core crashed, so the hardware trace can not be matched to the crash.',
                    [c.id for c in trace.cores],
                    'core',
                )
            ]
        subject = f'core{core.core}'
        if not core.buffer:
            return [self.not_enough_data(f'The core dump holds no hardware trace of core {core.core}, which crashed.', [core.id], subject)]
        panic = panic_interrupt(report.crash.mcause, report.target.chip)
        if core.anchor == ANCHOR_NO_FAULT:
            shows = 'no exception' if panic is None else f'no exception and not interrupt {panic}, which ran the panic handler'
            return [
                self.not_enough_data(
                    f'The hardware trace of core {core.core} shows {shows}, so it can not be tied to this crash and is not used.',
                    [core.id],
                    subject,
                )
            ]
        fault = core.fault()
        if fault is None:
            # esp-riscv-trace gave no trace of the core, though the note has its buffer
            return [self.not_enough_data(f'The hardware trace of core {core.core} could not be decoded, so it is not used.', [core.id], subject)]
        evidence = [core.id, fault.id]
        evidence.extend(f.id for f in (get_fact(report, 'fact:mcause'), get_fact(report, 'fact:pc')) if f is not None)
        task = report.crashed_task()
        if task is not None:
            evidence.append(task.id)
        if core.anchor == ANCHOR_MISMATCH:
            saved = _saved_exception(report)
            epc = fault.site.pc if fault.site else None
            if fault.interrupt:
                traced = f'interrupt {fault.cause} at {_register("mepc", epc)}'
            else:
                traced = _exception(fault.cause, epc, fault.tval)
            return [
                self.not_enough_data(
                    f'The hardware trace of core {core.core} ends in another {"trap" if fault.interrupt else "exception"} than '
                    f'the one the core dump saved. The trace has {traced}, and the exception frame has {saved}. The trace is not used.',
                    evidence,
                    subject,
                )
            ]
        if fault.interrupt:
            return [self.confirmed(_interrupt_text(report, core, fault), evidence, subject, 'trace_ends_in_crash')]
        replaced = fault.cause != report.crash.mcause
        fields = [name for name, same in (('mcause', not replaced), ('mepc', core.access is None), ('mtval', fault.tval is not None)) if same]
        checked = join_and(fields)
        if fault.tval is None:
            checked += ' (the trace does not record mtval)'
        text = f'The hardware trace of core {core.core} ends in this crash. Its exception has the same {checked} as the saved exception frame.'
        if replaced and fault.cause is not None:
            text += f' Its mcause is {fault.cause} ({mcause_name(fault.cause)}), which ESP-IDF saves as a cache error.'
        if core.access is not None and fault.tval is not None:
            text += _late(core, fault, report.crash.pc)
        return [self.confirmed(text, evidence, subject, 'trace_ends_in_crash')]


def _late(core: TraceCore, fault: TraceEntry, mepc: int | None) -> str:
    """The load or store of a bus error the CPU took after it."""
    # the collector sets core.access only when the trace shows where the fault was taken and the exception frame has mepc
    assert core.access is not None and fault.tval is not None and fault.site is not None and mepc is not None
    store = fault.cause in STORE_CAUSES
    text = (
        f' The CPU took this bus error some instructions after the {"store" if store else "load"} that caused it. The trace '
        f'shows {core.access_instruction} at {place_text(core.access)} {"storing to" if store else "loading from"} '
        f'0x{fault.tval:08x}, the address in mtval.'
    )
    if mepc == core.access.pc:
        return text + ' ESP-IDF saved its address as mepc.'
    return text + f' The trace shows the exception at 0x{fault.site.pc:08x}, and the exception frame has mepc 0x{mepc:08x}.'


def _saved_exception(report: AnalysisReport) -> str:
    task = report.crashed_task()
    mtval = task.registers.get('mtval') if task is not None else None
    return _exception(report.crash.mcause, report.crash.pc, mtval)


def _exception(cause: int | None, epc: int | None, tval: int | None) -> str:
    return ', '.join(_register(n, v) for n, v in (('mcause', cause), ('mepc', epc), ('mtval', tval)))


def _interrupt_text(report: AnalysisReport, core: TraceCore, fault: TraceEntry) -> str:
    """The trace ends at the interrupt ESP-IDF saved mcause from."""
    mcause = report.crash.mcause
    assert mcause is not None
    text = (
        f'The hardware trace of core {core.core} ends in this crash. It ends at interrupt {fault.cause}, taken at the '
        f'mepc the exception frame saved. ESP-IDF saved it as mcause {mcause} ({IDF_CAUSE_NAMES[mcause]})'
    )
    how = []
    if report.target.chip in CLIC_CHIPS:
        how.append(f'subtracts the {CLIC_LOCAL_INTERRUPTS} local interrupts of the CLIC from the interrupt number')
    if mcause & IDF_CPU1_FLAG:
        how.append('sets bit 12 when CPU1 did not feed the watchdog')
    return text + (f'. It {" and ".join(how)}.' if how else '.')


def _register(name: str, value: int | None) -> str:
    return f'{name} {"unknown" if value is None else f"0x{value:08x}"}'
