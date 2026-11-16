# SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
# SPDX-License-Identifier: Apache-2.0
"""
Tests for the rules that read the hardware trace in the report, on reports built by
hand. They need no esp-riscv-trace, so they run on every Python, as the report
without a trace does.
"""

from types import SimpleNamespace

import pytest
from trace_helpers import A5, CODE, FETCH_FAULT, FOO, HANDLER, JALR_A5, MAIN, NAMES, RA, STORE_FAULT, add_trace, crash_report, jalr, origin_check, rules, traced

from esp_coredump.analysis import collect, origin_types, riscv
from esp_coredump.analysis.checks import run_checks
from esp_coredump.analysis.checks.address import AddressClassRule
from esp_coredump.analysis.checks.backtrace import TraceBacktraceRule
from esp_coredump.analysis.checks.cache_error import CacheErrorRule
from esp_coredump.analysis.checks.indirect_call import IndirectCallRule
from esp_coredump.analysis.checks.origin import ValueOriginRule
from esp_coredump.analysis.checks.riscv_target import InvalidInstructionTargetRule
from esp_coredump.analysis.checks.stack import StackOverflowRule
from esp_coredump.analysis.checks.trace import TraceAnchorRule, TraceCaptureRule
from esp_coredump.analysis.checks.watchdog import InterruptWatchdogRule, TraceLoopRule
from esp_coredump.analysis.origin_types import COMPUTED, LOADED, SET, UNKNOWN
from esp_coredump.analysis.report import (
    ANCHOR_MATCH,
    CHECK_CONFIRMED,
    CHECK_FOUND,
    CHECK_NOT_ENOUGH_DATA,
    TRACE_BAD_NOTE,
    TRACE_DECODED,
    TRACE_FAILED,
    TRACE_NO_DECODER,
    TRACE_NO_NOTE,
    CodePlace,
    ElfSectionInfo,
    Fact,
    Frame,
    OriginStep,
    StackInfo,
    TraceCore,
    TraceEntry,
    TraceFrame,
    TraceInfo,
    TraceLoop,
    Warn,
)
from esp_coredump.corefile.riscv_trace import TraceNoteError

# Without the decoder, the report holds only what the note says


def test_a_dump_without_a_trace_note_says_how_to_record_one(monkeypatch):
    """A chip with a trace encoder can record one, so the report names the option that does."""
    report = add_trace(monkeypatch, crash_report(), present=False)
    assert report.trace.status == TRACE_NO_NOTE
    assert report.warnings == []
    check = rules(report)[TraceCaptureRule.id]
    assert check.result == CHECK_NOT_ENOUGH_DATA
    assert 'CONFIG_ESP_RISCV_TRACE_ENABLE' in check.summary


def test_a_chip_without_a_trace_encoder_reports_nothing(monkeypatch):
    """esp32c3 has no trace encoder, so a core dump of it is not missing anything."""
    report = add_trace(monkeypatch, crash_report(chip='esp32c3'), present=False)
    assert report.trace.status == TRACE_NO_NOTE
    assert TraceCaptureRule.id not in rules(report)


def test_missing_decoder_is_a_finding(monkeypatch):
    """esp-riscv-trace reads the note too, so without it only the missing decoder is reported."""
    monkeypatch.setattr(collect, 'load_decoder', lambda: None)
    report = add_trace(monkeypatch, crash_report(), snapshot=AssertionError('the note was parsed'))
    assert report.trace.status == TRACE_NO_DECODER
    assert report.warnings == []
    checks = rules(report)
    assert checks[TraceCaptureRule.id].result == CHECK_NOT_ENOUGH_DATA
    assert 'esp-riscv-trace is not installed' in checks[TraceCaptureRule.id].summary
    assert TraceAnchorRule.id not in checks


# Rules and summary on a decoded trace, made up without the decoder


def place(pc):
    return CodePlace(pc, NAMES.get(pc & ~0xFFF), 'main/app.c', (pc & 0xFFF) // 4 + 1)


def anchored(history, omitted=0, end=None):
    """A decoded trace of core 0 that ends in this crash, and a tail of core 1 when end is given."""
    cores = [TraceCore('trace:0', 0, True, 'frozen', crashed=True, instructions=100, without_loss=100, anchor=ANCHOR_MATCH, omitted=omitted, history=history)]
    if end is not None:
        cores.append(TraceCore('trace:1', 1, True, 'frozen', instructions=50, end=end))
    return TraceInfo(TRACE_DECODED, 'match', 'panic', cores)


def wild_jump(call_address, jump_site):
    """A jalr a5 with a5 == 0x4, and a trace whose last jump before the fault is at jump_site, or in untraced code when it is None."""
    report = crash_report(mcause=FETCH_FAULT, pc=0x4, mtval=0x4)
    report.facts.append(Fact('fact:call-address', 'call_address', call_address, 'elf'))
    report.facts.append(Fact('fact:call-instruction', 'instruction', JALR_A5, 'elf'))
    report.crashed_task().registers['a5'] = 0x4
    history = [
        TraceEntry('trace:0:h0', 'start', 0, 2, dest=place(MAIN)),
        TraceEntry('trace:0:h1', 'call', 0, 0, site=None if jump_site is None else place(jump_site), dest=CodePlace(0x4)),
        TraceEntry('trace:0:h2', 'fault', 1, 0, site=CodePlace(0x4), dest=place(HANDLER), cause=FETCH_FAULT, tval=0x4),
    ]
    report.trace = anchored(history)
    run_checks(report, [IndirectCallRule()])
    return report.checks


IRAM = 0x40800000
DROM = 0x42000000


def cache_error(cause, pc, tval, frames, anchor=ANCHOR_MATCH, access=None):
    """A cache error whose trace ends in the exception IDF saved as one, with cause, after the load at access when given."""
    report = crash_report(mcause=riscv.MCAUSE_CACHE_ERROR, pc=pc, mtval=tval)
    report.crash.reason = 'Cache error'
    report.elf.sections += [ElfSectionInfo('.iram0.text', IRAM, 0x1000, 'code'), ElfSectionInfo('.flash.rodata', DROM, 0x1000, 'data')]
    report.crashed_task().frames = [Frame(f'frame:0:{n}', frame_pc, function, 'main/app_main.c', line) for n, (frame_pc, function, line) in enumerate(frames)]
    history = [
        TraceEntry('trace:0:h0', 'start', 0, 2, dest=place(MAIN)),
        TraceEntry('trace:0:h1', 'fault', 1, 0, site=CodePlace(pc), dest=place(HANDLER), cause=cause, tval=tval),
    ]
    report.trace = anchored(history)
    report.trace.cores[0].anchor = anchor
    if access is not None:
        report.trace.cores[0].access, report.trace.cores[0].access_instruction = access, 'lw a4,4(a5)'
    run_checks(report, [CacheErrorRule()])
    return report.checks[0]


def test_cache_error_on_a_load_of_flash_data_says_so_by_the_trace():
    """In cache_error_load_from_flash(), an IRAM function disabled the flash cache and read a const in flash."""
    check = cache_error(5, IRAM + 0x20, DROM + 0x10, [(IRAM + 0x20, 'cache_error_load_from_flash', 1150)])
    assert (check.result, check.value) == (CHECK_CONFIRMED, 'cache_error_on_flash_data')
    assert check.summary == (
        'The CPU reported a cache error at 0x40800020 in cache_error_load_from_flash() (main/app_main.c:1150). The hardware trace '
        'shows that the exception ESP-IDF reported as a cache error is a load access fault, so the failing access was a load from '
        '0x42000010 in .flash.rodata. Code in .iram0.text often runs with the flash cache off, and then every flash address is '
        'unreachable. Check that this path keeps the data it uses out of flash.'
    )


def test_indirect_call_seen_in_the_trace_is_confirmed():
    (check,) = wild_jump(MAIN + 8, MAIN + 8)
    assert (check.result, check.value) == (CHECK_CONFIRMED, 'corrupted_function_pointer')
    assert 'The hardware trace shows this jalr as the last instruction before the fault.' in check.summary
    assert {'trace:0', 'trace:0:h1'} <= set(check.evidence_ids)


def test_indirect_call_from_untraced_code_is_not_confirmed():
    """The trace shows the jump to the bad address, but not which instruction in untraced code made it."""
    (check,) = wild_jump(MAIN + 8, None)
    assert (check.result, check.value) == (CHECK_FOUND, 'corrupted_function_pointer')
    assert 'hardware trace' not in check.summary


SELF_JUMP = 0x0000006F  # j .
MASK = CodePlace(CODE + 0x3000, 'xPortSetInterruptMaskFromISR', 'port.c', 10)
MASKED = [('call', place(MAIN + 4), MASK), ('return', MASK, place(MAIN + 8))]
UNMASK = CodePlace(CODE + 0x3100, 'vPortClearInterruptMaskFromISR', 'port.c', 30)
EXIT_CRITICAL = CodePlace(CODE + 0x3200, 'vPortExitCriticalMultiCore', 'port.c', 40)


def watchdog(steps, insn=SELF_JUMP):
    """The interrupt watchdog fired at MAIN + 12, where the instruction is insn, after the trace steps as (kind, site, dest)."""
    report = crash_report(mcause=riscv.MCAUSE_INTERRUPT_WDT, pc=MAIN + 12)
    report.facts += [Fact('fact:core', 'core', 0, 'mhartid'), Fact('fact:pc-instruction', 'instruction', insn, 'elf')]
    history = [TraceEntry('trace:0:h0', 'start', 0, 2, dest=place(MAIN))]
    history += [TraceEntry(f'trace:0:h{n}', kind, 0, 1, site=site, dest=dest) for n, (kind, site, dest) in enumerate(steps, 1)]
    history.append(TraceEntry(f'trace:0:h{len(history)}', 'fault', 0, 0, site=place(MAIN + 12), cause=40, interrupt=True))
    report.trace = anchored(history)
    run_checks(report, [InterruptWatchdogRule()])
    return report.checks[0]


def test_watchdog_in_a_loop_names_the_call_that_masked_interrupts():
    """int_wdt_disabled() calls portDISABLE_INTERRUPTS(), then while (1);"""
    check = watchdog(MASKED)
    assert (check.result, check.value) == (CHECK_CONFIRMED, 'endless_loop')
    assert check.summary.endswith(
        'The hardware trace shows what masked interrupts. main() called xPortSetInterruptMaskFromISR() at main/app.c:2, and no '
        'call to vPortClearInterruptMaskFromISR(), which unmasks them, follows it. After that call returned, the core went into '
        'the loop with no other call or trap, and the watchdog interrupt was taken there.'
    )
    assert {'trace:0', 'trace:0:h1', 'fact:pc-instruction'} <= set(check.evidence_ids)


def test_watchdog_names_the_outer_of_nested_masking_calls():
    """A nested critical section masks interrupts again, and unmasks them only at its last exit."""
    check = watchdog(MASKED + [('call', place(MAIN + 8), MASK), ('return', MASK, place(MAIN + 12))])
    assert (check.result, check.value) == (CHECK_CONFIRMED, 'endless_loop')
    assert 'main() called xPortSetInterruptMaskFromISR() at main/app.c:2, and no call' in check.summary
    assert 'trace:0:h1' in check.evidence_ids


def test_watchdog_takes_a_tail_call_as_the_call_that_unmasks_interrupts():
    """vPortExitCriticalMultiCore() ends in a jump to vPortClearInterruptMaskFromISR(), before the loop."""
    unmasked = [('call', place(MAIN + 8), EXIT_CRITICAL), ('tail_call', EXIT_CRITICAL, UNMASK), ('return', UNMASK, place(MAIN + 12))]
    check = watchdog(MASKED + unmasked)
    assert (check.result, check.value) == (CHECK_CONFIRMED, 'endless_loop')
    assert check.summary.endswith('The core dump does not show how long the loop ran or what masked interrupts.')


def test_watchdog_in_a_loop_the_trace_counts_names_the_loop():
    """iwdt_spin() calls portDISABLE_INTERRUPTS(), then while (!s_spin_done) {}, which sends trace on every pass"""
    report = crash_report(mcause=riscv.MCAUSE_INTERRUPT_WDT, pc=MAIN + 8)
    history = [
        TraceEntry('trace:0:h0', 'start', 0, 300, dest=place(MAIN)),
        TraceEntry('trace:0:h1', 'fault', 0, 0, site=place(MAIN + 8), cause=40, interrupt=True),
    ]
    report.trace = anchored(history)
    report.trace.cores[0].loop = TraceLoop(place(MAIN), place(MAIN + 8), 300, 100, whole=True)
    run_checks(report, [TraceLoopRule()])
    check = report.checks[0]
    assert (check.result, check.value) == (CHECK_CONFIRMED, 'loop')
    assert check.summary == (
        'The hardware trace shows CPU0 in a loop when the watchdog interrupt was taken. For the last 300 instructions '
        'before it, CPU0 ran only the loop from 0x40001000 in main() (main/app.c:1) to the jump back at 0x40001008 '
        '(main/app.c:3). It went round 100 times and took no interrupt. The loop goes back to the oldest instruction '
        'the trace shows without loss, so it ran longer than that. Check why the loop does not end, or why it runs '
        'with interrupts masked.'
    )


STACK_START = 0x2F010000
STACK_SIZE = 1024
SAVED_SP = STACK_START + 16


def stack_overflow(calls, sp=SAVED_SP, in_interrupt=False):
    """The stack guard fired in foo with sp at sp, and the trace stack shows calls as (call site, sp at the call), newest first."""
    report = crash_report(mcause=riscv.MCAUSE_STACK_PROTECTION, pc=FOO + 12)
    report.crash.in_interrupt = in_interrupt
    report.crashed_task().stack = StackInfo(start=STACK_START, end=STACK_START + STACK_SIZE, sp=sp)
    report.facts.append(Fact('fact:crashed-sp', 'stack_pointer', sp, 'exception_frame'))
    history = [
        TraceEntry('trace:0:h0', 'start', 0, 2, dest=place(MAIN)),
        TraceEntry('trace:0:h1', 'fault', len(calls), 0, site=place(FOO + 12), cause=43, interrupt=True),
    ]
    report.trace = anchored(history)
    report.trace.cores[0].stack = [TraceFrame(f'trace:0:s{n}', 'call', site, sp=call_sp) for n, (site, call_sp) in enumerate(calls)]
    run_checks(report, [StackOverflowRule()])
    return report.checks


def recursion(sp, frame=120):
    """main() called foo(), which called itself 4 times, with frame bytes a frame and sp in the newest frame at sp."""
    return [(place(FOO + 8), sp + frame * n) for n in range(1, 5)] + [(place(MAIN + 8), sp + 5 * frame)]


def test_stack_overflow_in_a_recursion():
    """In recurse_until_overflow(), the newest frames are nested calls of one function."""
    (check,) = stack_overflow(recursion(SAVED_SP))
    assert (check.result, check.value) == (CHECK_CONFIRMED, 'recursion')
    assert check.summary == (
        "The stack of task 'main' ran out in a recursion of foo(). The hardware trace shows 5 nested calls of it that had not "
        'returned, the oldest from main() at main/app.c:3, 120 bytes each. Together they take 600 of the 1024 bytes of the stack.'
    )
    assert {'trace:0', 'trace:0:s0', 'trace:0:s4'} <= set(check.evidence_ids)


def test_stack_overflow_in_a_short_recursion_lists_the_frames():
    """The recursion takes 50 of the 1024 bytes, so the older frames the trace does not show took the rest."""
    (check,) = stack_overflow(recursion(SAVED_SP, frame=10))
    assert (check.result, check.value) == (CHECK_FOUND, 'deep_calls')
    assert check.summary == (
        "The hardware trace shows the 5 newest frames on the stack of task 'main', 50 of its 1024 bytes. The largest is "
        'foo() (5 frames, 50 bytes). Older frames, which the trace does not show, take the 958 bytes above them.'
    )


def test_stack_overflow_in_a_recursion_older_than_the_trace_says_it_goes_on():
    """recurse_until_overflow() nested deeper than the trace shows, so its oldest frame there was called from foo() too."""
    (check,) = stack_overflow([(place(FOO + 8), SAVED_SP + 80 * n) for n in range(1, 6)])
    assert (check.result, check.value) == (CHECK_FOUND, 'deep_calls')
    assert check.summary.endswith('The oldest frame the trace shows is foo(), called from foo(), so a recursion of foo() goes on in those older frames.')


@pytest.mark.parametrize('sp, in_interrupt', [(STACK_START - STACK_SIZE, True), (STACK_START + 2 * STACK_SIZE, None)], ids=['interrupt', 'above_the_stack'])
def test_stack_overflow_on_another_stack_is_not_measured(sp, in_interrupt):
    """In an interrupt, or with sp above the stack of the task, the frames on the trace are on another stack."""
    assert stack_overflow(recursion(sp), sp, in_interrupt) == []


# value-origin.v1 and the rules that cite it


def code_place(pc, function='foo', line=None):
    return CodePlace(pc, function, 'main/app.c' if line else None, line)


def test_step_across_an_interrupt_is_found():
    report = traced(OriginStep('trace:0:o0', 'a5', SET, 0, code_place(MAIN), code_place(MAIN + 4), 'li a5,0', crossed=['interrupt']))
    check = origin_check(report)
    assert check.result == CHECK_FOUND
    assert check.summary.endswith(
        'An interrupt handler ran between a write and its use. It returned to where it was taken, but the trace does not show that the value survived it.'
    )


def slot_report(crossed=(), store_function='foo', **crash):
    load = OriginStep(
        'trace:0:o0',
        'a5',
        LOADED,
        4,
        code_place(FOO + 12, 'foo', 4),
        code_place(FOO + 16),
        'lw a5,12(sp)',
        address=0x2F019BCC,
        store=code_place(FOO + 8, store_function, 3),
        store_instruction='sw a5,12(sp)',
        crossed=list(crossed),
        sources=['trace:0:o1'],
    )
    return traced(load, OriginStep('trace:0:o1', 'a5', SET, 4, code_place(FOO + 4, store_function, 3), code_place(FOO + 8), 'li a5,4'), **crash)


def address_checks(report):
    run_checks(report, [AddressClassRule()])
    return {c.id.rsplit(':', 1)[1]: c for c in report.checks}


def test_near_zero_address_the_code_set_is_a_constant():
    """store_through_near_null() does int *volatile p = (int *)0x4; *p = 0;"""
    check = address_checks(slot_report(mtval=4))['bad-address']
    assert (check.result, check.value) == (CHECK_CONFIRMED, 'constant_address')
    assert check.summary == (
        'The bad address 0x00000004 is near zero. '
        'The hardware trace shows that the code sets it as a constant, by li a5,4 at 0x40002004 in foo() (main/app.c:3).'
    )
    assert {'trace:0', 'trace:0:o0', 'trace:0:o1'} <= set(check.evidence_ids)


def test_wild_jump_rules_cite_the_origin():
    report = traced(
        OriginStep('trace:0:o0', 'a5', LOADED, 4, code_place(FOO + 8), code_place(FOO + 12), 'lw a5,12(sp)', address=0x2F016DBC),
        mcause=FETCH_FAULT,
        pc=0x4,
        registers={'a5': 4},
    )
    report.crash.bad_address = 0x4
    report.facts[2] = Fact('fact:bad-address', 'bad_address', 0x4, 'mtval')
    report.facts.append(Fact('fact:call-address', 'call_address', FOO + 12, 'gdb'))
    report.facts.append(Fact('fact:call-instruction', 'instruction', jalr(RA, A5), 'elf'))
    report.trace.cores[0].history.insert(0, TraceEntry('trace:0:h0', 'call', 1, 0, site=CodePlace(FOO + 12), dest=CodePlace(0x4)))
    run_checks(report, [InvalidInstructionTargetRule(), IndirectCallRule(), ValueOriginRule()])
    checks = {c.rule: c for c in report.checks}
    assert checks[InvalidInstructionTargetRule.id].summary.endswith('The hardware trace shows where the bad address came from.')
    call = checks[IndirectCallRule.id]
    assert call.result == CHECK_CONFIRMED
    assert call.summary.endswith('The hardware trace shows this jalr as the last instruction before the fault. It also shows where a5 got this value.')
    assert 'trace:0:o0' in call.evidence_ids


DRAM_BUFFER = 0x2F00BB20


def data_call(symbol='s_dram_code', section='data', crossed=()):
    """fn = (void (*)(void))s_dram_code, kept in a volatile local, then fn(), where gp + 1048 is the address of the array."""
    stack = OriginStep(
        'trace:0:o0',
        'a5',
        LOADED,
        DRAM_BUFFER,
        code_place(FOO + 8),
        code_place(FOO + 12),
        'lw a5,12(sp)',
        address=0x2F019BBC,
        store=code_place(FOO + 4),
        store_instruction='sw a5,12(sp)',
        sources=['trace:0:o1'],
    )
    formed = OriginStep(
        'trace:0:o1',
        'a5',
        COMPUTED,
        DRAM_BUFFER,
        code_place(FOO),
        code_place(FOO + 4),
        'addi a5,gp,1048',
        sources=['trace:0:o2'],
        crossed=list(crossed),
        value_symbol=symbol,
    )
    gp = OriginStep('trace:0:o2', 'gp', UNKNOWN, 0x2F00B708, code_place(FOO), code_place(FOO), stop='trace_start')
    report = traced(stack, formed, gp, mcause=FETCH_FAULT, pc=DRAM_BUFFER, mtval=DRAM_BUFFER, registers={'a5': DRAM_BUFFER})
    report.elf.sections.append(ElfSectionInfo('.dram0.data', 0x2F00B000, 0x1000, section))
    report.facts.append(Fact('fact:call-address', 'call_address', FOO + 12, 'gdb'))
    report.facts.append(Fact('fact:call-instruction', 'instruction', jalr(RA, A5), 'elf'))
    report.trace.cores[0].history.insert(0, TraceEntry('trace:0:h0', 'call', 1, 0, site=CodePlace(FOO + 12), dest=CodePlace(DRAM_BUFFER)))
    run_checks(report, [IndirectCallRule(), ValueOriginRule()])
    return {c.rule: c for c in report.checks}


def test_call_through_a_pointer_the_code_set_to_data_is_not_corrupted():
    checks = data_call()
    call = checks[IndirectCallRule.id]
    assert (call.result, call.value) == (CHECK_CONFIRMED, 'function_pointer_to_data')
    assert call.summary == (
        'A function pointer to data was called. The jalr a5 at 0x4000200c jumps through a5, which holds 0x2f00bb20, the '
        'address the CPU faulted on. The hardware trace shows this jalr as the last instruction before the fault. It '
        'also shows that the code set a5 to the address of s_dram_code, by addi a5,gp,1048 at 0x40002000 in foo(), so '
        'the pointer is not corrupted. The code calls into s_dram_code, a variable in .dram0.data.'
    )
    assert {'trace:0', 'trace:0:h0', 'trace:0:o0', 'trace:0:o1'} <= set(call.evidence_ids)
    assert ' stored it. It also shows that a5 = 0x2f00bb20, the address of s_dram_code, was computed from gp by addi a5,gp,1048 at 0x40002000' in (
        checks[ValueOriginRule.id].summary
    )


# Every reason value-origin.v1 gives for a walk that found no writer

STOP_TEXT = {
    'trace_start': (
        'no instruction in the trace writes it, and the trace starts 100 instructions before the fault. '
        'A larger CONFIG_ESP_RISCV_TRACE_BUFFER_SIZE records more'
    ),
    'window': 'no instruction in the last 32,768 trace events before the fault writes it',
    'trace_lost': 'no instruction writes it after the trace was last lost (overflow), 100 instructions before the fault',
    'untraced': 'code outside the traced range ran after 0x40002000 in foo(), and it can have written a5',
    'context_switch': 'a task switch resumed this code at 0x40002000 in foo(), so a5 holds what the task switch restored',
    'scheduler': (
        'a trap handler that ran the scheduler returned to 0x40002000 in foo(), where it can have resumed another task, so a5 can hold what that task held'
    ),
    'syscall': 'the handler of the ecall at 0x40002000 in foo() returns its result in a5',
    'unsupported': 'the instruction overflow at 0x40002000 in foo() ran in between, and the registers it writes are not known',
    'unreadable': 'the code at 0x40002000 in foo() ran in between, and no ELF holds it',
    'steps': 'the walk stops after 8 steps',
    None: 'the walk stopped for a reason this version of esp-coredump does not describe',
}


@pytest.mark.parametrize('stop', sorted(origin_types.STOPS) + [None])
def test_walk_without_a_writer_says_why(stop):
    """Each stop reason has its own text, so a new one in origin_types.py needs a case here."""
    report = traced(OriginStep('trace:0:o0', 'a5', UNKNOWN, site=CodePlace(FOO, 'foo'), stop=stop, detail='overflow'))
    check = origin_check(report)
    assert check.result == CHECK_NOT_ENOUGH_DATA
    assert check.summary == f'The hardware trace does not show where a5 got its value, because {STOP_TEXT[stop]}.'


def test_stack_overflow_in_one_large_frame():
    """In large_local_array(), one function lowers sp by more than half the stack."""
    (check,) = stack_overflow([(place(MAIN + 8), SAVED_SP + 600)])
    assert (check.result, check.value) == (CHECK_CONFIRMED, 'large_frame')
    assert check.summary == (
        "foo() lowered sp by 600 bytes, half or more of the 1024-byte stack of task 'main'. The hardware trace shows the call "
        'from main() at main/app.c:3 with sp 0x2f010268, and sp was 0x2f010010 when the stack guard fired. Its local '
        'variables need a larger stack, or memory that is not on the stack.'
    )


def test_stack_overflow_in_deep_calls_lists_the_largest_frames():
    """No recursion and no large frame, so the finding names the largest frames and what the trace does not show."""
    (check,) = stack_overflow([(place(MAIN + 8), SAVED_SP + 100), (None, SAVED_SP + 150)])
    assert (check.result, check.value) == (CHECK_FOUND, 'deep_calls')
    assert check.summary == (
        "The hardware trace shows the 2 newest frames on the stack of task 'main', 150 of its 1024 bytes. The largest are "
        'foo() (100 bytes) and main() (50 bytes). Older frames, which the trace does not show, take the 858 bytes above them.'
    )


def test_watchdog_after_a_masking_call_without_a_loop_is_long_masked_code():
    """The trace shows the call that masked interrupts, and the code at the PC is no loop."""
    check = watchdog(MASKED, insn=0x00000013)
    assert (check.result, check.value) == (CHECK_FOUND, 'long_masked_code')
    assert check.summary.endswith(
        'main() called xPortSetInterruptMaskFromISR() at main/app.c:2, and no call to vPortClearInterruptMaskFromISR(), '
        'which unmasks them, follows it. So the code since that call ran too long with interrupts masked.'
    )


def backtrace_check(stack, frames=(), truncated=False):
    """trace-backtrace.v1 on a crash in foo, with the trace stack and the backtrace frames after frame 0 given."""
    report = crash_report()
    task = report.crashed_task()
    task.frames += [Frame(f'frame:0:{n}', pc, function) for n, (pc, function) in enumerate(frames, 1)]
    if truncated:
        report.warn(Warn.FRAMES_TRUNCATED, 'The backtrace is cut.', [task.id])
    report.trace = anchored([TraceEntry('trace:0:h0', 'fault', len(stack), 0, site=place(FOO + 12), cause=STORE_FAULT)])
    report.trace.cores[0].stack = [TraceFrame(f'trace:0:s{n}', 'call', **frame) for n, frame in enumerate(stack)]
    run_checks(report, [TraceBacktraceRule()])
    return report.checks[0] if report.checks else None


MAIN_CALL = {'site': place(MAIN + 8), 'returns_to': MAIN + 12}
ENDS = 'The backtrace from the core dump ends at frame 0, 0x4000200c. The hardware trace shows'


@pytest.mark.parametrize(
    'stack, end',
    [
        ([MAIN_CALL], 'Older callers are not in the trace.'),
        ([MAIN_CALL, {'site': None}], 'Code outside the traced range made the oldest call.'),
        ([MAIN_CALL, {'site': place(MAIN + 16), 'returns_to': MAIN + 20, 'unsure': True}], 'as a trap handler below them ran the scheduler.'),
    ],
    ids=['not_traced', 'untraced', 'scheduler'],
)
def test_backtrace_that_ends_early_goes_on_with_the_trace(stack, end):
    check = backtrace_check(stack)
    assert (check.result, check.value) == (CHECK_CONFIRMED, 'backtrace_ends')
    assert check.summary.startswith(f'{ENDS} 1 older caller that had not returned at the fault, main() (main/app.c:3).')
    assert check.summary.endswith(end)


def test_backtrace_frame_in_app_code_the_trace_does_not_show_is_found():
    """The wrong frame is in code, so it can be a stack GDB misread or a frame longjmp left."""
    check = backtrace_check([MAIN_CALL], frames=[(CODE + 0x3000, 'bar')])
    assert (check.result, check.value) == (CHECK_FOUND, 'backtrace_differs')
    assert check.summary.startswith(
        'After frame 0, 0x4000200c, the backtrace from the core dump goes on to frame 1 at 0x40003000 in bar(), which the hardware trace does not show.'
    )
    assert 'frame:0:1' in check.evidence_ids


def test_backtrace_the_report_cut_short_is_not_continued():
    """The report keeps only the first frames of a long backtrace, so its end says nothing."""
    assert backtrace_check([MAIN_CALL], truncated=True) is None


@pytest.mark.parametrize(
    'info, text',
    [
        (TraceInfo(TRACE_FAILED), 'esp-riscv-trace could not read the trace note in the core dump.'),
        (
            TraceInfo(TRACE_DECODED, 'match', 'panic', [TraceCore('trace:0', 0, False, 'frozen', crashed=True)]),
            'The trace note in the core dump holds no trace buffer.',
        ),
    ],
    ids=['failed_before_the_cores', 'no_buffer'],
)
def test_trace_without_a_buffer_to_use_is_not_enough_data(info, text):
    report = crash_report()
    report.trace = info
    checks = rules(report)
    assert (checks[TraceCaptureRule.id].result, checks[TraceCaptureRule.id].summary) == (CHECK_NOT_ENOUGH_DATA, text)
    assert TraceAnchorRule.id not in checks


def test_crashed_core_the_decoder_gave_no_trace_of_is_not_enough_data():
    """The note has a buffer of the crashed core, but esp-riscv-trace gave no trace of it, so nothing was decoded."""
    report = crash_report()
    report.trace = TraceInfo(TRACE_DECODED, 'match', 'panic', [TraceCore('trace:0', 0, True, 'frozen', crashed=True)])
    check = rules(report)[TraceAnchorRule.id]
    assert (check.result, check.summary) == (CHECK_NOT_ENOUGH_DATA, 'The hardware trace of core 0 could not be decoded, so it is not used.')


def test_malformed_trace_note_is_a_warning_and_a_finding(monkeypatch):
    """With the decoder loaded, a note it can not parse is malformed."""
    monkeypatch.setattr(collect, 'load_decoder', lambda: SimpleNamespace())
    report = add_trace(monkeypatch, crash_report(), snapshot=TraceNoteError('The note is malformed.'))
    assert report.trace.status == TRACE_BAD_NOTE
    assert [w.code for w in report.warnings] == [Warn.TRACE_BAD_NOTE]
    assert report.warnings[0].message.endswith('is not used. The note is malformed.')
    check = rules(report)[TraceCaptureRule.id]
    assert (check.result, check.evidence_ids) == (CHECK_NOT_ENOUGH_DATA, [report.warnings[0].id])
