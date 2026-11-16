# SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
# SPDX-License-Identifier: Apache-2.0
"""
Tests for following the register a fault depends on back through the hardware
trace. They cover value-origin.v1 and the rules that cite it, and the step through
trace.py with the event types of esp-riscv-trace. esp-riscv-trace tests the walk.
"""

import json
from types import SimpleNamespace

import jsonschema
import pytest

# esp-riscv-trace installs on Python 3.11 or newer only
pytest.importorskip('esp_riscv_trace')


from esp_riscv_trace.analysis.origin import RegisterStep, StepKind
from esp_riscv_trace.elf import CodeReadError
from trace_helpers import (
    A0,
    A1,
    A4,
    A5,
    A6,
    FOO,
    HANDLER,
    MAIN,
    MRET,
    NAMES,
    RA,
    SP,
    STORE_FAULT,
    Events,
    FakeCapture,
    addi,
    auipc,
    branch,
    crash_report,
    decode,
    jal,
    jalr,
    li,
    lui,
    lw,
    origin_check,
    section,
    sw,
)

from esp_coredump.analysis import SCHEMA_PATH
from esp_coredump.analysis.checks import run_checks
from esp_coredump.analysis.checks.faulting_access import FaultingAccessRule
from esp_coredump.analysis.checks.origin import ValueOriginRule
from esp_coredump.analysis.checks.trace import TraceAnchorRule
from esp_coredump.analysis.origin_types import LOADED, SET, UNKNOWN
from esp_coredump.analysis.report import ANCHOR_MATCH, CHECK_CONFIRMED, CHECK_FOUND, TRACE_FAULT, CodePlace, Fact, OriginStep, TraceBranch, Warn
from esp_coredump.analysis.summary import summary_text
from esp_coredump.corefile.elf import ElfSymbol

SCHEDULER = HANDLER + 0x200
LOAD_FAULT = 5
TIMER = 7
STACK = 0x2F019BC0


# Through trace.py, with the event types of esp-riscv-trace


class Image:
    """The code the made-up events ran, as the capture image reads it."""

    def __init__(self, code, functions=None):
        self.code = code
        self.functions = functions or {}

    def read(self, pc, size):
        if pc not in self.code:
            raise CodeReadError(f'no code at {pc:#x}')
        return (self.code[pc] & ((1 << 8 * size) - 1)).to_bytes(size, 'little')

    def symbol_at(self, pc):
        return self.functions.get(pc)


def null_dest(monkeypatch, decoder):
    """main calls foo, which loads a NULL pointer from s_null_dest and stores through it."""
    events = Events(decoder).sync(MAIN).run(MAIN, 2).call(MAIN + 8, FOO).run(FOO, 3).trap(STORE_FAULT, epc=FOO + 12)
    capture = FakeCapture(events)
    code = {MAIN: li(A6, 0), MAIN + 4: li(A6, 1), MAIN + 8: jal(RA, FOO - MAIN - 8)}
    code.update({FOO: lui(A5, 0x2F00F), FOO + 4: lw(A4, A5, -1140), FOO + 8: li(A5, 5), FOO + 12: sw(A5, A4, 0)})
    capture.image = Image(code)
    report = crash_report()
    report.tasks[0].registers.update({'a4': 0, 'a5': 5})
    report.facts.append(Fact('fact:pc-instruction', 'instruction', sw(A5, A4, 0), 'elf'))
    symbols = [ElfSymbol('s_null_dest', 0x2F00EB8C, 4, ElfSymbol.STT_OBJECT, 3, ''), ElfSymbol('foo', FOO, 16, 2, 1, '')]
    return decode(monkeypatch, decoder, report, capture, symbols=symbols)


def test_collector_adds_the_origin_to_the_trace(monkeypatch, decoder):
    report = null_dest(monkeypatch, decoder)
    core = report.trace.crashed_core()
    assert core.origin == [
        OriginStep(
            'trace:0:o0',
            'a4',
            LOADED,
            0,
            site=CodePlace(FOO + 4, 'foo', 'main/app.c', 2),
            use=CodePlace(FOO + 12, 'foo', 'main/app.c', 4),
            instruction='lw a4,-1140(a5)',
            address=0x2F00EB8C,
            symbol='s_null_dest',
        )
    ]
    run_checks(report, [FaultingAccessRule(), ValueOriginRule()])
    assert [c.result for c in report.checks] == [CHECK_CONFIRMED, CHECK_CONFIRMED]
    with open(SCHEMA_PATH) as f:
        jsonschema.validate(json.loads(report.to_json()), json.load(f))


def test_walk_results_the_report_has_no_names_for_lower_the_result(monkeypatch, decoder):
    """A later esp-riscv-trace can add a kind, crossing, relation or stop that value-origin.v1 does not name."""
    later = SimpleNamespace(value='later')
    base = RegisterStep(A5, later, 0x2F00F000, pc=FOO, use_pc=FOO + 4, stop=later)
    root = RegisterStep(
        A4,
        StepKind.LOADED,
        0,
        pc=FOO + 4,
        instruction='lw a4,-1140(a5)',
        use_pc=FOO + 12,
        address=0x2F00EB8C,
        relation=later,
        sources=(base,),
        crossed=(later,),
    )
    monkeypatch.setattr(decoder.FaultWindow, 'origin', lambda self, registers, access=None: root)
    report = null_dest(monkeypatch, decoder)
    loaded, unknown = report.trace.crashed_core().origin
    assert (loaded.kind, loaded.relation, loaded.crossed) == (LOADED, None, ['trace_warning'])
    assert (unknown.kind, unknown.stop, unknown.site) == (UNKNOWN, None, CodePlace(FOO, 'foo', 'main/app.c', 1))
    check = origin_check(report)
    assert check.result == CHECK_FOUND
    assert check.summary == (
        'The hardware trace shows that a4 = 0x00000000 was loaded by lw a4,-1140(a5) at 0x40002004 in foo() (main/app.c:2) '
        'from 0x2f00eb8c (s_null_dest). It does not show where a5 got its value, because the walk stopped for a reason this '
        'version of esp-coredump does not describe. The decoder warned about the trace between a write and its use.'
    )
    with open(SCHEMA_PATH) as f:
        jsonschema.validate(json.loads(report.to_json()), json.load(f))


def test_walk_with_other_limits_than_the_report_describes_is_left_out(monkeypatch, decoder):
    """The report text names the window and step limits, so a walk with others would contradict it."""
    monkeypatch.setattr('esp_riscv_trace.analysis.origin.MAX_STEPS', 9)
    report = null_dest(monkeypatch, decoder)
    core = report.trace.crashed_core()
    assert (core.anchor, core.origin, core.history[-1].kind) == (ANCHOR_MATCH, [], TRACE_FAULT)
    assert [w.code for w in report.warnings] == [Warn.TRACE_ORIGIN_FAILED]
    assert 'other limits than this report describes' in report.warnings[0].message


@pytest.mark.parametrize('named', [True, False], ids=['scheduler_name', 'no_name'])
def test_scheduler_the_image_names_ends_the_walk_in_a_trap_handler_that_calls_it(monkeypatch, decoder, named):
    """The image names vTaskSwitchContext, which esp-riscv-trace takes as the scheduler."""
    events = Events(decoder).sync(MAIN).run(MAIN).trap(TIMER, epc=MAIN + 4, interrupt=True)
    events.call(HANDLER, SCHEDULER).ret(SCHEDULER, HANDLER + 4).mret(HANDLER + 4, MAIN + 4).trap(LOAD_FAULT, epc=MAIN + 4)
    capture = FakeCapture(events)
    code = {MAIN: li(A5, 0), MAIN + 4: lw(A4, A5, 0), HANDLER: jal(RA, SCHEDULER - HANDLER), SCHEDULER: jalr(0, RA), HANDLER + 4: MRET}
    capture.image = Image(code, {SCHEDULER: 'vTaskSwitchContext'} if named else {})
    report = crash_report(mcause=LOAD_FAULT, pc=MAIN + 4)
    report.tasks[0].registers['a5'] = 0
    root = decode(monkeypatch, decoder, report, capture).trace.crashed_core().origin[0]
    if named:
        assert (root.kind, root.stop, root.site) == (UNKNOWN, 'scheduler', CodePlace(MAIN + 4, 'main', 'main/app.c', 2))
    else:
        assert (root.kind, root.crossed) == (SET, ['interrupt'])


# A bus error the CPU takes some instructions after its load

DATA = 0x40028B48
LATE_CODE = {
    FOO: lui(A5, 0x40029),
    FOO + 4: addi(A5, A5, -1208),
    FOO + 8: lw(A4, A5, 4),
    FOO + 12: lui(A5, 0x2F00F),
    FOO + 16: sw(A4, A5, -392),
    FOO + 20: addi(SP, SP, 16),
}


def late_load(monkeypatch, decoder, mcause, pc, symbols=()):
    events = Events(decoder).sync(FOO).run(FOO, 4).trap(LOAD_FAULT, epc=FOO + 16, tval=DATA + 4)
    capture = FakeCapture(events)
    capture.image = Image(LATE_CODE)
    report = crash_report(mcause=mcause, pc=pc, mtval=DATA + 4)
    report.tasks[0].registers.update({'a4': 0, 'a5': 0x2F00F000})
    if pc in LATE_CODE:
        report.facts.append(Fact('fact:pc-instruction', 'instruction', LATE_CODE[pc], 'elf'))
    return decode(monkeypatch, decoder, report, capture, mtval=DATA + 4, symbols=symbols)


def test_bus_error_esp_idf_saved_at_its_load_names_the_register_by_the_trace(monkeypatch, decoder):
    """Out of the cache error path, ESP-IDF saves the pc of the load as mepc, and the lui after the load changed a5."""
    report = late_load(monkeypatch, decoder, LOAD_FAULT, FOO + 8)
    assert report.trace.crashed_core().access.pc == FOO + 8
    run_checks(report, [TraceAnchorRule(), FaultingAccessRule()])
    anchor, access = report.checks
    assert anchor.summary == (
        'The hardware trace of core 0 ends in this crash. Its exception has the same mcause and mtval as the saved exception '
        'frame. The CPU took this bus error some instructions after the load that caused it. The trace shows lw a4,4(a5) at '
        '0x40002008 in foo() (main/app.c:3) loading from 0x40028b4c, the address in mtval. ESP-IDF saved its address as mepc.'
    )
    assert (access.result, access.value) == (CHECK_CONFIRMED, 'load_through_register')
    assert access.summary == (
        'A load through a5 faulted. The instruction at 0x40002008 reads 4 bytes at 4(a5). The CPU took this bus error some '
        'instructions later, and the hardware trace shows that a5 held 0x40028b48 at the load, so the address is 0x40028b4c, '
        'which is the address the CPU faulted on. The hardware trace shows where a5 got this value.'
    )
    assert {'trace:0', 'trace:0:o0'} <= set(access.evidence_ids)


# The calls on the stack and the branches of the function the fault is in


def test_frame_of_the_history_stack_gets_the_sp_at_its_call(monkeypatch, decoder):
    """main lowers sp by 32 and calls foo, which lowers it by 16 and faults."""
    events = Events(decoder).sync(MAIN).run(MAIN).call(MAIN + 4, FOO).run(FOO).trap(STORE_FAULT, epc=FOO + 4)
    capture = FakeCapture(events)
    capture.image = Image({MAIN: addi(SP, SP, -32), MAIN + 4: jal(RA, FOO - MAIN - 4), FOO: addi(SP, SP, -16), FOO + 4: sw(A5, A4, 0)})
    report = crash_report(pc=FOO + 4)
    report.tasks[0].registers['sp'] = STACK
    stack = decode(monkeypatch, decoder, report, capture).trace.crashed_core().stack
    assert [(frame.site.pc, frame.sp) for frame in stack] == [(MAIN + 4, STACK + 16)]


class FunctionImage(Image):
    """The code the made-up events ran, with a function in each 4 KiB as the fake capture names them."""

    def symbol_at(self, pc):
        return NAMES.get(pc & ~0xFFF)


@pytest.mark.parametrize(
    'high, call, named',
    [
        (auipc(RA, 1), jalr(RA, RA), CodePlace(FOO, 'foo', 'main/app.c', 1)),
        (lui(RA, FOO >> 12), jalr(RA, RA, 8), CodePlace(FOO + 8, 'foo', 'main/app.c', 3)),
        # the jalr goes through another register than the one the auipc set
        (auipc(RA, 1), jalr(RA, A5), None),
    ],
    ids=['auipc', 'lui', 'other_register'],
)
def test_call_into_untraced_code_is_named_from_the_code_of_the_call(monkeypatch, decoder, high, call, named):
    """A ROM function is called by an auipc or lui and a jalr through the register it set."""
    events = Events(decoder).sync(MAIN).run(MAIN).call(MAIN + 4, None).gap(decoder.GapReason.UNTRACED).sync(MAIN + 8)
    capture = FakeCapture(events.run(MAIN + 8).trap(STORE_FAULT, epc=MAIN + 12))
    capture.image = FunctionImage({MAIN: high, MAIN + 4: call})
    report = decode(monkeypatch, decoder, crash_report(pc=MAIN + 12), capture)
    entry = next(e for e in report.trace.crashed_core().history if e.kind == 'call')
    assert (entry.dest, entry.untraced_dest) == (None, named)
    callee = f'{named.function}() (untraced)' if named else 'untraced code'
    assert f'-> {callee} from main/app.c:2, returned' in [line.strip() for line in section(summary_text(report).plain)]
    with open(SCHEMA_PATH) as f:
        jsonschema.validate(json.loads(report.to_json()), json.load(f))


def test_call_into_untraced_code_reached_by_a_jump_is_not_named(monkeypatch, decoder):
    """A branch goes to the jalr, so the auipc before it did not run and ra can hold any address."""
    events = Events(decoder).sync(MAIN + 0x20).branch(MAIN + 0x20, MAIN + 4).call(MAIN + 4, None).gap(decoder.GapReason.UNTRACED).sync(MAIN + 8)
    capture = FakeCapture(events.run(MAIN + 8).trap(STORE_FAULT, epc=MAIN + 12))
    capture.image = FunctionImage({MAIN: auipc(RA, 1), MAIN + 4: jalr(RA, RA), MAIN + 0x20: branch(0, A0, A1, -28)})
    report = decode(monkeypatch, decoder, crash_report(pc=MAIN + 12), capture)
    entry = next(e for e in report.trace.crashed_core().history if e.kind == 'call')
    assert (entry.dest, entry.untraced_dest) == (None, None)
    assert '-> untraced code from main/app.c:2, returned' in [line.strip() for line in section(summary_text(report).plain)]


def test_callback_from_untraced_code_is_a_call_the_trace_shows(monkeypatch, decoder):
    """A ROM function, called by lui and jalr, calls back into foo, which faults."""
    rom = 0x4FC00100
    events = Events(decoder).sync(MAIN).run(MAIN).call(MAIN + 4, None).gap(decoder.GapReason.UNTRACED).sync(FOO)
    capture = FakeCapture(events.run(FOO).trap(STORE_FAULT, epc=FOO + 4))
    capture.image = FunctionImage({MAIN: lui(RA, rom >> 12), MAIN + 4: jalr(RA, RA, rom & 0xFFF)})
    report = decode(monkeypatch, decoder, crash_report(pc=FOO + 4), capture)
    rom_call, callback = [e for e in report.trace.crashed_core().history if e.kind == 'call']
    assert (rom_call.site.pc, rom_call.dest, rom_call.untraced_dest) == (MAIN + 4, None, CodePlace(rom))
    assert (callback.site, callback.dest, callback.untraced_dest) == (None, CodePlace(FOO, 'foo', 'main/app.c', 1), None)
    with open(SCHEMA_PATH) as f:
        jsonschema.validate(json.loads(report.to_json()), json.load(f))


def test_report_and_summary_show_the_branches_of_the_crashing_function(monkeypatch, decoder):
    """foo takes the branch at its start and not the next one, then faults."""
    events = Events(decoder).sync(MAIN).call(MAIN, FOO).branch(FOO, FOO + 8).branch(FOO + 8, FOO + 12).run(FOO + 12)
    capture = FakeCapture(events.trap(STORE_FAULT, epc=FOO + 16))
    code = {MAIN: jal(RA, FOO - MAIN), FOO: branch(0, A0, A1, 8), FOO + 8: branch(0, A0, A1, 8), FOO + 12: addi(A5, A5, 1), FOO + 16: sw(A5, A4, 0)}
    capture.image = FunctionImage(code)
    report = decode(monkeypatch, decoder, crash_report(pc=FOO + 16), capture)
    assert report.trace.crashed_core().branches == [
        TraceBranch(CodePlace(FOO, 'foo', 'main/app.c', 1), True),
        TraceBranch(CodePlace(FOO + 8, 'foo', 'main/app.c', 3), False),
    ]
    assert section(summary_text(report).plain)[-2:] == [
        '    branches in foo(): line 1 taken, line 3 not taken',
        '    !! Store access fault in foo() at main/app.c:5',
    ]
    with open(SCHEMA_PATH) as f:
        jsonschema.validate(json.loads(report.to_json()), json.load(f))
