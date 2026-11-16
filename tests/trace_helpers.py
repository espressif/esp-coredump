# SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
# SPDX-License-Identifier: Apache-2.0
"""
Made-up crashes and hardware traces for the trace tests. Nothing here imports
esp-riscv-trace, so test_trace_rules.py runs on every Python. The tests that need
the decoder pass it in.
"""

from types import SimpleNamespace

from analysis_helpers import TARGET

from esp_coredump.analysis import collect
from esp_coredump.analysis.checks import run_checks
from esp_coredump.analysis.checks.origin import ValueOriginRule
from esp_coredump.analysis.checks.trace import TraceAnchorRule, TraceCaptureRule
from esp_coredump.analysis.collect import ReportCollector
from esp_coredump.analysis.report import (
    ANCHOR_MATCH,
    TRACE_DECODED,
    TRACE_FAULT,
    AnalysisReport,
    CodePlace,
    CrashInfo,
    ElfInfo,
    ElfSectionInfo,
    Fact,
    Frame,
    InputInfo,
    TargetInfo,
    Task,
    TraceCore,
    TraceEntry,
    TraceInfo,
)
from esp_coredump.corefile.elf import ElfSymbol, ESPCoreDumpElfFile
from esp_coredump.corefile.riscv_trace import TRACE_NOTE_NAME

APP_SHA = bytes(range(32))
# One made-up code section with a function in each 4 KiB
CODE = 0x40000000
HANDLER = CODE
MAIN = CODE + 0x1000
FOO = CODE + 0x2000
NAMES = {HANDLER: '_vector_table', MAIN: 'main', FOO: 'foo'}
FETCH_FAULT = 1
STORE_FAULT = 7
JALR_A5 = 0x000780E7


def crash_report(mcause=STORE_FAULT, pc=FOO + 12, mtval=0, chip=TARGET):
    """A crash on core 0, with the facts and the exception registers the collector saves."""
    report = AnalysisReport(
        input=InputInfo('elf'),
        target=TargetInfo(chip, 'riscv'),
        elf=ElfInfo('app.elf', APP_SHA.hex(), 'match', [ElfSectionInfo('.flash.text', CODE, 0x10000, 'code')]),
        crash=CrashInfo(kind='cpu_exception', reason='Store access fault', core=0, pc=pc, bad_address=mtval, mcause=mcause),
    )
    report.facts.append(Fact('fact:mcause', 'mcause', mcause, 'exception_frame'))
    report.facts.append(Fact('fact:pc', 'program_counter', pc, 'exception_frame'))
    report.facts.append(Fact('fact:bad-address', 'bad_address', mtval, 'mtval'))
    task = Task(id='task:0', tcb=0x2F016000, name='main', crashed=True, registers={'pc': pc, 'mcause': mcause, 'mtval': mtval})
    task.frames.append(Frame(id='frame:0:0', pc=pc))
    report.tasks.append(task)
    return report


# CaptureReason.PANIC and State.FROZEN of esp-riscv-trace, which test_trace.py checks
CAPTURE_PANIC = 2
STATE_FROZEN = 4


def note(sha=APP_SHA, sha_size=32, buffers=(0, 1)):
    """The trace note of a two core chip, as esp-riscv-trace parses it."""
    header = SimpleNamespace(app_elf_sha256=sha, app_elf_sha256_size=sha_size, capture_reason=CAPTURE_PANIC)
    records = [
        SimpleNamespace(
            core_id=n,
            state=STATE_FROZEN,
            head_valid=1,
            memory_full=0,
            fifo_overflow=0,
            fifo_empty=1,
            has_segment=lambda n=n: n in buffers,
        )
        for n in (0, 1)
    ]
    return header, records


def add_trace(monkeypatch, report, snapshot=None, present=True, mtval=0):
    """Run the collector step that reads the trace, with the core dump and its note made up."""
    snapshot = note() if snapshot is None else snapshot

    def parse(desc):
        if isinstance(snapshot, Exception):
            raise snapshot
        return snapshot

    monkeypatch.setattr(collect, 'parse_riscv_trace_desc', parse)
    collector = ReportCollector(SimpleNamespace(core_elf=None, exe_elf=SimpleNamespace(sha256=APP_SHA), prog='app.elf'))
    if present:
        collector.notes = {ESPCoreDumpElfFile.PT_ESP_RISCV_TRACE: [SimpleNamespace(name=TRACE_NOTE_NAME, desc=b'')]}
    collector.mtval = mtval
    collector._add_trace(report, 'core.elf')
    return report


def rules(report):
    run_checks(report, [TraceCaptureRule(), TraceAnchorRule()])
    return {c.rule: c for c in report.checks}


class Events:
    """The events esp-riscv-trace yields for a made-up run."""

    def __init__(self, decoder):
        self.d = decoder
        self.events = []

    def sync(self, pc):
        self.events.append(self.d.TraceSync(pc=pc, privilege=3, provenance=None))
        return self

    def run(self, pc, count=1):
        """Retire count instructions from pc on that do not jump."""
        for i in range(count):
            self._insn(pc + 4 * i, self.d.InsnClass.NONE, pc + 4 * i + 4)
        return self

    def call(self, pc, target):
        return self._insn(pc, self.d.InsnClass.UNINFERABLE, target, self.d.LinkKind.CALL)

    def ret(self, pc, target):
        return self._insn(pc, self.d.InsnClass.UNINFERABLE, target, self.d.LinkKind.RETURN)

    def branch(self, pc, target):
        """A conditional branch, taken when target is not the next instruction."""
        return self._insn(pc, self.d.InsnClass.BRANCH, target)

    def trap(self, cause, epc, tval=0, interrupt=False):
        self.events.append(self.d.TraceTrap(cause=cause, interrupt=interrupt, handler_pc=HANDLER, interrupted_pc=None, tval=tval, provenance=None, epc=epc))
        return self

    def mret(self, pc, target):
        return self._insn(pc, self.d.InsnClass.UNINFERABLE, target, self.d.LinkKind.TRAP_RETURN)

    def gap(self, reason):
        self.events.append(self.d.TraceGap(reason=reason, detail='', provenance=None))
        return self

    def _insn(self, pc, cls, next_pc, link=None):
        insn = self.d.TraceInstruction(pc=pc, length=4, cls=cls, branch_taken=None, next_pc=next_pc, provenance=None, link=link or self.d.LinkKind.NONE)
        self.events.append(insn)
        return self


class FakeCapture:
    """What open_capture returns, which is the events of each core and a source line for every address."""

    def __init__(self, crashed, other=None, warnings=()):
        self.cores = [SimpleNamespace(core_id=0, events=lambda: iter(crashed.events))]
        if other is not None:
            self.cores.append(SimpleNamespace(core_id=1, events=lambda: iter(other.events)))
        self.image = None
        self.warnings = list(warnings)
        self.symbols = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def resolve(self, pc):
        return SimpleNamespace(function=NAMES.get(pc & ~0xFFF), file='/home/me/app/main/app.c', line=(pc & 0xFFF) // 4 + 1)

    def data_at(self, address):
        """The sized data symbol at address, as open_capture names it from the app ELF."""
        for s in self.symbols:
            if s.type == ElfSymbol.STT_OBJECT and s.size and s.value <= address < s.value + s.size:
                return s.name if address == s.value else f'{s.name}+{address - s.value}'
        return None


def decode(monkeypatch, decoder, report, capture, mtval=0, symbols=()):
    """Read the trace of capture into report. symbols are the app ELF symbols capture.data_at() names data from."""
    capture.symbols = list(symbols)
    monkeypatch.setattr(decoder, 'open_capture', lambda path, elf=None, rom_elf=None: capture)
    return add_trace(monkeypatch, report, mtval=mtval)


def section(text):
    """The trace section of a summary, up to the findings."""
    start = text.index('Execution before the crash')
    return text[start : text.index('Findings:')].splitlines()


RA, SP, A0, A1, A4, A5, A6 = 1, 2, 10, 11, 14, 15, 16


# RV32 encodings of the instructions the made-up code uses


def _i(opcode, rd, funct3, rs1, imm):
    return (imm & 0xFFF) << 20 | rs1 << 15 | funct3 << 12 | rd << 7 | opcode


def addi(rd, rs1, imm):
    return _i(0x13, rd, 0, rs1, imm)


def li(rd, imm):
    return addi(rd, 0, imm)


def lw(rd, rs1, imm):
    return _i(0x03, rd, 2, rs1, imm)


def jalr(rd, rs1, imm=0):
    return _i(0x67, rd, 0, rs1, imm)


def lui(rd, imm20):
    return imm20 << 12 | rd << 7 | 0x37


def auipc(rd, imm20):
    return imm20 << 12 | rd << 7 | 0x17


def store(funct3, rs2, rs1, imm):
    return (imm >> 5 & 0x7F) << 25 | rs2 << 20 | rs1 << 15 | funct3 << 12 | (imm & 0x1F) << 7 | 0x23


def sw(rs2, rs1, imm):
    return store(2, rs2, rs1, imm)


def jal(rd, offset):
    imm = offset & 0x1FFFFF
    return (imm >> 20 & 1) << 31 | (imm >> 1 & 0x3FF) << 21 | (imm >> 11 & 1) << 20 | (imm >> 12 & 0xFF) << 12 | rd << 7 | 0x6F


def branch(funct3, rs1, rs2, offset):
    imm = offset & 0x1FFF
    return (imm >> 12 & 1) << 31 | (imm >> 5 & 0x3F) << 25 | rs2 << 20 | rs1 << 15 | funct3 << 12 | (imm >> 1 & 0xF) << 8 | (imm >> 11 & 1) << 7 | 0x63


MRET = 0x30200073


def traced(*steps, mcause=STORE_FAULT, pc=FOO + 12, mtval=0, registers=None):
    """A crash whose trace ends in it, with the origin steps given."""
    report = crash_report(mcause=mcause, pc=pc, mtval=mtval)
    report.tasks[0].registers.update(registers or {})
    fault = TraceEntry('trace:0:h1', TRACE_FAULT, 1, 0, site=CodePlace(pc), cause=mcause, tval=0)
    core = TraceCore('trace:0', 0, True, 'frozen', crashed=True, instructions=100, without_loss=100, anchor=ANCHOR_MATCH, history=[fault], origin=list(steps))
    report.trace = TraceInfo(TRACE_DECODED, 'match', 'panic', [core])
    return report


def origin_check(report):
    run_checks(report, [ValueOriginRule()])
    return report.checks[0]
