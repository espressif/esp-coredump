#
# SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
#
# SPDX-License-Identifier: Apache-2.0
#
"""
Report model for crash analysis. The JSON report is made from these classes.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from dataclasses import dataclass, field
from typing import Any, Iterable, Iterator

from .riscv import format_instruction

REPORT_VERSION = '1.1'
# Set to keep C source text out of the output, for example to compare it on another machine
NO_SOURCE_ENV = 'ESP_COREDUMP_NO_SOURCE'
# Values that leave it off, so that '0' does not read as "on" like any other non-empty string
NO_SOURCE_OFF = ('', '0', 'false', 'no')
NOT_AVAILABLE = 'not_available'


def no_source() -> bool:
    """True when the environment asks to keep C source text out of the output."""
    return os.environ.get(NO_SOURCE_ENV, '').strip().lower() not in NO_SOURCE_OFF


def source_problem(source_path: str | None, elf_path: str | None) -> str | None:
    """
    Why the local source file must not be shown, phrased to follow the file name,
    or None when it can be shown. The reasons otherwise look alike, because all of
    them print nothing. DWARF 4 carries no file checksum, so a timestamp newer than
    the ELF is the only sign that the line numbers may point at other code.
    """
    try:
        if not source_path or not os.path.isfile(source_path):
            return 'is not on this machine'
        if elf_path and os.path.getmtime(source_path) > os.path.getmtime(elf_path):
            return 'changed after the ELF was built'
    except OSError:
        return 'could not be read'
    return None


def hex_or_na(value: int | None) -> str:
    return NOT_AVAILABLE if value is None else f'0x{value:08x}'


def hex_or_none(value: int | None) -> str | None:
    return None if value is None else hex_or_na(value)


def value_or_na(value: Any) -> Any:
    return NOT_AVAILABLE if value is None else value


def drop_none(data: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in data.items() if v is not None}


@dataclass
class InputInfo:
    format: str
    dump_version: int | None = None

    def to_dict(self):
        return {'kind': 'coredump', 'format': self.format, 'dump_version': hex_or_na(self.dump_version)}


@dataclass
class TargetInfo:
    chip: str
    architecture: str
    chip_rev: int | None = None

    def to_dict(self):
        return {'chip': self.chip, 'architecture': self.architecture, 'chip_rev': value_or_na(self.chip_rev)}


@dataclass
class ElfSectionInfo:
    name: str
    start: int
    size: int
    kind: str  # code, data or bss

    def contains(self, addr: int) -> bool:
        return self.start <= addr < self.start + self.size

    def to_dict(self):
        return {'name': self.name, 'start': hex_or_na(self.start), 'size': self.size, 'kind': self.kind}


@dataclass
class ElfInfo:
    name: str
    sha256: str
    match: str  # match or not_checked
    sections: list[ElfSectionInfo] = field(default_factory=list)

    def to_dict(self):
        return {
            'name': self.name,
            'sha256': self.sha256,
            'match': self.match,
            'sections': [s.to_dict() for s in self.sections],
        }


@dataclass
class RomInfo:
    """Executable sections of the ROM ELF, when one was loaded. ROM code is in no core dump."""

    name: str
    sections: list[ElfSectionInfo] = field(default_factory=list)

    def to_dict(self):
        return {'name': self.name, 'sections': [s.to_dict() for s in self.sections]}


@dataclass
class CrashInfo:
    kind: str | None = None  # software_panic, cpu_exception or interrupt
    reason: str | None = None
    panic_details: str | None = None
    core: int | None = None
    pc: int | None = None
    bad_address: int | None = None
    mcause: int | None = None
    in_interrupt: bool | None = None
    crashed_task_id: str | None = None

    def to_dict(self):
        return {
            'kind': value_or_na(self.kind),
            'reason': value_or_na(self.reason),
            'panic_details': value_or_na(self.panic_details),
            'core': value_or_na(self.core),
            'pc': hex_or_na(self.pc),
            'bad_address': hex_or_na(self.bad_address),
            'mcause': hex_or_na(self.mcause),
            'in_interrupt': value_or_na(self.in_interrupt),
            'crashed_task_id': value_or_na(self.crashed_task_id),
        }


@dataclass
class Frame:
    id: str
    pc: int
    function: str | None = None
    file: str | None = None
    line: int | None = None
    # Local path from GDB, only for printing source lines. Not in the JSON.
    source_path: str | None = field(default=None, repr=False, compare=False)

    def to_dict(self):
        return drop_none({'id': self.id, 'pc': hex_or_na(self.pc), 'function': self.function, 'file': self.file, 'line': self.line})


# Stack status values
STACK_OK = 'ok'
STACK_SP_OUTSIDE = 'sp_outside_bounds'
STACK_ISR = 'isr_stack'
STACK_DAMAGED = 'damaged'


@dataclass
class StackInfo:
    start: int | None = None
    end: int | None = None
    sp: int | None = None
    status: str = NOT_AVAILABLE

    def to_dict(self):
        return {'start': hex_or_na(self.start), 'end': hex_or_na(self.end), 'sp': hex_or_na(self.sp), 'status': self.status}


@dataclass
class Task:
    id: str
    tcb: int
    name: str | None = None
    crashed: bool = False
    registers: dict[str, int] = field(default_factory=dict)
    stack: StackInfo = field(default_factory=StackInfo)
    frames: list[Frame] = field(default_factory=list)

    def to_dict(self):
        return {
            'id': self.id,
            'tcb': hex_or_na(self.tcb),
            'name': value_or_na(self.name),
            'crashed': self.crashed,
            'registers': {k: hex_or_na(v) for k, v in self.registers.items()},
            'stack': self.stack.to_dict(),
            'frames': [f.to_dict() for f in self.frames],
        }


@dataclass
class MemoryArea:
    id: str
    start: int
    size: int
    kind: str  # task_tcb, task_stack, exception_stack, code or data
    flags: str
    task_id: str | None = None
    elf_section: str | None = None

    def contains(self, addr: int) -> bool:
        return self.start <= addr < self.start + self.size

    def to_dict(self):
        return drop_none(
            {
                'id': self.id,
                'kind': self.kind,
                'start': hex_or_na(self.start),
                'size': self.size,
                'flags': self.flags,
                'task_id': self.task_id,
                'elf_section': self.elf_section,
            }
        )


# Facts with these kinds are written as hex numbers
HEX_FACT_KINDS = ('program_counter', 'bad_address', 'mcause', 'mtval', 'stack_pointer', 'call_address', 'exception_frame_address')


@dataclass
class Fact:
    id: str
    kind: str
    value: Any
    source: str

    def to_dict(self):
        if self.kind in HEX_FACT_KINDS:
            value = hex_or_na(self.value)
        elif self.kind == 'instruction':
            value = format_instruction(self.value)
        else:
            value = self.value
        return {'id': self.id, 'kind': self.kind, 'value': value, 'source': self.source}


# Check result values
CHECK_CONFIRMED = 'confirmed'
CHECK_FOUND = 'found'
CHECK_NOT_ENOUGH_DATA = 'not_enough_data'


@dataclass
class CheckResult:
    id: str
    rule: str
    result: str  # confirmed, found or not_enough_data
    summary: str
    evidence_ids: list[str] = field(default_factory=list)
    value: str | None = None

    def to_dict(self):
        return drop_none(
            {
                'id': self.id,
                'rule': self.rule,
                'result': self.result,
                'value': self.value,
                'summary': self.summary,
                'evidence_ids': list(self.evidence_ids),
            }
        )


# One instruction row of GDB disassembly: the indent, the '=>' GDB puts on the
# current row, then the address. Source lines interleaved by '/s' do not match.
DISASM_ROW_RE = re.compile(r'^(\s*(?:=>\s*)?)(0x[0-9a-fA-F]+)\b')


@dataclass
class Disassembly:
    id: str
    address: int
    text: str
    title: str | None = None  # what the window shows, for example the call site

    def to_dict(self):
        return drop_none({'id': self.id, 'title': self.title, 'address': hex_or_na(self.address), 'text': self.text})


@dataclass
class CodePlace:
    """An address with its function and source line, where the ELF files know them."""

    pc: int
    function: str | None = None
    file: str | None = None
    line: int | None = None
    data: str | None = None  # the variable at pc when no code is there, like 's_buf' or 's_buf+8'

    def to_dict(self):
        return drop_none({'pc': hex_or_na(self.pc), 'function': self.function, 'file': self.file, 'line': self.line, 'data': self.data})


# TraceEntry.kind values
TRACE_START = 'start'
TRACE_CALL = 'call'
TRACE_RETURN = 'return'
TRACE_TAIL_CALL = 'tail_call'
TRACE_INTERRUPT = 'interrupt'
TRACE_ECALL = 'ecall'
TRACE_TRAP_RETURN = 'trap_return'
TRACE_CONTEXT_SWITCH = 'context_switch'
TRACE_FAULT = 'fault'
TRACE_GAP = 'gap'
TRACE_LOOP = 'loop'
# Every TraceEntry.kind the schema allows. trace.py turns any other history kind into a gap.
TRACE_ENTRY_KINDS = frozenset(
    {
        TRACE_START,
        TRACE_CALL,
        TRACE_RETURN,
        TRACE_TAIL_CALL,
        TRACE_INTERRUPT,
        TRACE_ECALL,
        TRACE_TRAP_RETURN,
        TRACE_CONTEXT_SWITCH,
        TRACE_FAULT,
        TRACE_GAP,
        TRACE_LOOP,
    }
)
# Every TraceFrame.kind the schema allows
TRACE_FRAME_KINDS = frozenset({TRACE_CALL, TRACE_INTERRUPT, TRACE_ECALL})
# TraceEntry.detail of a gap where code outside the traced range ran, which loses no trace
TRACE_GAP_UNTRACED = 'untraced'


@dataclass
class TraceEntry:
    """
    One step of the call outline the hardware trace shows, which is a call, a return, a trap,
    a gap, or a loop of such steps. A call and its return sit at the depth of the
    caller, every other step at the depth of the code it happens in.
    """

    id: str
    kind: str  # start, call, return, tail_call, interrupt, ecall, trap_return, context_switch, fault, gap or loop
    depth: int
    instructions: int  # retired after this step up to the next one, over all passes for a loop
    site: CodePlace | None = None  # the instruction that moved control, or the mepc of a trap
    dest: CodePlace | None = None  # where execution went on, or None when it left the traced code
    cause: int | None = None  # mcause code of an interrupt, ecall or fault
    tval: int | None = None
    detail: str | None = None  # gap reason, or why a return does not match its call
    count: int | None = None  # passes of a loop
    body: list[TraceEntry] = field(default_factory=list)  # the last pass of a loop
    interrupt: bool = False  # on a fault, the interrupt that ran the panic handler rather than an exception
    # where a call into code outside the traced range goes, from the auipc or lui and jalr of the call
    untraced_dest: CodePlace | None = None

    def to_dict(self):
        data = drop_none(
            {
                'id': self.id,
                'kind': self.kind,
                'depth': self.depth,
                'instructions': self.instructions,
                'site': self.site.to_dict() if self.site else None,
                'dest': self.dest.to_dict() if self.dest else None,
                'untraced_dest': self.untraced_dest.to_dict() if self.untraced_dest else None,
                'cause': self.cause,
                'interrupt': self.interrupt or None,
                'tval': hex_or_none(self.tval),
                'detail': self.detail,
                'count': self.count,
            }
        )
        if self.kind == TRACE_LOOP:
            data['body'] = [e.to_dict() for e in self.body]
        return data


def trace_steps(entries: Iterable[TraceEntry]) -> Iterator[TraceEntry]:
    """Every step in order, with the last pass of each loop in place of the loop."""
    for entry in entries:
        if entry.kind == TRACE_LOOP:
            yield from trace_steps(entry.body)
        else:
            yield entry


def all_trace_entries(entries: Iterable[TraceEntry]) -> Iterator[TraceEntry]:
    """Every entry, the loops as well as the steps inside them."""
    for entry in entries:
        yield entry
        yield from all_trace_entries(entry.body)


@dataclass
class TraceFrame:
    """
    One frame of the call stack the hardware trace shows at the fault. It is a call, or an
    interrupt or ecall, that the trace shows entered and not returned from.
    """

    id: str
    kind: str  # call, interrupt or ecall
    site: CodePlace | None = None  # the call instruction or the instruction the trap was taken at, or None for a call from untraced code
    returns_to: int | None = None  # where the frame returns to, which a backtrace shows as the pc of the frame below
    cause: int | None = None  # mcause code of an interrupt or ecall
    unsure: bool = False  # a trap handler that ran the scheduler resumed this frame, so it can belong to another task
    # sp at the call, which the frame of the callee starts below, or None when the trace does not show it
    sp: int | None = None

    def to_dict(self):
        return drop_none(
            {
                'id': self.id,
                'kind': self.kind,
                'site': self.site.to_dict() if self.site else None,
                'returns_to': hex_or_none(self.returns_to),
                'cause': self.cause,
                'unsure': self.unsure or None,
                'sp': hex_or_none(self.sp),
            }
        )


@dataclass
class TraceBranch:
    """A conditional branch the function the fault is in ran, the last time it ran it."""

    site: CodePlace
    taken: bool

    def to_dict(self):
        return {'site': self.site.to_dict(), 'taken': self.taken}


@dataclass
class TraceLoop:
    """
    The loop the code ran in, without leaving it, up to the fault. It runs from start,
    where a jump or branch back goes, to end, that jump, and includes the calls it makes.
    """

    start: CodePlace
    end: CodePlace
    instructions: int
    passes: int  # jumps back to start
    whole: bool  # the loop goes back to the oldest instruction the trace shows without loss, so it may have run longer

    def to_dict(self):
        return {
            'start': self.start.to_dict(),
            'end': self.end.to_dict(),
            'instructions': self.instructions,
            'passes': self.passes,
            'whole': self.whole,
        }


@dataclass
class OriginStep:
    """
    Where one register got the value an instruction used, by the instruction the
    hardware trace shows last writing it. The first step of a walk is the register
    the fault depends on. Sources are the steps of the registers a value was computed from.
    """

    id: str
    register: str
    kind: str  # set, copied, computed, loaded, linked, read, written, pointer or unknown
    value: int | None = None  # as the instruction that used it read it
    site: CodePlace | None = None  # the instruction that wrote the value, or the one the walk stopped at
    use: CodePlace | None = None  # the instruction that used the value
    instruction: str | None = None  # the writer as objdump prints it
    address: int | None = None  # where a load read the value
    symbol: str | None = None  # the variable at address, like 's_ptr' or 's_table+8'
    area_id: str | None = None  # the memory area address is in, such as a task stack
    store: CodePlace | None = None  # the store that wrote the bytes a load read, and the step of its register is the source
    store_instruction: str | None = None
    relation: str | None = None  # callee or caller, saying the writer ran in a function the use returned from, or called
    sources: list[str] = field(default_factory=list)  # ids of the steps of the registers the value was computed from
    crossed: list[str] = field(default_factory=list)  # events the trace does not prove the value survived, see origin_types.py
    stop: str | None = None  # why no writer was found when kind is unknown, see origin_types.py
    detail: str | None = None  # the unsupported instruction, or the reason of the gap the walk stopped at
    # the variable the value is the address of, like 's_buf' or 's_table+8', where this step formed the value the fault used
    value_symbol: str | None = None

    def to_dict(self):
        return drop_none(
            {
                'id': self.id,
                'register': self.register,
                'kind': self.kind,
                'value': hex_or_none(self.value),
                'site': self.site.to_dict() if self.site else None,
                'use': self.use.to_dict() if self.use else None,
                'instruction': self.instruction,
                'address': hex_or_none(self.address),
                'symbol': self.symbol,
                'area_id': self.area_id,
                'store': self.store.to_dict() if self.store else None,
                'store_instruction': self.store_instruction,
                'relation': self.relation,
                'sources': list(self.sources) or None,
                'crossed': list(self.crossed) or None,
                'stop': self.stop,
                'detail': self.detail,
                'value_symbol': self.value_symbol,
            }
        )


# TraceCore.anchor values
ANCHOR_MATCH = 'match'
ANCHOR_MISMATCH = 'mismatch'
ANCHOR_NO_FAULT = 'no_fault'


@dataclass
class TraceCore:
    """The trace of one core. The fields after crashed are set only when the trace was decoded."""

    id: str
    core: int
    buffer: bool  # the core dump holds a trace buffer for this core
    state: str  # snapshot state from the note, for example frozen
    flags: list[str] = field(default_factory=list)  # buffer quality from the note, for example fifo_overflow
    crashed: bool = False
    instructions: int | None = None  # retired up to the fault, or to the end of the trace
    without_loss: int | None = None  # retired since the last loss of trace, up to the fault
    anchor: str | None = None  # match, mismatch or no_fault, for the crashed core
    mismatches: list[str] = field(default_factory=list)  # what differs from the exception frame, out of mcause, mepc and mtval
    end: CodePlace | None = None  # the last instruction the trace shows, for the other cores
    omitted: int | None = None  # older history steps left out of history
    history: list[TraceEntry] = field(default_factory=list)
    # where the register the fault depends on got its value, for a crashed core with a matching anchor
    origin: list[OriginStep] = field(default_factory=list)
    # for the crashed core, the load or store of a bus error the CPU took after it, and that instruction as objdump prints it
    access: CodePlace | None = None
    access_instruction: str | None = None
    # for the crashed core, the call stack at the fault, newest frame first, as far as the trace shows it
    stack: list[TraceFrame] = field(default_factory=list)
    # for a crashed core with a matching anchor, the branches the function the fault is in ran since it was called, oldest first
    branches: list[TraceBranch] = field(default_factory=list)
    # for the crashed core, the loop it ran in up to the fault
    loop: TraceLoop | None = None

    def fault(self) -> TraceEntry | None:
        """The exception, or the interrupt that ran the panic handler, the history of the crashed core ends at."""
        return self.history[-1] if self.history and self.history[-1].kind == TRACE_FAULT else None

    def to_dict(self):
        data = drop_none(
            {
                'id': self.id,
                'core': self.core,
                'buffer': self.buffer,
                'state': self.state,
                'flags': list(self.flags),
                'crashed': self.crashed,
                'instructions': self.instructions,
                'without_loss': self.without_loss,
                'anchor': self.anchor,
                'mismatches': list(self.mismatches) if self.anchor == ANCHOR_MISMATCH else None,
                'end': self.end.to_dict() if self.end else None,
                'omitted': self.omitted,
                'access': self.access.to_dict() if self.access else None,
                'access_instruction': self.access_instruction,
            }
        )
        if self.instructions is not None and self.crashed:
            data['history'] = [e.to_dict() for e in self.history]
        if self.origin:
            data['origin'] = [s.to_dict() for s in self.origin]
        if self.stack:
            data['stack'] = [f.to_dict() for f in self.stack]
        if self.branches:
            data['branches'] = [b.to_dict() for b in self.branches]
        if self.loop is not None:
            data['loop'] = self.loop.to_dict()
        return data


# TraceInfo.status values
TRACE_NO_NOTE = 'no_note'
TRACE_BAD_NOTE = 'bad_note'
TRACE_ELF_MISMATCH = 'elf_mismatch'
TRACE_NO_DECODER = 'no_decoder'
TRACE_FAILED = 'failed'
TRACE_DECODED = 'decoded'


@dataclass
class TraceInfo:
    """The hardware trace the core dump holds. The note fields come without decoding."""

    status: str  # no_note, bad_note, elf_mismatch, no_decoder, failed or decoded
    elf_match: str | None = None  # match, mismatch or not_recorded, for the ELF SHA-256 in the note against the ELF
    capture_reason: str | None = None  # why the trace stopped, one value for all cores
    cores: list[TraceCore] = field(default_factory=list)

    def crashed_core(self) -> TraceCore | None:
        return next((c for c in self.cores if c.crashed), None)

    def to_dict(self):
        return drop_none(
            {
                'status': self.status,
                'elf_match': self.elf_match,
                'capture_reason': self.capture_reason,
                'cores': [c.to_dict() for c in self.cores],
            }
        )


class Warn:
    """Warning codes. Rules match warnings by code, so each one is spelled only here."""

    ELF_NOT_CHECKED = 'elf_not_checked'
    BIN_NO_PANIC_REASON = 'bin_no_panic_reason'
    NO_ROM_ELF = 'no_rom_elf'
    ROM_ELF_MISMATCH = 'rom_elf_mismatch'
    ROM_ELF_FAILED = 'rom_elf_failed'
    BAD_TASK_INFO = 'bad_task_info'
    BAD_TASK_REGS = 'bad_task_regs'
    TASK_DAMAGED = 'task_damaged'
    NO_CRASHED_TASK = 'no_crashed_task'
    CRASHED_TASK_SKIPPED = 'crashed_task_skipped'
    CRASHED_TASK_MISSING = 'crashed_task_missing'
    NO_ISR_FLAG = 'no_isr_flag'
    NO_EXCEPTION_FRAME = 'no_exception_frame'
    NO_CRASH_REASON = 'no_crash_reason'
    GDB_NOT_FOUND = 'gdb_not_found'
    GDB_FAILED = 'gdb_failed'
    NO_GDB_THREADS = 'no_gdb_threads'
    NO_FRAMES = 'no_frames'
    FRAMES_TRUNCATED = 'frames_truncated'
    NO_STACK_INFO = 'no_stack_info'
    TRACE_BAD_NOTE = 'trace_bad_note'
    TRACE_ELF_MISMATCH = 'trace_elf_mismatch'
    TRACE_FAILED = 'trace_failed'
    # passed on from esp-riscv-trace while it reads the capture
    TRACE_DECODER = 'trace_decoder'
    TRACE_ORIGIN_FAILED = 'trace_origin_failed'


@dataclass
class ReportWarning:
    id: str
    code: str
    message: str
    ids: list[str] = field(default_factory=list)

    def to_dict(self):
        return {'id': self.id, 'code': self.code, 'message': self.message, 'ids': list(self.ids)}


@dataclass
class AnalysisReport:
    input: InputInfo
    target: TargetInfo
    elf: ElfInfo
    crash: CrashInfo
    rom: RomInfo | None = None
    tasks: list[Task] = field(default_factory=list)
    memory_areas: list[MemoryArea] = field(default_factory=list)
    facts: list[Fact] = field(default_factory=list)
    checks: list[CheckResult] = field(default_factory=list)
    disassembly: Disassembly | None = None
    # Filled by the collector, so None only in a report built without it
    trace: TraceInfo | None = None
    warnings: list[ReportWarning] = field(default_factory=list)

    def warn(self, code: str, message: str, ids: list[str] | None = None) -> None:
        self.warnings.append(ReportWarning(f'warning:{len(self.warnings)}', code, message, ids or []))

    def crashed_task(self) -> Task | None:
        """The task that crashed, or None when the core dump does not say which one."""
        return next((t for t in self.tasks if t.crashed), None)

    def crashed_frame(self, index: int = 0) -> Frame | None:
        """
        Backtrace frame *index* of the crashed task, or None when it is not there.

        Frame 0 is where the CPU faulted and frame 1 is its caller. This selects by
        backtrace position, unlike the summary window, which picks the frame closest
        to a disassembly address.
        """
        task = self.crashed_task()
        return task.frames[index] if task is not None and len(task.frames) > index else None

    def area_at(self, addr: int) -> MemoryArea | None:
        """The memory area of the core dump that holds addr, or None."""
        return next((a for a in self.memory_areas if a.contains(addr)), None)

    def all_ids(self) -> set:
        ids = {t.id for t in self.tasks}
        ids.update(f.id for t in self.tasks for f in t.frames)
        ids.update(a.id for a in self.memory_areas)
        ids.update(f.id for f in self.facts)
        ids.update(w.id for w in self.warnings)
        if self.trace is not None:
            ids.update(c.id for c in self.trace.cores)
            ids.update(e.id for c in self.trace.cores for e in all_trace_entries(c.history))
            ids.update(s.id for c in self.trace.cores for s in c.origin)
            ids.update(f.id for c in self.trace.cores for f in c.stack)
        return ids

    def to_dict(self) -> dict[str, Any]:
        return {
            'report_version': REPORT_VERSION,
            'input': self.input.to_dict(),
            'target': self.target.to_dict(),
            'elf': self.elf.to_dict(),
            'crash': self.crash.to_dict(),
            **({'rom': self.rom.to_dict()} if self.rom else {}),
            'tasks': [t.to_dict() for t in self.tasks],
            'memory_areas': [a.to_dict() for a in self.memory_areas],
            'facts': [f.to_dict() for f in self.facts],
            'checks': [c.to_dict() for c in self.checks],
            **({'disassembly': self.disassembly.to_dict()} if self.disassembly else {}),
            **({'trace': self.trace.to_dict()} if self.trace else {}),
            'warnings': [w.to_dict() for w in self.warnings],
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2) + '\n'

    def write_json(self, path: str) -> None:
        """Write the report to path, only once all of it is ready, so a failed run leaves no file."""
        tmp_path = None
        try:
            directory = os.path.dirname(os.path.abspath(path))
            prefix = f'.{os.path.basename(path)}.'
            with tempfile.NamedTemporaryFile('w', encoding='utf-8', dir=directory, prefix=prefix, suffix='.tmp', delete=False) as f:
                tmp_path = f.name
                f.write(self.to_json())
            os.replace(tmp_path, path)
        finally:
            if tmp_path is not None and os.path.exists(tmp_path):
                os.remove(tmp_path)
