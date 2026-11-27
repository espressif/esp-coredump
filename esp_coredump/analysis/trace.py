#
# SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
#
# SPDX-License-Identifier: Apache-2.0
#
"""
Read the hardware instruction trace a core dump holds.

The trace note says which cores have a trace buffer and which ELF recorded it.
esp-riscv-trace reads the note and decodes the buffers. esp-coredump installs it on
Python 3.11 or newer, and nothing else in the report depends on it. A trace that
cannot be read leaves the rest of the report as it is.
"""

from __future__ import annotations

import itertools
from dataclasses import replace
from typing import Any, Callable, Iterator, TypeVar

from . import origin_types
from .paths import short_path, short_paths_in_text
from .report import (
    ANCHOR_MATCH,
    ANCHOR_MISMATCH,
    ANCHOR_NO_FAULT,
    TRACE_CALL,
    TRACE_DECODED,
    TRACE_ELF_MISMATCH,
    TRACE_ENTRY_KINDS,
    TRACE_FAILED,
    TRACE_FRAME_KINDS,
    TRACE_GAP,
    TRACE_LOOP,
    AnalysisReport,
    CodePlace,
    CrashInfo,
    OriginStep,
    TraceBranch,
    TraceCore,
    TraceEntry,
    TraceFrame,
    TraceInfo,
    TraceLoop,
    Warn,
)
from .riscv import BUS_ERROR_CAUSES, CACHE_ERROR_CAUSES, INSTRUCTION_FETCH_CAUSES, MCAUSE_CACHE_ERROR, STORE_CAUSES, panic_interrupt, reg_name
from .sections import code_section

# History steps the report keeps. The summary shows the newest of them.
REPORT_HISTORY_STEPS = 64
# The report already says what a missing ROM ELF means, so the decoder need not say it again
ROM_WARNINGS = (Warn.NO_ROM_ELF, Warn.ROM_ELF_MISMATCH, Warn.ROM_ELF_FAILED)

T = TypeVar('T')


def load_decoder() -> Any:
    """The esp_riscv_trace module, or None when it cannot be imported."""
    try:
        import esp_riscv_trace
    except Exception:
        # not installed, or this Python is older than it supports
        return None
    return esp_riscv_trace


def trace_from_note(note: tuple[Any, list[Any]], app_sha256: bytes, crashed_core: int | None) -> TraceInfo:
    """
    What the trace note says, from the header and core records esp-riscv-trace parsed.
    The status is elf_mismatch, or failed until decode_trace decodes the buffers, so a
    trace that stops being read early reads as failed.
    """
    from esp_riscv_trace import CaptureReason, ElfShaStatus, State, compare_elf_sha

    header, records = note
    sha = compare_elf_sha(header.app_elf_sha256, header.app_elf_sha256_size, app_sha256)
    elf_match = {ElfShaStatus.MATCH: 'match', ElfShaStatus.MISMATCH: 'mismatch', ElfShaStatus.NO_SNAPSHOT_HASH: 'not_recorded'}[sha]
    cores = [
        TraceCore(
            id=f'trace:{r.core_id}',
            core=r.core_id,
            buffer=r.has_segment(),
            state=_enum_name(State, r.state),
            flags=_quality_flags(r),
            crashed=r.core_id == crashed_core,
        )
        for r in records
    ]
    status = TRACE_ELF_MISMATCH if elf_match == 'mismatch' else TRACE_FAILED
    return TraceInfo(status, elf_match, _enum_name(CaptureReason, header.capture_reason), cores)


def warn_failed(report: AnalysisReport, error: Exception) -> None:
    """Warn that esp-riscv-trace could not read the trace."""
    report.warn(Warn.TRACE_FAILED, short_paths_in_text(f'The hardware trace could not be decoded ({error})'))


def _enum_name(cls: Any, value: int) -> str:
    """The lower-case name of a note value, or the number when esp-riscv-trace does not know it."""
    try:
        return str(cls(value).name.lower())
    except ValueError:
        return str(value)


def _quality_flags(record: Any) -> list[str]:
    """The buffer quality a core record shows, named as esp-riscv-trace names it when it prints the note."""
    flags = []
    if not record.head_valid:
        flags.append('head_invalid')
    if record.memory_full:
        flags.append('memory_full')
    if record.fifo_overflow:
        flags.append('fifo_overflow')
    if record.has_segment() and not record.fifo_empty:
        flags.append('fifo_not_empty')
    return flags


def decode_trace(
    report: AnalysisReport,
    info: TraceInfo,
    core_elf_path: str,
    elf_path: str,
    rom_elf_path: str | None,
    mtval: int | None,
    steps: int = REPORT_HISTORY_STEPS,
) -> None:
    """
    Decode the trace buffers with esp-riscv-trace and fill in the cores of info.
    Never raises. A decoder that fails leaves a warning, the note fields and the failed status.
    """
    try:
        decoder = load_decoder()
        walks = _same_limits(report)
        with decoder.open_capture(core_elf_path, elf=elf_path, rom_elf=rom_elf_path) as capture:

            def data(address: int | None) -> str | None:
                return None if address is None else capture.data_at(address)

            context = _Context(decoder, report, capture, _Places(report, capture, data), data, walks)
            decoded = _read_capture(context, info, mtval, steps)
            messages = list(capture.warnings)
    except Exception as e:
        warn_failed(report, e)
        return
    info.cores = [replace(c, **decoded[c.core]) if c.core in decoded else c for c in info.cores]
    info.status = TRACE_DECODED
    rom_known = any(w.code in ROM_WARNINGS for w in report.warnings)
    for message in messages:
        if rom_known and 'ROM ELF' in message:
            continue
        report.warn(Warn.TRACE_DECODER, short_paths_in_text(f'esp-riscv-trace warns that {message}'))


class _Context:
    """What reading one capture needs."""

    def __init__(
        self,
        decoder: Any,
        report: AnalysisReport,
        capture: Any,
        places: _Places,
        data_at: Callable[[int | None], str | None],
        walks: bool,
    ) -> None:
        self.decoder = decoder
        self.report = report
        self.capture = capture
        self.places = places
        self.data_at = data_at
        # whether the walks of the fault window may run, see _same_limits
        self.walks = walks


def _same_limits(report: AnalysisReport) -> bool:
    """
    Whether esp-riscv-trace walks with the limits the report text gives. When it does not,
    one warning says that the walks are left out.
    """
    from esp_riscv_trace.analysis import origin

    if (origin.WINDOW_EVENTS, origin.MAX_STEPS) == (origin_types.WINDOW_EVENTS, origin_types.MAX_STEPS):
        return True
    report.warn(
        Warn.TRACE_ORIGIN_FAILED,
        'esp-riscv-trace walks the hardware trace with other limits than this report describes, so the origin of the '
        'register the fault depends on, the sp of the calls and the branches before the fault are left out.',
    )
    return False


def _read_capture(context: _Context, info: TraceInfo, mtval: int | None, steps: int) -> dict[int, dict[str, Any]]:
    """The decoded fields of each core that has a buffer, by core number."""
    sources = {c.core_id: c for c in context.capture.cores}
    decoded = {}
    for core in info.cores:
        source = sources.get(core.core)
        if source is None:
            continue
        if core.crashed:
            decoded[core.core] = _crashed_core(context, source, core.id, mtval, steps)
        else:
            decoded[core.core] = _other_core(context.decoder, source, context.places)
    return decoded


def _crashed_core(context: _Context, source: Any, prefix: str, mtval: int | None, steps: int) -> dict[str, Any]:
    """
    The history up to the first exception, or to the interrupt that ran the panic handler,
    whether it is the crash, and if it is an exception the origin of its register.
    """
    decoder = context.decoder
    crash = context.report.crash
    panic = panic_interrupt(crash.mcause, context.report.target.chip)
    ends = () if panic is None else (panic,)
    image = context.capture.image
    history_builder = decoder.HistoryBuilder(image, end_interrupts=ends)
    window_builder = decoder.FaultWindowBuilder(image, end_interrupts=ends)
    for event in source.events():
        history_builder.push(event)
        window_builder.push(event)
        if history_builder.done:
            break
    history = history_builder.close(last=steps)
    window = window_builder.close()
    ids = itertools.count()
    entries = [_entry(decoder, item, prefix, ids, context.places) for item in history.items]
    fault = entries[-1] if history.fault is not None else None
    anchor, mismatches = _anchor(fault, crash, mtval, panic)
    report = context.report
    stack = history.stack if fault is not None else ()
    access = None
    found: list[OriginStep] = []
    sps: list[int | None] = [None] * len(stack)
    branches: list[TraceBranch] = []
    if context.walks and fault is not None:
        walk = _Walk(context, window)
        saved, site = crash.pc, fault.site
        if not fault.interrupt and mismatches == ['mepc'] and saved is not None:
            if _follow(report, 'The register the fault depends on', lambda: walk.bus_error(fault, saved), False):
                anchor, mismatches = ANCHOR_MATCH, []
        if anchor == ANCHOR_MATCH:
            # an interrupt uses no register, so there is no origin to follow
            if not fault.interrupt and not _cache_error_fetch(report, fault):
                found = _follow(report, 'The register the fault depends on', lambda: _origin(context, prefix, walk), found)
            if stack:
                sps = _follow(report, 'The sp of the calls', lambda: _frame_sps(stack, walk.stack_calls()), sps)
            if site is not None:
                branches = _follow(report, 'The branches before the fault', lambda: walk.branches(context, site.pc), branches)
        access = walk.access
    loop = None
    if fault is not None and history.loop is not None:
        start, end = context.places(history.loop.start), context.places(history.loop.end)
        assert start is not None and end is not None
        loop = TraceLoop(start, end, history.loop.instructions, history.loop.passes, history.loop.whole)
    return {
        'instructions': history.instructions,
        'without_loss': history.since_loss,
        'anchor': anchor,
        'mismatches': mismatches,
        'omitted': history.omitted,
        'history': entries,
        'origin': found,
        'access': context.places(access.pc) if access is not None else None,
        'access_instruction': access.instruction if access is not None else None,
        'stack': _frames(context, prefix, stack, sps),
        'branches': branches,
        'loop': loop,
    }


def _follow(report: AnalysisReport, what: str, walk: Callable[[], T], default: T) -> T:
    """Run one walk of the fault window, and warn and return default when it fails. The history stays evidence when a walk has a bug."""
    try:
        return walk()
    except Exception as e:
        report.warn(Warn.TRACE_ORIGIN_FAILED, f'{what} could not be followed through the hardware trace ({e!r})')
        return default


def _frames(context: _Context, prefix: str, stack: Any, sps: list[int | None]) -> list[TraceFrame]:
    """
    The history stack as report frames, newest first. It ends before a frame kind this
    report has no name for, so the frames older than that read as not in the trace.
    """
    frames = []
    for n, (frame, sp) in enumerate(zip(stack, sps)):
        if frame.kind.value not in TRACE_FRAME_KINDS:
            break
        frames.append(TraceFrame(f'{prefix}:s{n}', frame.kind.value, context.places(frame.pc), frame.returns_to, frame.cause, frame.unsure, sp))
    return frames


def _frame_sps(stack: Any, calls: list[tuple[int, int]]) -> list[int | None]:
    """The sp at the call of each frame of the history stack, as far as the walk back from the fault matches its calls."""
    sps: list[int | None] = [None] * len(stack)
    for n, (frame, call) in enumerate(zip(stack, calls)):
        if frame.kind.value != TRACE_CALL or frame.pc != call[0]:
            break
        sps[n] = call[1]
    return sps


class _Walk:
    """The window up to the fault trap and the registers the trap handler saved."""

    def __init__(self, context: _Context, window: Any) -> None:
        task = context.report.crashed_task()
        registers = task.registers if task is not None else {}
        self.window = window
        self.frame = {n: registers[reg_name(n)] for n in range(1, 32) if reg_name(n) in registers}
        self.access: Any = None

    def bus_error(self, fault: TraceEntry, saved: int) -> bool:
        """
        Whether the fault is a bus error the CPU took after the load or store that caused
        it, where the trace and the exception frame differ only in mepc. The trace shows
        that access, at the address mtval holds. ESP-IDF saves its pc as mepc, or the frame
        keeps where the CPU took the exception, a few instructions after the trap the trace
        shows. The registers those instructions write are left out of the frame.
        """
        if fault.cause not in BUS_ERROR_CAUSES or fault.tval is None or fault.site is None:
            return False
        unsure = self.window.unsure_writes(fault.site.pc, saved)
        if unsure is None:
            return False
        frame = {n: v for n, v in self.frame.items() if n not in unsure}
        access = self.window.bus_access(frame, address=fault.tval, store=fault.cause in STORE_CAUSES)
        if access is None or (saved < fault.site.pc and saved != access.pc):
            return False
        self.frame, self.access = frame, access
        return True

    def stack_calls(self) -> list[tuple[int, int]]:
        """The calls not returned from at the fault, newest first, with the sp at each."""
        return [(call.pc, call.sp) for call in self.window.stack_calls(self.frame)]

    def branches(self, context: _Context, fault_pc: int) -> list[TraceBranch]:
        """The branches the function that holds fault_pc ran since it was called, oldest first."""
        image = context.capture.image
        function = image.symbol_at(fault_pc) if image is not None else None
        if function is None:
            return []
        symbol_at = image.symbol_at
        branches = []
        for outcome in self.window.branches(lambda pc: symbol_at(pc) == function):
            site = context.places(outcome.pc)
            assert site is not None
            branches.append(TraceBranch(site, outcome.taken))
        return branches


def _origin(context: _Context, prefix: str, walk: _Walk) -> list[OriginStep]:
    """Where the register the fault depends on got its value, as report steps."""
    root = walk.window.origin(walk.frame, access=walk.access)
    if root is None:
        return []
    steps = list(root.walk())
    ids = {id(step): f'{prefix}:o{n}' for n, step in enumerate(steps)}
    found = []
    for step in steps:
        # a kind this report does not know is no writer it can vouch for
        kind = _known(step.kind, origin_types.KINDS) or origin_types.UNKNOWN
        area = context.report.area_at(step.address) if step.address is not None else None
        # the step that formed the address the fault went through, not the parts it was formed from
        formed = kind in (origin_types.SET, origin_types.COMPUTED) and step.value is not None and step.value == root.value
        found.append(
            OriginStep(
                ids[id(step)],
                reg_name(step.reg),
                kind,
                step.value,
                site=context.places(step.pc if step.pc is not None else step.stop_pc),
                use=context.places(step.use_pc),
                instruction=step.instruction,
                address=step.address,
                symbol=context.data_at(step.address),
                area_id=area.id if area is not None else None,
                store=context.places(step.store_pc),
                store_instruction=step.store_instruction,
                relation=_known(step.relation, origin_types.RELATIONS),
                sources=[ids[id(s)] for s in step.sources],
                # a crossing this report does not know still lowers the rating, as a decoder warning does
                crossed=[_known(c, origin_types.CROSSINGS) or origin_types.CROSSED_WARNING for c in step.crossed],
                stop=_known(step.stop, origin_types.STOPS),
                detail=step.detail,
                value_symbol=context.data_at(step.value) if formed else None,
            )
        )
    return found


def _known(member: Any, names: frozenset[str]) -> str | None:
    """The report name of a member of an esp-riscv-trace enum, or None when the report has none for it."""
    if member is None or member.value not in names:
        return None
    return str(member.value)


def _other_core(decoder: Any, source: Any, places: _Places) -> dict[str, Any]:
    """Where the trace of a core that did not crash ends. It is not aligned in time with the crashed core."""
    instructions = 0
    last = None
    for event in source.events():
        if isinstance(event, decoder.TraceInstruction):
            instructions += 1
            last = event.pc
    return {'instructions': instructions, 'end': places(last)}


def _entry(decoder: Any, item: Any, prefix: str, ids: Iterator[int], places: _Places) -> TraceEntry:
    entry_id = f'{prefix}:h{next(ids)}'
    if isinstance(item, decoder.HistoryLoop):
        body = [_entry(decoder, i, prefix, ids, places) for i in item.body]
        return TraceEntry(entry_id, TRACE_LOOP, min(e.depth for e in body), item.instructions, count=item.count, body=body)
    kind, detail = item.kind.value, item.detail or None
    if kind not in TRACE_ENTRY_KINDS:
        # a step this report has no name for reads as a gap, which no rule trusts across
        kind, detail = TRACE_GAP, f'unknown step {kind}'
    # the trace shows dest, while the code of the call tells untraced_dest
    inferred = item.target_inferred
    return TraceEntry(
        entry_id,
        kind,
        item.depth,
        item.instructions,
        site=places(item.pc),
        dest=None if inferred else places(item.target),
        cause=item.cause,
        tval=item.tval,
        detail=detail,
        interrupt=item.interrupt,
        untraced_dest=places(item.target) if inferred else None,
    )


def _cache_error_fetch(report: AnalysisReport, fault: TraceEntry | None) -> bool:
    """
    A fetch of code in the ELF that IDF saved as a cache error. The jump went where
    it was meant to and the cache failed, so where its target came from explains nothing.
    """
    if report.crash.mcause != MCAUSE_CACHE_ERROR or fault is None or fault.site is None:
        return False
    return fault.cause in INSTRUCTION_FETCH_CAUSES and code_section(report, fault.site.pc) is not None


def _same_cause(traced: int, saved: int | None) -> bool:
    """The trace and the exception frame name the same exception. IDF saves some as a cache error."""
    return traced == saved or (saved == MCAUSE_CACHE_ERROR and traced in CACHE_ERROR_CAUSES)


def _anchor(fault: TraceEntry | None, crash: CrashInfo, mtval: int | None, panic: int | None) -> tuple[str, list[str]]:
    """
    Compare the exception the trace ends at with the saved exception frame. panic is the
    interrupt ESP-IDF saved mcause from, which the trace ends at instead.
    """
    if fault is None:
        return ANCHOR_NO_FAULT, []
    mismatches = []
    if fault.cause is None or not (fault.cause == panic if fault.interrupt else _same_cause(fault.cause, crash.mcause)):
        mismatches.append('mcause')
    if fault.site is None or fault.site.pc != crash.pc:
        mismatches.append('mepc')
    # a trace format without tval leaves mtval unchecked
    if fault.tval is not None and fault.tval != mtval:
        mismatches.append('mtval')
    return (ANCHOR_MISMATCH if mismatches else ANCHOR_MATCH), mismatches


class _Places:
    """Function and source line of trace addresses, looked up once each."""

    def __init__(self, report: AnalysisReport, capture: Any, data: Callable[[int | None], str | None]) -> None:
        self.report = report
        self.capture = capture
        self.data = data
        self.cache: dict[int, CodePlace] = {}

    def __call__(self, pc: int | None) -> CodePlace | None:
        if pc is None:
            return None
        if pc not in self.cache:
            self.cache[pc] = self._place(pc)
        return self.cache[pc]

    def _place(self, pc: int) -> CodePlace:
        # line tables hold entries for addresses no code is loaded at, such as 0x4
        if code_section(self.report, pc) is None:
            return CodePlace(pc, data=self.data(pc))
        location = self.capture.resolve(pc)
        return CodePlace(pc, location.function, short_path(location.file), location.line)
