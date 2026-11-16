#
# SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
#
# SPDX-License-Identifier: Apache-2.0
#
"""
Rule (RISC-V): tell how the stack ran out, at the FreeRTOS end-of-stack watchpoint or
the hardware stack guard.

A store that hits the watched end of the stack while sp is still above it wrote through
a pointer below sp, and the stack itself did not run out. Otherwise the hardware trace
that ends in this crash shows the frames on the stack. The sp of each call is worked
back from the saved sp through the stack adjustments the trace shows, which gives the
size of each frame. The rule names a recursion or a frame that takes half of the stack
or more. Else it lists the functions whose frames take the most, and says when a
recursion goes on in the older frames the trace does not show. In an interrupt, or with
sp above the stack of the task, the frames are on another stack, and the rule says
nothing.
"""

from __future__ import annotations

from dataclasses import dataclass
from itertools import groupby

from .. import riscv
from ..report import AnalysisReport, Fact, TraceCore, TraceFrame
from .base import Rule, get_fact, join_and, place_name
from .breakpoint import stack_watch_task
from .trace import anchored_core

# Nested frames of one function that count as a recursion
MIN_RECURSION = 3
# Functions the finding lists when no recursion or large frame explains the overflow
LISTED_FUNCTIONS = 3


@dataclass
class _Frame:
    """A frame on the stack, with its function, the stack it takes and the call that entered it."""

    function: str | None
    low: int  # sp at the call the frame made, or at the fault for the newest frame
    high: int  # sp at the call that entered it
    call: TraceFrame

    @property
    def size(self) -> int:
        return self.high - self.low


class StackOverflowRule(Rule):
    id = 'stack-overflow.v1'
    architectures = ('riscv',)

    def run(self, report):
        mcause = get_fact(report, 'fact:mcause')
        sp = get_fact(report, 'fact:crashed-sp')
        task = report.crashed_task()
        if report.crash.kind == 'software_panic' or mcause is None or sp is None or task is None:
            return []
        start, end = task.stack.start, task.stack.end
        # in an interrupt sp is on the interrupt stack, whose bounds the report does not have.
        # Only BIN dumps lack the flag, and they hold no trace.
        if start is None or end is None or report.crash.in_interrupt or sp.value > end:
            return []
        name, size = task.name or task.id, end - start
        evidence = [mcause.id, sp.id, task.id]
        if mcause.value == riscv.MCAUSE_STACK_PROTECTION:
            when = 'when the stack guard fired'
        else:
            store = _watched_store(report, mcause)
            if store is None:
                return []
            address, ids = store
            evidence += ids
            if address < sp.value:
                return [self.confirmed(_below_sp_text(name, sp.value, address, start), evidence, value='write_below_sp')]
            when = 'when the store reached the end of the stack'
        core = anchored_core(report)
        if core is None:
            return []
        frames = _frames(core, sp.value)
        if not frames:
            return []
        evidence.append(core.id)
        run = _recursion(frames)
        if run is not None and 2 * sum(f.size for f in run) >= size:
            return [self.confirmed(_recursion_text(run, name, size), evidence + [run[0].call.id, run[-1].call.id], value='recursion')]
        big = max(frames, key=lambda f: f.size)
        if 2 * big.size >= size:
            return [self.confirmed(_large_frame_text(frames, big, name, size, when), evidence + [big.call.id], value='large_frame')]
        largest = sorted(_by_function(frames), key=lambda g: sum(f.size for f in g), reverse=True)[:LISTED_FUNCTIONS]
        cited = dict.fromkeys(f.call.id for group in largest for f in (group[0], group[-1]))
        return [self.found(_deep_calls_text(frames, largest, name, size, end), evidence + list(cited), value='deep_calls')]


def _watched_store(report: AnalysisReport, mcause: Fact) -> tuple[int, list[str]] | None:
    """The address a store wrote in the watched area at the start of the crashed task's stack, and the facts that show it."""
    insn = get_fact(report, 'fact:pc-instruction')
    mtval = get_fact(report, 'fact:mtval')
    if mcause.value != riscv.MCAUSE_BREAKPOINT or insn is None or mtval is None:
        return None
    if riscv.instruction_kind(insn.value) != 'store' or stack_watch_task(report, mtval.value) is None:
        return None
    return mtval.value, [insn.id, mtval.id]


def _frames(core: TraceCore, sp: int) -> list[_Frame]:
    """The frames on the stack, newest first, as far as the trace shows the sp of their calls."""
    fault = core.fault()
    callee = fault.site.function if fault is not None and fault.site is not None else None
    frames: list[_Frame] = []
    low = sp
    for call in core.stack:
        if call.sp is None:
            break
        frames.append(_Frame(callee, low, call.sp, call))
        low = call.sp
        callee = call.site.function if call.site is not None else None
    return frames


def _by_function(frames: list[_Frame]) -> list[list[_Frame]]:
    """The frames of each function, newest first, with each frame of a function with no name on its own."""
    groups: dict[str, list[_Frame]] = {}
    for frame in frames:
        groups.setdefault(frame.function or frame.call.id, []).append(frame)
    return list(groups.values())


def _recursion(frames: list[_Frame]) -> list[_Frame] | None:
    """The longest run of nested frames of one function, when it has MIN_RECURSION frames or more."""
    runs = [list(group) for function, group in groupby(frames, key=lambda f: f.function) if function is not None]
    best = max(runs, key=len, default=None)
    return best if best is not None and len(best) >= MIN_RECURSION else None


def _below_sp_text(name: str, sp: int, address: int, start: int) -> str:
    return (
        f'The stack did not run out, because sp is 0x{sp:08x}, {sp - address} bytes above the address the store wrote, and task '
        f"'{name}' had {sp - start} bytes of stack free below sp. The store wrote through a "
        'pointer below sp, into stack memory no frame uses. Check how the code computes that address, for example a '
        'loop or an index that runs below the start of a local array.'
    )


def _recursion_text(run: list[_Frame], name: str, size: int) -> str:
    sizes = sorted({f.size for f in run})
    each = f', {sizes[0]} bytes each' if len(sizes) == 1 else f', {sizes[0]} to {sizes[-1]} bytes each'
    return (
        f"The stack of task '{name}' ran out in a recursion of {_function(run[0])}. The hardware trace shows {len(run)} nested "
        f'calls of it that had not returned, the oldest {_site(run[-1].call)}{each}. Together they take '
        f'{sum(f.size for f in run)} of the {size} bytes of the stack.'
    )


def _large_frame_text(frames: list[_Frame], big: _Frame, name: str, size: int, when: str) -> str:
    k = frames.index(big)
    whole = 'more than the whole' if big.size > size else 'half or more of the'
    at = when if k == 0 else f'at its call {_site(frames[k - 1].call)}'
    return (
        f"{_function(big)} lowered sp by {big.size} bytes, {whole} {size}-byte stack of task '{name}'. The hardware "
        f'trace shows the call {_site(big.call)} with sp 0x{big.high:08x}, and sp was 0x{big.low:08x} {at}. Its local '
        'variables need a larger stack, or memory that is not on the stack.'
    )


def _deep_calls_text(frames: list[_Frame], largest: list[list[_Frame]], name: str, size: int, end: int) -> str:
    names = [_group_text(group) for group in largest]
    listed = ('is ' if len(names) == 1 else 'are ') + join_and(names)
    used = sum(f.size for f in frames)
    text = f"The hardware trace shows the {len(frames)} newest frames on the stack of task '{name}', {used} of its {size} bytes. The largest {listed}."
    oldest = frames[-1]
    if oldest.high < end:
        text += f' Older frames, which the trace does not show, take the {end - oldest.high} bytes above them.'
        caller = oldest.call.site.function if oldest.call.site is not None else None
        if oldest.function is not None and caller == oldest.function:
            function = _function(oldest)
            text += f' The oldest frame the trace shows is {function}, called from {function}, so a recursion of {function} goes on in those older frames.'
    return text


def _group_text(group: list[_Frame]) -> str:
    used = sum(f.size for f in group)
    return f'{_function(group[0])} ({used} bytes)' if len(group) == 1 else f'{_function(group[0])} ({len(group)} frames, {used} bytes)'


def _function(frame: _Frame) -> str:
    return f'{frame.function}()' if frame.function else 'a function with no name'


def _site(call: TraceFrame) -> str:
    """Where a call was made, like 'from f() at main/app.c:12'."""
    return 'from untraced code' if call.site is None else 'from ' + place_name(call.site, ' at {}')
