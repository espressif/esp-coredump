#
# SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
#
# SPDX-License-Identifier: Apache-2.0
#
"""
Rule (RISC-V): tell a write below sp from a stack that ran out, at the FreeRTOS
end-of-stack watchpoint.

A store that hits the watched end of the stack while sp is still above it wrote through
a pointer below sp, and the stack itself did not run out.
"""

from __future__ import annotations

from .. import riscv
from ..report import AnalysisReport, Fact
from .base import Rule, get_fact
from .breakpoint import stack_watch_task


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
        if start is None or end is None:
            return []
        name = task.name or task.id
        evidence = [mcause.id, sp.id, task.id]
        store = _watched_store(report, mcause)
        if store is None:
            return []
        address, ids = store
        evidence += ids
        if address < sp.value and start <= sp.value < end:
            return [self.confirmed(_below_sp_text(name, sp.value, address, start), evidence, value='write_below_sp')]
        return []


def _watched_store(report: AnalysisReport, mcause: Fact) -> tuple[int, list[str]] | None:
    """The address a store wrote in the watched area at the start of the crashed task's stack, and the facts that show it."""
    insn = get_fact(report, 'fact:pc-instruction')
    mtval = get_fact(report, 'fact:mtval')
    if mcause.value != riscv.MCAUSE_BREAKPOINT or insn is None or mtval is None:
        return None
    if riscv.instruction_kind(insn.value) != 'store' or stack_watch_task(report, mtval.value) is None:
        return None
    return mtval.value, [insn.id, mtval.id]


def _below_sp_text(name: str, sp: int, address: int, start: int) -> str:
    return (
        f'The stack did not run out, because sp is 0x{sp:08x}, {sp - address} bytes above the address the store wrote, and task '
        f"'{name}' had {sp - start} bytes of stack free below sp. The store wrote through a "
        'pointer below sp, into stack memory no frame uses. Check how the code computes that address, for example a '
        'loop or an index that runs below the start of a local array.'
    )
