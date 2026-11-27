#
# SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
#
# SPDX-License-Identifier: Apache-2.0
#
"""
Rule (RISC-V): name the call and the register that held the bad function pointer.
The call is the jalr or c.jalr that ends at the return address, which GDB resolves.
Its base register is used only if it still holds the address the CPU faulted on.

Without a trace the result is 'found' rather than 'confirmed'. The register value
matches, but a dump cannot show that this call was the jump that failed. A callee that
overwrites the same register and then jumps through it leaves a return address from
an earlier, successful call and the same matching value. A hardware trace that ends
in this crash shows the jump itself, which makes the result 'confirmed', or shows
another jump, which leaves the call unproven. A jump from code the trace did not record
shows neither, and the result stays 'found'. When it also shows that the code set
the pointer to the address of a variable, the pointer is not corrupted and the code
calls into data.
"""

from __future__ import annotations

from .. import riscv
from ..report import AnalysisReport, OriginStep
from ..sections import app_section_at
from .base import Rule, frame_place, get_fact, place_text
from .origin import caveats, origin_root, value_path
from .trace import anchored_core, fault_jump


class IndirectCallRule(Rule):
    id = 'indirect-call.v1'
    architectures = ('riscv',)

    def run(self, report):
        if report.crash.kind in ('software_panic', 'interrupt'):
            return []
        mcause = get_fact(report, 'fact:mcause')
        pc = get_fact(report, 'fact:pc')
        bad = get_fact(report, 'fact:bad-address')
        if mcause is None or pc is None or bad is None:
            return []
        # only meaningful on a wild jump, where the fault is at the jump target itself
        if mcause.value not in riscv.INSTRUCTION_FETCH_CAUSES or pc.value != bad.value:
            return []
        task = report.crashed_task()
        call_addr = get_fact(report, 'fact:call-address')
        call_insn = get_fact(report, 'fact:call-instruction')
        if task is None or not task.registers or call_addr is None or call_insn is None:
            return []

        rs1, rd, imm = riscv.decode_jalr(call_insn.value)  # type: ignore
        name = riscv.reg_name(rs1)
        # x0 reads as zero and is never saved. For any other base, missing register data must
        # not become a zero value: that would invent a NULL function pointer finding.
        if rs1 and name not in task.registers:
            return []
        value = task.registers[name] if rs1 else 0
        target = pc.value
        # the call wrote the return address to rd, so rs1 == rd no longer holds the pointer
        if rs1 == rd or (value + imm) & ~1 & 0xFFFFFFFF != target:
            return []

        operand = f'{imm}({name})' if imm else name
        # frame 0 is the bad target, frame 1 is the function that made the call
        caller = report.crashed_frame(1)
        place = frame_place(caller)
        where = f' in {place}' if place else ''
        evidence = [mcause.id, pc.id, bad.id, call_addr.id, call_insn.id, task.id]
        if caller is not None:
            evidence.append(caller.id)
        core = anchored_core(report)
        jump = fault_jump(core) if core is not None else None
        # a jump from code the trace did not record has no site, so it does not show which instruction made it
        site = jump.site if jump is not None else None
        if core is not None and jump is not None and site is not None and site.pc != call_addr.value:
            return [
                self.not_enough_data(
                    f'The call that ends at the return address is jalr {operand} at 0x{call_addr.value:08x}{where}, but the '
                    f'hardware trace shows that the jump to 0x{target:08x} was made at 0x{site.pc:08x}, not by this call.',
                    evidence + [core.id, jump.id],
                    subject=name,
                )
            ]

        def said(what: str) -> str:
            return (
                f'{what}. The jalr {operand} at 0x{call_addr.value:08x}{where} jumps through {name}, which holds 0x{value:08x}, the address the CPU faulted on.'
            )

        if core is not None and jump is not None and site is not None:
            evidence += [core.id, jump.id]
            traced = 'The hardware trace shows this jalr as the last instruction before the fault.'
            data = self._data(report, name, value)
            if data is not None:
                path, symbol, section = data
                evidence.extend(s.id for s in path)
                formed = path[-1]
                unproven = caveats(path)
                verdict = 'the pointer is most likely not corrupted' if unproven else 'the pointer is not corrupted'
                text = ' '.join(
                    [
                        f'{said("A function pointer to data was called")} {traced} It also shows that the code set {name} to the address '
                        f'of {symbol}, by {formed.instruction} at {place_text(formed.site)}, so {verdict}. The code calls into {symbol}, '
                        f'a variable in {section}.'
                    ]
                    + unproven
                )
                result = self.found if unproven else self.confirmed
                return [result(text, evidence, subject=name, value='function_pointer_to_data')]
            root = origin_root(report, name)
            if root is not None:
                came = f'It also shows where {name} got this value.'
                evidence.append(root.id)
            else:
                came = 'The core dump cannot prove where the value came from.'
            return [self.confirmed(f'{said(self._what(value))} {traced} {came}', evidence, subject=name, value=self._kind(value))]
        return [
            self.found(
                f'{said(self._what(value))} This is the call that ends at the return address, but a later jump through the same register would '
                'leave the same evidence. The core dump cannot prove where the value came from.',
                evidence,
                subject=name,
                value=self._kind(value),
            )
        ]

    @staticmethod
    def _what(value: int) -> str:
        return 'A NULL function pointer was called' if value == 0 else 'A corrupted function pointer was called'

    @staticmethod
    def _kind(value: int) -> str:
        return 'null_function_pointer' if value == 0 else 'corrupted_function_pointer'

    @staticmethod
    def _data(report: AnalysisReport, name: str, value: int) -> tuple[list[OriginStep], str, str] | None:
        """The origin steps of a pointer the code set to the address of a variable, the variable, and its data section."""
        path = value_path(report, value, name)
        symbol = path[-1].value_symbol if path else None
        section = app_section_at(report, value)
        if path is None or symbol is None or section is None or section.kind == 'code':
            return None
        return path, symbol, section.name
