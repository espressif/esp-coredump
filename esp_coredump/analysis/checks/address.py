#
# SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
#
# SPDX-License-Identifier: Apache-2.0
#
"""
Rule: say where the crash PC and the bad address point to.

Where an address lies, by the app ELF, the ROM and the saved memory, is 'confirmed'.
A NULL pointer, a near-zero address and four printable ASCII bytes are 'found', because
the address alone does not show what the code meant.

A near-zero address is reported as a likely NULL pointer plus a field offset. When a
hardware trace that ends in this crash shows that the code set it as a constant, as in
(int *)0x4, the report names that constant and the instruction that set it. That result
is 'confirmed', or 'found' when the walk crossed an interrupt or exception handler, a
call to untraced code, or a decoder warning, as for value-origin.v1.
"""

from ..sections import app_section_at, code_section
from .base import NEAR_ZERO_LIMIT, Rule, get_fact, place_text
from .origin import caveats, constant_origin
from .trace import anchored_core

# (fact id, subject, name used in the text)
ADDRESS_FACTS = (
    ('fact:pc', 'pc', 'The PC'),
    ('fact:bad-address', 'bad-address', 'The bad address'),
)

PRINTABLE = range(0x20, 0x7F)


class AddressClassRule(Rule):
    id = 'address-class.v1'

    def run(self, report):
        span = self._section_span(report)
        results = []
        for fact_id, subject, name in ADDRESS_FACTS:
            fact = get_fact(report, fact_id)
            if fact is None:
                if subject == 'pc':
                    results.append(self.not_enough_data('The crash PC is not available.', subject=subject))
                # a missing bad address is normal, for example for abort()
                continue
            pc = get_fact(report, 'fact:pc')
            if subject == 'bad-address' and pc is not None and pc.value == fact.value:
                # a fetch fault at the PC, the result for the PC already says it
                continue
            results.append(self._classify(report, fact, subject, name, span))
        return results

    def _classify(self, report, fact, subject, name, span):
        addr = fact.value
        evidence = [fact.id]
        area = report.area_at(addr)
        if area is not None:
            evidence.append(area.id)

        if addr == 0:
            return self.found(f'{name} 0x{addr:08x} is a NULL pointer.', evidence, subject, 'near_zero')
        if addr < NEAR_ZERO_LIMIT:
            path = constant_origin(report, addr)
            if path is not None:
                return self._constant(report, path, evidence, subject, name)
            return self.found(
                f'{name} 0x{addr:08x} is near zero (NULL + 0x{addr:x}). This often means a NULL pointer used with a small offset.',
                evidence,
                subject,
                'null_plus_offset',
            )
        rom = code_section(report, addr)
        if rom is not None and rom[1]:
            evidence.append('fact:rom-elf')
            return self.confirmed(f'{name} 0x{addr:08x} is in ROM code ({rom[0]}).', evidence, subject, 'rom_code')
        section = app_section_at(report, addr)
        if section is not None and section.kind == 'code':
            return self.confirmed(f'{name} 0x{addr:08x} is in the app code ({section.name}).', evidence, subject, 'elf_code')
        if section is not None:
            return self.confirmed(f'{name} 0x{addr:08x} is in the app data ({section.name}).', evidence, subject, 'elf_data')
        if area is not None:
            return self.confirmed(f'{name} 0x{addr:08x} is in saved memory ({area.kind}), not in the app ELF.', evidence, subject, 'captured_memory')
        if all(b in PRINTABLE for b in addr.to_bytes(4, 'little')):
            return self.found(
                f'{name} 0x{addr:08x} is four printable ASCII bytes, so text or payload data was used as an address.',
                evidence,
                subject,
                'looks_like_ascii',
            )
        if span is not None and not span[0] <= addr < span[1]:
            return self.confirmed(
                f'{name} 0x{addr:08x} is outside the app address range 0x{span[0]:08x}..0x{span[1]:08x}. '
                'It can still be ROM, a peripheral register or memory the dump does not save.',
                evidence,
                subject,
                'outside_app_range',
            )
        rest = 'a peripheral, heap or a bad address' if report.rom is not None else 'ROM, a peripheral, heap or a bad address'
        return self.confirmed(
            f'{name} 0x{addr:08x} is not in the app ELF. It can be {rest}.',
            evidence,
            subject,
            'unknown',
        )

    def _constant(self, report, path, evidence, subject, name):
        addr = path[0].value
        writer = path[-1]
        core = anchored_core(report)
        evidence = evidence + [core.id] + [step.id for step in path]
        unproven = caveats(path)
        text = ' '.join(
            [
                f'{name} 0x{addr:08x} is near zero. The hardware trace shows that the code sets it as a constant, '
                f'by {writer.instruction} at {place_text(writer.site)}.'
            ]
            + unproven
        )
        result = self.found if unproven else self.confirmed
        return result(text, evidence, subject, 'constant_address')

    @staticmethod
    def _section_span(report):
        """The lowest start and highest end of the loaded ELF sections."""
        starts = [s.start for s in report.elf.sections]
        ends = [s.start + s.size for s in report.elf.sections]
        return (min(starts), max(ends)) if starts else None
