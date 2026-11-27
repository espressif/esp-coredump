#
# SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
#
# SPDX-License-Identifier: Apache-2.0
#
"""
Base class for check rules.
"""

from __future__ import annotations

from typing import Sequence

from ..report import (
    CHECK_CONFIRMED,
    CHECK_FOUND,
    CHECK_NOT_ENOUGH_DATA,
    AnalysisReport,
    CheckResult,
    CodePlace,
    Fact,
    Frame,
)

# Addresses below this are "near zero"
NEAR_ZERO_LIMIT = 0x1000


class Rule:
    """
    One independent check.
    A rule reads the report and returns a list of results.
    It returns an empty list when it has nothing to say.
    """

    # Versioned id, like 'crash-category.v1'. Change the version when the meaning changes.
    id = ''
    # Architectures the rule works on. Empty means all.
    architectures: tuple[str, ...] = ()

    def applies_to(self, report: AnalysisReport) -> bool:
        return not self.architectures or report.target.architecture in self.architectures

    def run(self, report: AnalysisReport) -> list[CheckResult]:
        raise NotImplementedError

    def _result(self, result: str, summary: str, evidence_ids: list[str], subject: str | None = None, value: str | None = None) -> CheckResult:
        check_id = f'check:{self.id}' if subject is None else f'check:{self.id}:{subject}'
        return CheckResult(check_id, self.id, result, summary, list(evidence_ids), value)

    def confirmed(self, summary, evidence_ids, subject=None, value=None):
        return self._result(CHECK_CONFIRMED, summary, evidence_ids, subject, value)

    def found(self, summary, evidence_ids, subject=None, value=None):
        return self._result(CHECK_FOUND, summary, evidence_ids, subject, value)

    def not_enough_data(self, summary, evidence_ids=(), subject=None):
        return self._result(CHECK_NOT_ENOUGH_DATA, summary, list(evidence_ids), subject)


def source_text(place: CodePlace | Frame | None, form: str = ' ({})') -> str:
    """The 'file:line' of a place or frame put into form, or '' unless both are known."""
    if place is None or not place.file or not place.line:
        return ''
    return form.format(f'{place.file}:{place.line}')


def join_and(items: Sequence[str]) -> str:
    """Items as rule text, like 'a', 'a and b' or 'a, b and c'."""
    if len(items) < 2:
        return ''.join(items)
    return f'{", ".join(items[:-1])} and {items[-1]}'


def frame_place(frame: CodePlace | Frame | None) -> str:
    """A frame as rule text, like 'f() (main/app.c:12)', or '' when it has no function name."""
    if frame is None or not frame.function:
        return ''
    return f'{frame.function}()' + source_text(frame)


def place_name(place: CodePlace | Frame, form: str = ' ({})') -> str:
    """A place as rule text, like 'f() (main/app.c:12)', or by its address, like '0x40001000', when it has no function name."""
    name = f'{place.function}()' if place.function else f'0x{place.pc:08x}'
    return name + source_text(place, form)


def address_text(place: CodePlace) -> str:
    """An address with its source line only, like '0x40001000 (main/app.c:12)'."""
    return f'0x{place.pc:08x}' + source_text(place)


def place_text(place: CodePlace | None) -> str:
    """An address as rule text, like '0x40001000 in f() (main/app.c:12)'."""
    if place is None:
        return 'an unknown address'
    text = f'0x{place.pc:08x}'
    if place.function:
        text += f' in {place.function}()' + source_text(place)
    return text


def get_fact(report: AnalysisReport, fact_id: str) -> Fact | None:
    for fact in report.facts:
        if fact.id == fact_id:
            return fact
    return None
