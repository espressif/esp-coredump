# SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
# SPDX-License-Identifier: Apache-2.0
"""
Tests for the hardware trace in the crash report, covering the trace note, the
decoder, the anchor that ties the trace to the crash, the rules that use it and the summary
section. The decoder reads made-up events, so no captured dump is needed.
"""

import contextlib
import itertools
import json
from pathlib import Path
from types import SimpleNamespace

import jsonschema
import pytest

# esp-riscv-trace installs on Python 3.11 or newer only
esp_riscv_trace = pytest.importorskip('esp_riscv_trace')

from trace_helpers import (
    APP_SHA,
    CAPTURE_PANIC,
    FETCH_FAULT,
    FOO,
    MAIN,
    STATE_FROZEN,
    STORE_FAULT,
    Events,
    FakeCapture,
    add_trace,
    crash_report,
    decode,
    note,
    rules,
    section,
)

from esp_coredump.analysis import SCHEMA_PATH, riscv, trace
from esp_coredump.analysis.checks import run_checks
from esp_coredump.analysis.checks.trace import TraceAnchorRule, TraceCaptureRule
from esp_coredump.analysis.report import (
    ANCHOR_MATCH,
    ANCHOR_MISMATCH,
    ANCHOR_NO_FAULT,
    CHECK_CONFIRMED,
    CHECK_NOT_ENOUGH_DATA,
    TRACE_ELF_MISMATCH,
    TRACE_FAILED,
    TRACE_GAP,
    CodePlace,
    Warn,
)
from esp_coredump.analysis.summary import summary_text
from esp_coredump.corefile.elf import ElfSymbol
from esp_coredump.corefile.riscv import mcause_name
from esp_coredump.corefile.riscv_trace import TRACE_CHIPS


def test_trace_of_another_elf_is_not_decoded(monkeypatch):
    """A trace from another build would put this ELF's code names on other addresses."""
    monkeypatch.setattr(esp_riscv_trace, 'open_capture', lambda *args, **kwargs: pytest.fail('the trace was decoded'))
    report = add_trace(monkeypatch, crash_report(), snapshot=note(sha=bytes(32)))
    assert report.trace.status == TRACE_ELF_MISMATCH
    assert report.trace.elf_match == 'mismatch'
    assert [w.code for w in report.warnings] == [Warn.TRACE_ELF_MISMATCH]
    checks = rules(report)
    assert checks[TraceCaptureRule.id].result == CHECK_NOT_ENOUGH_DATA
    assert report.warnings[0].id in checks[TraceCaptureRule.id].evidence_ids
    assert TraceAnchorRule.id not in checks


@pytest.mark.parametrize(
    'sha, size, elf_match, status',
    [
        (APP_SHA, 32, 'match', TRACE_FAILED),
        (bytes(32), 32, 'mismatch', TRACE_ELF_MISMATCH),
        (bytes(32), 0, 'not_recorded', TRACE_FAILED),
    ],
)
def test_note_says_whether_it_was_recorded_with_this_elf(sha, size, elf_match, status):
    """esp-riscv-trace compares the hashes, and the report names the result as before. Until decoded, the status is failed."""
    info = trace.trace_from_note(note(sha=sha, sha_size=size), APP_SHA, 0)
    assert (info.elf_match, info.status) == (elf_match, status)


# With esp-riscv-trace, made-up events go through the real history builder


def store_fault(decoder, tval=0):
    """main calls foo, which faults on its fourth instruction."""
    return Events(decoder).sync(MAIN).run(MAIN, 2).call(MAIN + 8, FOO).run(FOO, 3).trap(STORE_FAULT, epc=FOO + 12, tval=tval)


@pytest.mark.parametrize(
    'crash, mismatch',
    [
        ({'mcause': 5}, 'mcause'),
        ({'pc': FOO + 16}, 'mepc'),
        ({'mtval': 4}, 'mtval'),
    ],
)
def test_trace_that_ends_in_another_exception_is_not_used(monkeypatch, decoder, crash, mismatch):
    """
    The trace stops at the first exception. An exception that was handled, like a lazy FPU
    trap, would end it before the crash, and its steps would be taken for the crash's.
    """
    report = decode(monkeypatch, decoder, crash_report(**crash), FakeCapture(store_fault(decoder)), mtval=crash.get('mtval', 0))
    core = report.trace.crashed_core()
    assert (core.anchor, core.mismatches) == (ANCHOR_MISMATCH, [mismatch])
    check = rules(report)[TraceAnchorRule.id]
    assert check.result == CHECK_NOT_ENOUGH_DATA
    assert 'The trace has mcause 0x00000007, mepc 0x4000200c, mtval 0x00000000' in check.summary
    assert 'Execution before the crash' not in summary_text(report).plain


@pytest.mark.parametrize('cause', riscv.CACHE_ERROR_CAUSES)
def test_cache_error_is_anchored_on_the_exception_idf_saved_as_one(monkeypatch, decoder, cause):
    """With a cache error active, IDF saves these with the cache error mcause, and the trace keeps the original."""
    events = Events(decoder).sync(MAIN).run(MAIN, 2).call(MAIN + 8, FOO).run(FOO, 3).trap(cause, epc=FOO + 12, tval=0)
    report = decode(monkeypatch, decoder, crash_report(mcause=riscv.MCAUSE_CACHE_ERROR), FakeCapture(events))
    assert report.trace.crashed_core().anchor == ANCHOR_MATCH
    assert rules(report)[TraceAnchorRule.id].summary == (
        'The hardware trace of core 0 ends in this crash. Its exception has the same mepc and mtval as the saved exception frame. '
        f'Its mcause is {cause} ({mcause_name(cause)}), which ESP-IDF saves as a cache error.'
    )


def test_report_with_a_decoded_trace_matches_the_schema(monkeypatch, decoder):
    loop = Events(decoder).sync(MAIN)
    for _ in range(3):
        loop.call(MAIN + 8, FOO).run(FOO, 1).ret(FOO + 4, MAIN + 12)
    loop.call(MAIN + 8, FOO).run(FOO, 3).trap(STORE_FAULT, epc=FOO + 12)
    report = decode(monkeypatch, decoder, crash_report(), FakeCapture(loop, Events(decoder).sync(MAIN).run(MAIN, 3)))
    assert any(e.kind == 'loop' for e in report.trace.crashed_core().history)
    run_checks(report)
    as_json = report.to_dict()
    jsonschema.validate(as_json, json.loads(open(SCHEMA_PATH).read()))
    ids = set(report.all_ids())
    assert all(set(c.evidence_ids) <= ids for c in report.checks)


def test_instructions_without_loss_count_from_the_last_lost_trace(monkeypatch, decoder):
    """Code outside the traced range loses no trace, so only a lost trace starts the count again."""
    events = Events(decoder).sync(MAIN).run(MAIN, 5).gap(decoder.GapReason.TRACE_LOST).sync(MAIN).run(MAIN, 2)
    events.call(MAIN + 8, None).gap(decoder.GapReason.UNTRACED).sync(MAIN + 12).run(MAIN + 12)
    events.call(MAIN + 16, FOO).run(FOO, 3).trap(STORE_FAULT, epc=FOO + 12)
    core = decode(monkeypatch, decoder, crash_report(), FakeCapture(events)).trace.crashed_core()
    assert (core.anchor, core.instructions, core.without_loss) == (ANCHOR_MATCH, 13, 8)


# Panics from an interrupt


@pytest.mark.parametrize('chip, cause, anchor', [('esp32s31', 40, ANCHOR_MATCH), ('esp32c6', 24, ANCHOR_MATCH), ('esp32s31', 41, ANCHOR_NO_FAULT)])
def test_trace_that_ends_at_the_panic_interrupt_is_anchored(monkeypatch, decoder, chip, cause, anchor):
    """The interrupt watchdog ran the panic handler, and ESP-IDF saved mcause 24. Another interrupt does not end the trace."""
    events = Events(decoder).sync(MAIN).run(MAIN, 2).call(MAIN + 8, FOO).run(FOO, 3).trap(cause, epc=FOO + 12, tval=None, interrupt=True)
    report = decode(monkeypatch, decoder, crash_report(mcause=riscv.MCAUSE_INTERRUPT_WDT, pc=FOO + 12, chip=chip), FakeCapture(events))
    core = report.trace.crashed_core()
    assert core.anchor == anchor
    if anchor == ANCHOR_MATCH:
        fault = core.fault()
        assert (fault.cause, fault.interrupt, fault.tval, core.origin) == (cause, True, None, [])
        assert f'!! interrupt {cause} in foo() at main/app.c:4' in summary_text(report).plain
        with open(SCHEMA_PATH) as f:
            jsonschema.validate(json.loads(report.to_json()), json.load(f))


def test_jump_into_data_names_the_variable(monkeypatch, decoder):
    """In execute_dram(), code jumped into a buffer in DRAM, which no code section holds."""
    dram = 0x3FC80000
    events = Events(decoder).sync(MAIN).call(MAIN, dram + 4).trap(FETCH_FAULT, epc=dram + 4, tval=dram + 4)
    symbols = [ElfSymbol('s_dram_code', dram, 16, 1 << 4 | ElfSymbol.STT_OBJECT, 3, '')]
    report = crash_report(mcause=FETCH_FAULT, pc=dram + 4, mtval=dram + 4)
    report = decode(monkeypatch, decoder, report, FakeCapture(events), mtval=dram + 4, symbols=symbols)
    call, fault = report.trace.crashed_core().history[-2:]
    assert call.dest == fault.site == CodePlace(dram + 4, data='s_dram_code+4')
    lines = [line.strip() for line in section(summary_text(report).plain)]
    assert lines[-2:] == ['-> s_dram_code+4 (data) from main/app.c:1', '!! Instruction access fault in s_dram_code+4 (data)']


# What esp-coredump takes from esp-riscv-trace without asking it


def test_names_copied_from_esp_riscv_trace_match_it(decoder):
    """TRACE_CHIPS and the note values of the helpers stay local, so that Python 3.7 runs without esp-riscv-trace."""
    from esp_riscv_trace.snapshot.chip import RISCV_TRACE_CHIPS

    assert set(TRACE_CHIPS) == set(RISCV_TRACE_CHIPS)
    assert (CAPTURE_PANIC, STATE_FROZEN) == (decoder.CaptureReason.PANIC, decoder.State.FROZEN)


@pytest.mark.parametrize('broken', ['open_capture', 'compare_elf_sha'])
def test_esp_riscv_trace_that_fails_leaves_the_rest_of_the_report(monkeypatch, decoder, broken):
    """A buffer open_capture can not read, and an esp-riscv-trace older than 0.3.0, which has no compare_elf_sha."""
    if broken == 'open_capture':

        def fail(*args, **kwargs):
            raise RuntimeError('broken buffer')

        monkeypatch.setattr(decoder, 'open_capture', fail)
    else:
        monkeypatch.delattr(decoder, 'compare_elf_sha')
    report = add_trace(monkeypatch, crash_report())
    assert report.trace.status == TRACE_FAILED
    assert [w.code for w in report.warnings] == [Warn.TRACE_FAILED]
    run_checks(report)
    checks = {c.rule: c for c in report.checks}
    assert 'crash-category.v1' in checks
    if broken == 'open_capture':
        # the note was read, so only the anchor is missing
        assert checks[TraceCaptureRule.id].result == CHECK_CONFIRMED
        failed = checks[TraceAnchorRule.id]
    else:
        assert TraceAnchorRule.id not in checks
        failed = checks[TraceCaptureRule.id]
    assert (failed.result, failed.evidence_ids) == (CHECK_NOT_ENOUGH_DATA, [report.warnings[0].id])


def rom_elf_warnings(monkeypatch):
    """The warnings esp-riscv-trace gives without a ROM ELF, from its own code, so that new wording fails here."""
    from esp_riscv_trace.session import _open_rom_elf

    monkeypatch.delenv('IDF_PATH', raising=False)
    monkeypatch.delenv('ESP_ROM_ELF_DIR', raising=False)
    messages: list = []
    revision = SimpleNamespace(chip_revision=0)
    with contextlib.ExitStack() as stack:
        _open_rom_elf(stack, None, 'esp32s31', revision, messages.append)
        _open_rom_elf(stack, Path('/no/such/rom.elf'), 'esp32s31', revision, messages.append)
    assert len(messages) == 2
    return messages


@pytest.mark.parametrize('rom_known', [True, False], ids=['rom_warning', 'no_rom_warning'])
def test_decoder_warnings_pass_on_except_rom_elf_ones_the_report_gives(monkeypatch, decoder, rom_known):
    """trace.py drops a ROM ELF warning of esp-riscv-trace by its text, when the report already says the ROM ELF is missing."""
    report = crash_report()
    if rom_known:
        report.warn(Warn.NO_ROM_ELF, 'The ROM ELF was not found.')
    capture = FakeCapture(store_fault(decoder), warnings=rom_elf_warnings(monkeypatch) + ['trace was lost 3 times'])
    messages = [w.message for w in decode(monkeypatch, decoder, report, capture).warnings if w.code == Warn.TRACE_DECODER]
    assert 'esp-riscv-trace warns that trace was lost 3 times' in messages
    assert len(messages) == (1 if rom_known else 3)


def test_kinds_the_report_has_no_names_for_end_what_it_trusts(decoder):
    """A later esp-riscv-trace can add a history step or a frame kind that the report schema does not list."""

    def places(pc):
        return None if pc is None else CodePlace(pc)

    later = SimpleNamespace(value='later')
    step = SimpleNamespace(kind=later, depth=0, instructions=1, pc=MAIN, target=FOO, target_inferred=False, cause=None, tval=None, detail='', interrupt=False)
    entry = trace._entry(decoder, step, 'trace:0', itertools.count(), places)
    assert (entry.kind, entry.detail) == (TRACE_GAP, 'unknown step later')
    call = SimpleNamespace(kind=decoder.HistoryKind.CALL, pc=MAIN, returns_to=MAIN + 4, cause=None, unsure=False)
    odd = SimpleNamespace(kind=later, pc=FOO, returns_to=FOO + 4, cause=None, unsure=False)
    frames = trace._frames(SimpleNamespace(places=places), 'trace:0', [call, odd, call], [None] * 3)
    assert [(f.id, f.kind) for f in frames] == [('trace:0:s0', 'call')]
