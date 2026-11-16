# SPDX-FileCopyrightText: 2022-2024 Espressif Systems (Shanghai) CO LTD
# SPDX-License-Identifier: Apache-2.0
import base64
import contextlib
import io
import os
import struct
import subprocess
import sys
import time

import pytest
from analysis_helpers import ANALYSIS_CASES, analysis_args, analysis_paths, no_source_env, without_banner

try:
    from esp_coredump import CoreDump
    from esp_coredump.corefile import ESPCoreDumpLoaderError
    from esp_coredump.corefile.elf import ElfSegment, ESPCoreDumpElfFile
    from esp_coredump.corefile.loader import ESPCoreDumpFileLoader, get_core_file_format, parse_parttool_offset_size
    from esp_coredump.corefile.riscv import get_exc_frame_csrs
except ImportError:
    raise ModuleNotFoundError('No module named "esp_coredump" please install esp_coredump by running "python -m pip install esp-coredump"')

SUPPORTED_TARGET = ['esp32', 'esp32s2', 'esp32s3', 'esp32c3', 'esp32p4', 'esp32c6', 'esp32s31']
COREDUMP_FILE_NAME = 'coredump'
COREDUMP_BIN_FILE_NAME = 'coredump_bin'

TEST_DIR_ABS_PATH = os.path.dirname(__file__)
ESP_PROG_DIR = os.path.join(TEST_DIR_ABS_PATH, 'test_apps', 'built_apps')


@pytest.fixture(scope='session')
def coverage_run():
    """Run with coverage reporting if available"""
    try:
        import coverage  # noqa: F401

        yield ['coverage', 'run', '--parallel-mode']
    except ImportError:
        yield [sys.executable]


def get_coredump_kwargs(
    core_ext: str,
    target: str,
    save_core: bool = False,
    auto_format: bool = False,
    bin_fmt: bool = False,
):
    core_format = 'auto' if auto_format else 'raw' if core_ext == 'bin' else core_ext
    coredump_filename = COREDUMP_BIN_FILE_NAME if bin_fmt else COREDUMP_FILE_NAME
    kwargs = {
        'gdb_timeout_sec': 5,
        'chip': 'auto',
        'print_mem': True,
        'core_format': core_format,
        'core': os.path.join(TEST_DIR_ABS_PATH, target, f'{coredump_filename}.{core_ext}'),
        'save_core': os.path.join(TEST_DIR_ABS_PATH, target, f'{coredump_filename}.elf') if save_core else None,
        'prog': os.path.join(ESP_PROG_DIR, f'{target + ("_bin" if bin_fmt else "")}.elf'),
    }
    return kwargs


def read_expected(path: str) -> str:
    """An expected output, which a test skips without esp-riscv-trace when it shows the trace snapshot."""
    with open(path, encoding='utf-8') as file:
        output = file.read()
    # without esp-riscv-trace, which needs Python 3.11, the trace buffers print as task data
    if 'RISC-V TRACE SNAPSHOT' in output:
        pytest.importorskip('esp_riscv_trace')
    return output


def get_expected_output(target: str, bin_fmt: bool = False):
    return read_expected(os.path.join(TEST_DIR_ABS_PATH, target, 'expected_output' + ('_bin' if bin_fmt else '')))


def get_output(
    core_ext: str,
    target: str,
    save_core: bool = False,
    auto_format: bool = False,
    bin_fmt: bool = False,
):
    kwargs = get_coredump_kwargs(
        core_ext=core_ext,
        save_core=save_core,
        target=target,
        auto_format=auto_format,
        bin_fmt=bin_fmt,
    )
    coredump = CoreDump(**kwargs)
    output_file = os.path.join(
        TEST_DIR_ABS_PATH,
        target,
        f'output_from_{("bin_" if bin_fmt else "") + core_ext}',
    )
    with io.StringIO() as buffer, contextlib.redirect_stdout(buffer):
        coredump.info_corefile()
        output = buffer.getvalue()

    with open(output_file, 'w', encoding='utf-8') as f:
        f.write(output)
    return output


def decode_from_b64_to_bin(target):
    b64_file_path = os.path.join(TEST_DIR_ABS_PATH, target, f'{COREDUMP_FILE_NAME}.b64')
    bin_file_path = os.path.join(TEST_DIR_ABS_PATH, target, f'{COREDUMP_FILE_NAME}.bin')
    with open(b64_file_path, 'rb') as fb64, open(bin_file_path, 'wb') as fw:
        for line in fb64:
            data = base64.standard_b64decode(line.rstrip(b'\r\n'))
            fw.write(data)


class TestESPCoreDumpDecode:
    @pytest.mark.parametrize('target', SUPPORTED_TARGET)
    def test_coredump_decode_from_cli(self, coverage_run, target):
        proc = subprocess.run(
            coverage_run
            + [
                '-m',
                'esp_coredump',
                'info_corefile',
                '--core',
                os.path.join(TEST_DIR_ABS_PATH, target, f'{COREDUMP_FILE_NAME}.b64'),
                '--save-core',
                os.path.join(TEST_DIR_ABS_PATH, target, f'{COREDUMP_FILE_NAME}.elf'),
                '--print-mem',
                os.path.join(ESP_PROG_DIR, f'{target}.elf'),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        expected_output = get_expected_output(target)
        out = without_banner(proc.stdout)
        assert expected_output == out

    def test_coredump_print_vars(self, coverage_run):
        """Same command as for expected_output_print_vars in README.md"""
        target = 'esp32s31'
        proc = subprocess.run(
            coverage_run
            + [
                '-m',
                'esp_coredump',
                '--chip',
                target,
                'info_corefile',
                '-c',
                os.path.join(TEST_DIR_ABS_PATH, target, f'{COREDUMP_FILE_NAME}_print_vars.b64'),
                '-t',
                'b64',
                '--print-all-vars',
                '--print-var',
                '/x $pc',
                '--print-var',
                "'tasks.c'::xTickCount",
                '--print-var',
                'no_such_symbol',
                '--print-var',
                'esp_isr_names[2]',
                '--print-var',
                'g_batt.mv',
                os.path.join(ESP_PROG_DIR, f'{target}_print_vars.elf'),
            ],
            capture_output=True,
        )
        out = without_banner(proc.stdout)
        assert read_expected(os.path.join(TEST_DIR_ABS_PATH, target, 'expected_output_print_vars')) == out
        assert 'Some values are not in the core dump' in proc.stderr.decode()

    @pytest.mark.parametrize('case', ANALYSIS_CASES)
    def test_coredump_analyze(self, coverage_run, case, decoder):
        """Same command as for expected_analysis* in README.md"""
        proc = subprocess.run(coverage_run + analysis_args(case), capture_output=True, env=no_source_env())
        assert proc.returncode == 0, proc.stderr.decode()
        with open(analysis_paths(case)[2]) as f:
            assert f.read() == without_banner(proc.stdout)

    @pytest.mark.parametrize('target', ['esp32', 'esp32c3'])
    def test_bin_coredump_decode(self, target):
        """Built with CONFIG_ESP_COREDUMP_DATA_FORMAT_BIN=y (instead of default ELF)"""
        output = get_output(core_ext='b64', target=target, bin_fmt=True)
        expected_output = get_expected_output(target, bin_fmt=True)
        assert expected_output == output

    @pytest.mark.parametrize('target', SUPPORTED_TARGET)
    def test_coredump_decode_from_b64(self, target):
        output = get_output(core_ext='b64', save_core=True, target=target)
        expected_output = get_expected_output(target)
        assert expected_output == output

    @pytest.mark.parametrize('target', SUPPORTED_TARGET)
    def test_coredump_decode_from_elf(self, target):
        output = get_output(core_ext='elf', target=target)
        expected_output = get_expected_output(target)
        assert expected_output == output

    @pytest.mark.parametrize('target', SUPPORTED_TARGET)
    def test_coredump_decode_from_bin(self, target):
        decode_from_b64_to_bin(target)
        output = get_output(core_ext='bin', target=target)
        expected_output = get_expected_output(target)
        assert expected_output == output

    @pytest.mark.parametrize('format', ['bin', 'elf', 'b64'])
    @pytest.mark.parametrize('target', SUPPORTED_TARGET)
    def test_coredump_decode_auto_format(self, target, format):
        # make sure that .elf and .bin inputs are created
        get_output(core_ext='b64', save_core=True, target=target)
        decode_from_b64_to_bin(target)
        output = get_output(core_ext=format, target=target, auto_format=True)
        expected_output = get_expected_output(target)
        assert expected_output == output


class TestParseParttoolOffsetSize:
    def test_clean_two_field_line(self):
        offset, size = parse_parttool_offset_size(b'Running esptool...\n0x110000 0x10000\n')
        assert offset == 0x110000
        assert size == 0x10000

    def test_csi_prefixed_two_fields(self):
        # Ensure partition info prefixed with CSI control sequences is parsed correctly.
        # This is defensive; normal esptool output should end with the hard-reset message.
        res = b'Reading 3072 bytes...\n\x1b[1A\x1b[2K0x110000 0x10000\n'
        offset, size = parse_parttool_offset_size(res)
        assert offset == 0x110000
        assert size == 0x10000

    def test_hard_reset_only_raises_with_extra_output(self):
        res = b'Hard resetting via RTS pin...\n'
        with pytest.raises(ESPCoreDumpLoaderError) as exc_info:
            parse_parttool_offset_size(res)
        assert 'Hard resetting via RTS pin...' in (exc_info.value.extra_output or '')

    def test_progress_line_with_single_hex_is_not_partition_info(self):
        res = b'Reading from 0x00008000 ========== 100.0% 3.00kB/3.00kB [0s] \n'
        with pytest.raises(ESPCoreDumpLoaderError):
            parse_parttool_offset_size(res)

    def test_prefers_last_matching_line(self):
        res = b'Reading from 0x00008000\n0x100000 0x2000\n0x110000 0x10000\n'
        offset, size = parse_parttool_offset_size(res)
        assert offset == 0x110000
        assert size == 0x10000


class TestGetCoreFileFormat:
    @pytest.mark.parametrize('target', SUPPORTED_TARGET)
    def test_b64_file(self, target):
        core_file = os.path.join(TEST_DIR_ABS_PATH, target, f'{COREDUMP_FILE_NAME}.b64')
        assert get_core_file_format(core_file) == 'b64'

    def test_b64_padding_on_each_line(self, tmp_path):
        # Every line is encoded separately, so padding is not only at the end of the file
        core_file = tmp_path / 'coredump.b64'
        core_file.write_bytes(b'QUI=\r\n\r\nQ0Q=\r\n')
        assert get_core_file_format(str(core_file)) == 'b64'

    def test_unknown_binary(self, tmp_path):
        core_file = tmp_path / 'coredump.bin'
        core_file.write_bytes(b'\xde\xad\xbe\xef' * 4 + b'not base64')
        with pytest.raises(SystemExit) as exc_info:
            get_core_file_format(str(core_file))
        assert exc_info.value.code == 1


class TestESPCoreDumpElfFile:
    @pytest.mark.parametrize('target', SUPPORTED_TARGET)
    def test_read_elf(self, target):
        elf = ESPCoreDumpElfFile(os.path.join(TEST_DIR_ABS_PATH, target, f'{COREDUMP_FILE_NAME}.elf'))
        assert elf.load_segments is not None
        assert elf.note_segments is not None


class TestESPCoreDumpFileLoader:
    @pytest.mark.parametrize('target', SUPPORTED_TARGET)
    def test_load_wrong_encode_core_bin(self, target):
        with pytest.raises(ESPCoreDumpLoaderError):
            ESPCoreDumpFileLoader(
                path=os.path.join(TEST_DIR_ABS_PATH, target, f'{COREDUMP_FILE_NAME}.b64'),
                is_b64=False,
            )

    @pytest.mark.parametrize('target', SUPPORTED_TARGET)
    def test_create_corefile(self, target):
        loader = ESPCoreDumpFileLoader(
            path=os.path.join(TEST_DIR_ABS_PATH, target, f'{COREDUMP_FILE_NAME}.b64'),
            is_b64=True,
        )
        loader.create_corefile()
        assert os.path.exists(loader.core_elf_file)


class TestRiscvExcFrameCsrs:
    REGS = [0x2F080040] + list(range(1, 32))
    CSRS = [0x11881, 0x2F000003, 0x1, 0x2F080040, 0x0]
    FRAME = struct.pack('<37I', *(REGS + CSRS))

    def segment(self, addr, data):
        return ElfSegment(addr, data, ElfSegment.PF_R | ElfSegment.PF_W)

    def test_frame_at_segment_start(self):
        csrs = get_exc_frame_csrs([self.segment(0x1000, self.FRAME + bytes(16))], self.REGS)
        assert csrs == {'mstatus': 0x11881, 'mtvec': 0x2F000003, 'mcause': 0x1, 'mtval': 0x2F080040, 'mhartid': 0x0}

    def test_frame_inside_dram_segment(self):
        # With CONFIG_ESP_COREDUMP_CAPTURE_DRAM the task stack is not a segment of its own
        csrs = get_exc_frame_csrs([self.segment(0x1000, bytes(0x100) + self.FRAME + bytes(0x100))], self.REGS)
        assert csrs is not None and csrs['mcause'] == 0x1

    def test_same_address_in_two_segments(self):
        segs = [self.segment(0x1100, self.FRAME), self.segment(0x1000, bytes(0x100) + self.FRAME)]
        assert get_exc_frame_csrs(segs, self.REGS) is not None

    def test_frame_at_two_addresses(self):
        assert get_exc_frame_csrs([self.segment(0x1000, self.FRAME + self.FRAME)], self.REGS) is None

    def test_frame_without_csrs(self):
        assert get_exc_frame_csrs([self.segment(0x1000, self.FRAME[:-4])], self.REGS) is None


class TestDebugCoredump:
    def test_dbg_corefile(self, coverage_run):
        target = 'esp32'
        proc = subprocess.Popen(
            coverage_run
            + [
                '-m',
                'esp_coredump',
                'dbg_corefile',
                '--core',
                os.path.join(TEST_DIR_ABS_PATH, target, f'{COREDUMP_FILE_NAME}.b64'),
                os.path.join(ESP_PROG_DIR, f'{target}.elf'),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.PIPE,
            bufsize=0,
        )
        time.sleep(2)  # wait for gdb to start
        proc.stdin.write(b'\n')
        proc.stdin.write(b'y\n')
        stdout, _ = proc.communicate(b'q\n')
        proc.wait(timeout=3)
        stdout = stdout.decode()
        assert stdout is not None
        assert 'GNU gdb (esp-gdb)' in stdout
        assert f'Reading symbols from {os.path.join(ESP_PROG_DIR, f"{target}.elf")}' in stdout
        assert 'Done!' in stdout


class TestArgparseCompatParser:
    def test_parser_idf_wrapper_argv(self):
        from esp_coredump.cli_ext import parser

        args = parser.parse_args(
            [
                '-b115200',
                'info_corefile',
                '--core-format',
                'b64',
                '--core',
                'dump.b64',
                '--save-core',
                'dump.elf',
                'app.elf',
            ]
        )
        assert args.operation == 'info_corefile'
        assert args.baud == 115200
        assert args.core_format == 'b64'
        assert args.core == 'dump.b64'
        assert args.save_core == 'dump.elf'
        assert args.prog == 'app.elf'
        assert args.debug == 3
