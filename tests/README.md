| Supported Targets | ESP32 | ESP32-C2 | ESP32-C3 | ESP32-C5 | ESP32-C61 | ESP32-C6 | ESP32-H2 | ESP32-H21 | ESP32-H4 | ESP32-S2 | ESP32-S3 | ESP32-P4 | ESP32-S31 |
| ----------------- | ----- | -------- | -------- | -------- | --------- | -------- | -------- | --------- | -------- | -------- | -------- | -------- | --------- |

# ESP Core Dump Tests

Current directory includes the tests and tests data that is supposed to be used in testing of `esp-coredump` package

Files created with `_bin` suffix were build with `CONFIG_ESP_COREDUMP_DATA_FORMAT_BIN=y` instead of the default ELF format.

## Update `coredump.b64` Test Data

To update `./<target>/coredump.b64` build `test_apps` for a target, flash and get a base64 text from `idf.py monitor`

For more information how to build the test apps see _./test_apps/README.md_.

## ELF Test Binaries

The ELF test binaries are placed in _./test_apps/$chip folder_

## Update `expected_output` Test Data

To update `./<target>/expected_output` run

```sh
TARGET=esp32
espcoredump.py --chip $TARGET info_corefile -c ./$TARGET/coredump.b64 -t b64 -m ./test_apps/build/test_core_dump.elf > ./$TARGET/expected_output
```

Do the same for the other supported targets. Do not forget to remove the first line with `espcoredump.py vX.Y.Z`.

## Update `expected_output_print_vars` Test Data

`./esp32s31/expected_output_print_vars` tests `--print-all-vars` and `--print-var`. Its files have the `_print_vars` suffix and were built with `sdkconfig.print_vars`, which adds variables tagged with `COREDUMP_*_ATTR` to the test app:

```sh
idf.py -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.print_vars" set-target esp32s31 build
```

To update the expected output run

```sh
TARGET=esp32s31
espcoredump.py --chip $TARGET info_corefile -c ./$TARGET/coredump_print_vars.b64 -t b64 --print-all-vars --print-var "/x \$pc" --print-var "'tasks.c'::xTickCount" --print-var no_such_symbol --print-var "esp_isr_names[2]" --print-var g_batt.mv ./test_apps/built_apps/${TARGET}_print_vars.elf > ./$TARGET/expected_output_print_vars
```

Remove the first line with `espcoredump.py vX.Y.Z`.

## Update `expected_analysis` Test Data

`./esp32s31/expected_analysis_*` tests `esp-coredump analyze` on two crashes: `null_write`, a store through a NULL pointer, and `bad_call`, a call through a function pointer that holds 0x4. Both come from one build with `sdkconfig.analysis` in `test_apps`: each boot after a panic runs the next crash, and the boot after the last one stays up. Add a crash only if neither of these proves the same thing:

```sh
TARGET=esp32s31
idf.py -C test_apps -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.analysis" set-target $TARGET build
# flash, reset once, then save the base64 text between the CORE DUMP START and
# END markers of the first dump as ./$TARGET/coredump_null_write.b64 and of the
# second as ./$TARGET/coredump_bad_call.b64. sdkconfig.defaults sets
# CONFIG_ESP_COREDUMP_UART_DELAY=0, so the dumps print on their own.
cp test_apps/build/test_core_dump.elf ./test_apps/built_apps/${TARGET}_analysis.elf
```

To update the expected output run

```sh
ELF=./test_apps/built_apps/${TARGET}_analysis.elf
for CASE in null_write bad_call; do
    ESP_COREDUMP_NO_SOURCE=1 espcoredump.py --chip $TARGET analyze -c ./$TARGET/coredump_$CASE.b64 -t b64 $ELF > ./$TARGET/expected_analysis_$CASE
done
```

Remove the first line with `espcoredump.py vX.Y.Z`.

The dumps hold a hardware trace (`CONFIG_ESP_RISCV_TRACE_ENABLE` in `sdkconfig.defaults.esp32s31`). `expected_analysis_$CASE` shows it, so generate it on Python 3.11 or newer, where esp-coredump installs `esp-riscv-trace`.

These files pin GDB's disassembly text and the ROM symbol names, so a toolchain or `esp-rom-elfs` update can change them. That is expected: regenerate them and read the diff, which is also how a decoding change gets reviewed.

Rebuild the ELF and recapture the dump together whenever `test_core_dump.c` changes. The expected line numbers come from the ELF's debug info and the dump holds the addresses of that one build, so a source edit alone leaves all three disagreeing.

`ESP_COREDUMP_NO_SOURCE=1` keeps the C source lines out of the expected output, because they are read from the machine that built the ELF. Run the command inside the ESP-IDF environment, so the ROM ELF is loaded and ROM frames resolve to names, as the other expected output files require.
