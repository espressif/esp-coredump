<a href="https://www.espressif.com">
    <img src="https://www.espressif.com/sites/all/themes/espressif/logo-black.svg" align="right" height="20" />
</a>

# CHANGELOG

> All notable changes to this project are documented in this file.
> This list is not exhaustive - only important changes, fixes, and new features in the code are reflected here.

<div align="center">
    <a href="https://keepachangelog.com/en/1.1.0/">
        <img alt="Static Badge" src="https://img.shields.io/badge/Keep%20a%20Changelog-v1.1.0-salmon?logo=keepachangelog&logoColor=black&labelColor=white&link=https%3A%2F%2Fkeepachangelog.com%2Fen%2F1.1.0%2F">
    </a>
    <a href="https://www.conventionalcommits.org/en/v1.0.0/">
        <img alt="Static Badge" src="https://img.shields.io/badge/Conventional%20Commits-v1.0.0-pink?logo=conventionalcommits&logoColor=black&labelColor=white&link=https%3A%2F%2Fwww.conventionalcommits.org%2Fen%2Fv1.0.0%2F">
    </a>
    <a href="https://semver.org/spec/v2.0.0.html">
        <img alt="Static Badge" src="https://img.shields.io/badge/Semantic%20Versioning-v2.0.0-grey?logo=semanticrelease&logoColor=black&labelColor=white&link=https%3A%2F%2Fsemver.org%2Fspec%2Fv2.0.0.html">
    </a>
</div>
<hr>

## v1.19.0 (2026-12-10)

### ✨ New Features

- **analysis**: Use the hardware trace as evidence in crash analysis *(Erhan Kurubas - c6a0e4f)*
- **analysis**: Identify writes below the saved stack pointer *(Erhan Kurubas - be55a52)*
- **riscv**: Read the trace note with esp-riscv-trace *(Erhan Kurubas - ffa01f7)*
- Add crash analysis for RISC-V core dumps *(Erhan Kurubas - b7d842f)*

### 🐛 Bug Fixes

- **analysis**: Move the report schema up into analysis/ *(Erhan Kurubas - 9d3a986)*

### 🔧 Code Refactoring

- **analysis**: Drop the unused needs attribute of the rules *(Erhan Kurubas - ea248d9)*
- **riscv**: return the exception frame address with its CSRs *(Erhan Kurubas - ab7f517)*


## v1.18.1 (2026-11-02)

### 🐛 Bug Fixes

- **riscv**: find the exception frame inside a DRAM segment *(Erhan Kurubas - 96f381a)*
- Migrate PyPI release to trusted publishing *(Peter Dragun - 23ea7d9)*


## v1.18.0 (2026-10-29)

### ✨ New Features

- print uptime from the ESP_UPTIME note *(Erhan Kurubas - ab7af9b)*
- print user variables with --print-var *(Erhan Kurubas - b4cb54a)*
- decode RISC-V trace note and label trace buffer regions *(Erhan Kurubas - 7fe282b)*
- Print RISC-V exception CSRs in info_corefile *(Erhan Kurubas - aa90600)*

### 🐛 Bug Fixes

- **cli**: correct --save-core help text *(Erhan Kurubas - d3ccfa4)*
- Finish esp-pylib logging migration and install IDE exception hooks *(Peter Dragun - dff0649)*
- add Python 3.15 support *(Roland Dobai - 99b5820)*
- do not fail when GDB finds no threads *(Erhan Kurubas - d759f81)*
- Use the target-specific GDB for Xtensa core dumps *(Erhan Kurubas - 61014ea)*
- Skip loop registers for ESP32-S2 in binary core dumps *(Erhan Kurubas - ebdc858)*

### 🔧 Code Refactoring

- **gdb**: run all GDB/MI commands through _run_mi *(Erhan Kurubas - fad4596)*


## v1.17.2 (2026-09-16)

### 🐛 Bug Fixes

- Make parttool parser more robust *(Peter Dragun - 6cf19b8)*
- Exclude tests from package *(Peter Dragun - 347c40b)*


## v1.17.1 (2026-08-31)

### 🐛 Bug Fixes

- **cli_ext**: Add argparse compatibility with ESP-IDF *(Peter Dragun - a655573)*


## v1.17.0 (2026-08-24)

### ✨ New Features

- Migrate esp-coredump to use esp-pylib as the base library *(Peter Dragun - 90c409b)*

### 🐛 Bug Fixes

- bump esp-pylib for next-lower ROM ELF revision fallback *(Erhan Kurubas - 3420b5a)*


## v1.16.0 (2026-04-08)

### ✨ New Features

- add esp32s31 support *(Erhan Kurubas - 90462b6)*

### 🐛 Bug Fixes

- map ESP32-H21/H4 chip version in get_target() *(Erhan Kurubas - 3f8b254)*


## v1.15.0 (2026-01-12)

### ✨ New Features

- **loader**: add retry logic for esptool and parttool subprocess calls *(Erhan Kurubas - 44346cc)*

### 🐛 Bug Fixes

- Fix a bug in stack_is_sane filtering psram and rtc_dram address spaces *(LiPeng - d22280d)*


## v1.14.0 (2025-07-28)

### ✨ New Features

- add sha256 header format v2.2 *(Erhan Kurubas - 9141be0)*
- Add ESP32-H4 and ESP32-H21 supports *(Erhan Kurubas - 01a6eab)*


## v1.13.1 (2025-02-03)


## v1.13.0 (2025-02-03)

### ✨ New Features

- add support for new roms.json location *(Peter Dragun - 90a1a68)*

### 🐛 Bug Fixes

- **cli**: provide correct error messages and rework the script structure *(Peter Dragun - f15a82c)*
- Use Posix paths on Windows for loading symbols from file *(Roland Dobai - 4b7d3d8)*
- Fix empty env variable for ROM ELF directory *(Peter Dragun - 1c0295b)*
- close pipes in gdb subprocess *(Peter Dragun - 51fdc71)*


## v1.12.0 (2024-10-03)

### ✨ New Features

- **esp-coredump**: add esp32c61 chip support *(Erhan Kurubas - 7b75c8a)*

### 🐛 Bug Fixes

- **python3.12**: replace distutils with shutil *(Guilhem Saurel - d45c2e7)*
- **gdb**: EspGDB descrutor Thread exceptions fix *(Jakub Kocka - 50692f5)*

---

## v1.11.0 (2024-04-12)

### ✨ New Features

- **esp-coredump**: add esp32c5 chip support *(Erhan Kurubas - e5b6f5a)*
- make serial port arg optional *(Erhan Kurubas - 10c5ea9)*

### 🐛 Bug Fixes

- **coredump**: handle value errors when parsing TCB variable *(Erhan Kurubas - 683d00f)*
- add cli option to pass partition table offset *(Peter Dragun - ac7659d)*

### 📖 Documentation

- add instructions for standalone installation *(Peter Dragun - ce7a387)*

---

## v1.10.0 (2024-01-10)

### ✨ New Features

- **esp-coredump**: add esp32p4 chip support *(Erhan Kurubas - 890d68a)*

---

## v1.9.0 (2023-12-06)

### ✨ New Features

- add auto detection for core file format *(Peter Dragun - 05e02af)*

---

## v1.8.0 (2023-11-20)

### ✨ New Features

- **esp-coredump**: increase version to 1.8.0 *(Erhan Kurubas - 460b9d6)*
- **coredump**: print isr context from elf file *(Erhan Kurubas - 52fb6f2)*

---

## v1.7.0 (2023-08-07)

### ✨ New Features

- **esp-coredump**: increase version to 1.7.0 *(Erhan Kurubas - 0b374a4)*
- **coredump**: parse panic_details from elf file *(Erhan Kurubas - 0361906)*

---

## v1.6.0 (2023-07-05)

### 🐛 Bug Fixes

- **coredump-info**: esp32c2/esp32c6/esp32h2 corefile support *(Alexey Lapshin - 7e3f8f7)*

---

## v1.5.2 (2023-06-06)

### ✨ New Features

- **coredump-info**: retry reading thread info if not successful *(Peter Dragun - d69dc03)*

---

## v1.5.1 (2023-05-22)

### 🐛 Bug Fixes

- increase the version of the package *(Aleksei Apaseev - 6fe11bc)*

---

## v1.5.0 (2023-02-21)

### ✨ New Features

- add functionality to load ROM symbols automatically *(Aleksei Apaseev - 6e53888)*

### 🐛 Bug Fixes

- fix isort error *(Aleksei Apaseev - 954501e)*
- update pre-commit flake8 repo *(Aleksei Apaseev - a57a812)*

---

<div align="center">
    <small>
        <b>
            <a href="https://www.github.com/espressif/cz-plugin-espressif">Commitizen Espressif plugin</a>
        </b>
    <br>
        <sup><a href="https://www.espressif.com">Espressif Systems CO LTD. (2025)</a><sup>
    </small>
</div>
