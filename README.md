# Secure Boot Chain Simulator v5.0 - Native Edition

Upgrade of the v4.0 single-file Tkinter simulator. Team: Rida Sughra (CSEC231102088), Merha Murtaza (CSEC231102086).

## The assembly backend (COAL project)

The verification backend is written in **x86-64 assembly** (about 2,700 lines, GNU `as`, Intel syntax) in `native/asm/`:

| File | Contents |
|---|---|
| `sbc_common.h` | macros for the Linux (System V) and Windows (x64) calling conventions |
| `sbc_asm.S` | SHA-256 compression (portable and SHA-NI), constant-time and early-exit compare, Fletcher-16, CPUID |
| `sbc_crypto.S` | SHA-256 with padding, HMAC-SHA256, PCR extend, Merkle root, cycle-counter timing |
| `sbc_verify.S` | **the engine**: 14 stages, check table, jump table, MAC / revocation / replay / rollback / Merkle / PCR checks, report |
| `sbc_main.S` | stand-alone Linux program (`_start`, system calls, no libc) |

Python (desktop UI, CLI, reverse-engineering lab, 16-bit emulator, tests) only prepares inputs and shows results.

**Demonstration (pure assembly program, normal and suspicious boots):**

```
./setup.sh && ./demo.sh          # 23 scenarios; ./demo.sh -v prints every report
native/build/sbc_verify --selftest
native/build/sbc_verify testcases/kernel_tamper/boot.img testcases/kernel_tamper/trust.bin
```

**Documentation for the submission:** `docs/PROJECT_REPORT.pdf` / `.docx` (problem statement, objectives,
methodology, architecture and flowchart, results, COAL analysis, security analysis). The Markdown sources are
`docs/REPORT.md`, `docs/COAL_ANALYSIS.md`, `docs/SECURITY_ANALYSIS.md`; rebuild with `python tools/build_report.py`.

## Other changes compared with v4.0

| Area | v4.0 | v5.0 |
|---|---|---|
| Code | one file, 2,249 lines | package `sbc/`, small modules, 125 automated tests |
| Verification | scripted by attack name | **computed** by the assembly engine from real bytes (HMAC tags, digests, Merkle tree, PCR chain, revocation, replay, rollback) |
| Reference | none | an independent Python engine; the two agree in 207 of 207 comparisons |
| Attacks | flags | byte mutations of a virtual boot disk (19 of 22), 3 behavioural probes |
| Error handling | a crashing check counted as PASS | fail-closed everywhere |
| Interface | Tkinter | PySide6 (Qt 6), dark/light themes, 11 pages |
| Reversing | none | Reverse Lab, 16-bit emulator and debugger, fuzzing, what-if matrix |

## Install and run

Python 3.10 or newer. Linux and Windows are both supported.

**Linux (Kali, Ubuntu, Debian ...)**

```
sudo apt install python3-venv gcc libxcb-cursor0 libegl1     # once
./setup.sh        # creates .venv, installs PySide6 + cryptography, builds the assembly library
./run.sh          # desktop application
./run.sh --cli --all
```

If `./setup.sh` is not executable run `chmod +x *.sh` first. Do not use `run.bat` on Linux (it is the Windows launcher).

**Windows**

```
setup.bat         # needs Python and MinGW-w64 gcc on PATH (MSYS2: pacman -S mingw-w64-ucrt-x86_64-gcc)
run.bat
```

Both platforms also work by hand:

```
pip install -r requirements.txt
python native/build.py          # assembly library (needs gcc)
python main.py                  # desktop application
python main.py --cli --all      # command line, no Qt needed
python -m unittest discover -s tests -t .
```

Without the native library the program still works with the Python fallback ("native backend OFF" in the status
bar). The assembly is GNU `as` Intel syntax (`native/asm/sbc_asm.S`, assembled by gcc, no NASM needed) and handles
the Windows x64 and System V calling conventions.

Troubleshooting: `No module named 'PySide6.QtWidgets'` means PySide6 is only partly installed. Use the virtual
environment above (`pip install --force-reinstall -r requirements.txt`). "Could not load the Qt platform plugin
xcb" on Linux: `sudo apt install libxcb-cursor0`.

Quick start in Roman Urdu: Linux par `./setup.sh` phir `./run.sh`; Windows par `setup.bat` phir `run.bat`.

## Advanced features (new in this edition)

* **SHA-NI assembly path.** `sbc_sha256_compress_shani` uses the CPU's SHA instructions (about 6x faster than the
  portable assembly, on par with OpenSSL). It is picked automatically from CPUID and can be switched in Settings.
* **Real timing side channel.** `sbc_time_compare` measures CPU cycles with the TSC. The early-exit comparison gets
  slower the more bytes match; the constant-time one stays flat (Analysis > Performance, `--bench`).
* **16-bit x86 emulator and debugger.** Step through the lab boot sector, breakpoints, registers, memory, BIOS
  output. No QEMU needed (Emulator page, `--emulate`).
* **What-if matrix.** Every attack against every defence switched off, with blast radius and single points of
  failure; shows defence in depth, for example the measured boot still stops a leaked-key attack when the
  revocation list is off (Analysis page, `--whatif`).
* **Fuzz campaigns.** Flip random bits anywhere on the disk; the chain must halt every time (Analysis page,
  `--fuzz 1000`).
* **Chain-of-trust graph**, dashboard, heat map and charts in the interface.

## Useful commands

```
python main.py --cli --list
python main.py --cli --attack key_compromise -vv
python main.py --cli --attack fs_tamper --weaken dm-verity     # attacker wins when the defence is off
python main.py --cli --all --export html:report.html
python main.py --cli --selftest                                 # check the assembly backend (library)
python main.py --cli --whatif | --fuzz 1000 | --bench | --emulate clean -v
```

## Things worth knowing

* With `--weaken dbx` a leaked-key attack is no longer stopped at stage s1, but measured boot still catches it at
  s8 (PCR mismatch). Only with strict TPM off as well does the attack succeed. This layered behaviour is real,
  not scripted.
* The lab boot sector (`sbc/reversing/targets/stage1.bin`) is real 16-bit code. To rebuild it: `python native/boot/build_boot.py` (needs `as` and `ld`).
* Reverse Lab guide: `docs/labs.md`. Architecture: `docs/architecture.md`.

## Status of testing

Verified during development: the assembly library (NIST vectors, one million "a", 2,000 random inputs, block
boundaries), all 23 scenarios on default settings plus weakened settings, fail-closed behaviour, the Python
fallback, signatures with four algorithms, the disassembler against `objdump`, the lab levels, reports and CLI.
The desktop UI was checked with a stand-in for PySide6 (PySide6 was not installable in the build environment), so
run `python -m unittest tests.test_ui_smoke` after installing PySide6: it then builds the real window offscreen.
The Windows DLL build and the QEMU boot of `boot.img` (lab level 5) were not run here.
