---
title: "Secure Boot Chain Verifier in x86-64 Assembly"
subtitle: "Computer Organization and Assembly Language (COAL) - Project Report"
author: "Rida Sughra (CSEC231102088) and Merha Murtaza (CSEC231102086)"
---

# 1. Problem Statement

When a computer starts, firmware loads a boot loader, the boot loader loads the kernel, and the kernel
starts the operating system. Each stage trusts the one before it. A *bootkit* is malware that inserts
itself into this sequence; it runs before any security software and survives a reinstallation of the
operating system. Real defences are *secure boot* (every stage checks the signature or digest of the next
stage before running it) and *measured boot* (every stage is recorded in a TPM register, so the final value
proves which code ran).

The task of this project is to build, in assembly language, the **backend that decides whether a boot image
is normal or suspicious**: it must read a boot image, recompute cryptographic digests and authentication
tags with its own CPU instructions, compare them with trusted reference values, and halt with a precise
reason when something has been modified.

The previous version of the project (v4.0) was a single Python file whose "detection" was scripted: the
result of every attack was decided by the attack's name, not by looking at bytes. It also had no assembly
code. Version 5.0 fixes both problems.

# 2. Objectives

1. Write the complete verification backend - SHA-256, HMAC, Merkle tree, PCR chain, the 14-stage engine and
   the report - in well-commented **x86-64 assembly language** (about 2,700 lines).
2. Make every decision *computed from real bytes*: a change of a single bit anywhere in the boot image must
   be noticed.
3. Provide a **working demonstration** with a normal boot and 22 suspicious boots (tampered boot loader,
   kernel, configuration, replayed or rolled-back files, leaked signing key, forged TPM log, rootkit,
   cold-boot / DMA / timing attacks, ...).
4. Explain the machine-level design: registers, memory layout, instructions, stack usage and CPU operations
   (the COAL analysis), and the security properties (threat model, detection logic, limitations, false
   positives).
5. Keep a Python layer (desktop interface, command line, tests, reverse-engineering lab) that only prepares
   inputs and shows results.

# 3. Methodology

**Design.** The verifier is *data driven*. The 14 boot stages own a table of check descriptors (88 bytes each,
`sbc_desc_table`). A check type selects an assembly routine through a position-independent **jump table**.
Adding a check means adding one table row, not new control flow.

**Authentication model.** Every protected file `X` has a detached record `X.mac` holding a key name, a nonce,
a version and a 32-byte tag, where
`tag = HMAC-SHA256(key, "SBC-MAC1" || name || nonce || version || SHA-256(X))`.
Unprotected-but-fixed files (microcode, ACPI tables, boot sectors, kernel image, syscall table) are compared
with a *baseline digest*. The trust block (keys, baselines, sealed PCR, Merkle root, version counter, list of
superseded nonces, switches) is the root of trust handed to the verifier.

**Fail-closed rule.** A missing file, a missing or malformed record, an unknown key, a truncated or corrupted
input, or any mismatch is a failure. The first failing stage halts the boot; later stages are marked SKIP.

**Validation strategy.**

* *Known-answer tests* of SHA-256 (NIST vectors, one million "a"), HMAC and Merkle tree against Python's
  `hashlib` / `hmac`.
* *Differential testing*: the assembly engine is compared with an independent Python reference engine for
  23 scenarios under 9 different configurations (207 comparisons).
* *Fuzzing*: random single-bit flips over the whole image.
* *Robustness tests*: random garbage as image or trust block must never crash the assembly code.
* *Demonstration*: the standalone assembly program is run on a normal and on 22 suspicious images.

**Tools.** GNU assembler (Intel syntax, run through the C preprocessor so one source builds for the Linux
System V and the Windows x64 calling convention), GCC only as assembler/linker driver, Python 3 for the
interface and tests, `objdump` to cross-check a disassembler.

# 4. Architecture and Flowchart

![Architecture](img/architecture.png){width=100%}

The assembly backend has three source files that form a library (used by Python through `ctypes`) and, together
with a fourth file, a stand-alone Linux program that needs no C library.

| File | Lines | Contents |
|---|---|---|
| `sbc_common.h` | 49 | macros for the two calling conventions, stack-alignment rules |
| `sbc_asm.S` | 483 | SHA-256 compression (portable and with the SHA-NI instructions), constant-time and early-exit comparison, Fletcher-16, CPUID |
| `sbc_crypto.S` | 451 | one-shot SHA-256 with padding, HMAC-SHA256, PCR extend, Merkle root, engine selection, cycle-counter timing |
| `sbc_verify.S` | 1195 | the verification engine: directory parser, event-log parser, MAC check, 11 check handlers, jump table, check table, stage loop, report |
| `sbc_main.S` | 566 | stand-alone program: `_start`, argument parsing, `read`/`write`/`exit` system calls, report printing, self-test |

![Flowchart of the verification engine](img/flowchart.png){width=92%}

The boot image (`boot.img`) is a real disk image: sector 0 is a 512-byte real-mode boot sector written in
assembly, sector 1 is the second stage, and a directory of files follows.

![Memory layout of the input, trust block and report](img/memory.png){width=100%}

# 5. Implementation Summary

**The 14 stages and what the assembly code checks**

| Stage | Name | Checks performed by the assembly engine |
|---|---|---|
| s0 | Power-on / POST | microcode digest, `firmware.bin` tag, ACPI digest, RAM scrub (cold boot), IOMMU (DMA) |
| s1 | UEFI shim | `shim.efi` tag, allowed signer, key revoked? |
| s2 | Boot loader | boot sector and stage-2 digests, `grub.efi` tag, `grubenv` tag |
| s3 | Boot configuration | `grub.cfg` tag, nonce replayed?, version below the monotonic counter? |
| s4 | Kernel header | magic `SBKERNEL`, declared size, kernel digest |
| s5 | Kernel signature | `vmlinuz` tag; timing-oracle probe / constant-time hygiene |
| s6 | initrd | `initrd.img` tag |
| s7 | Memory protection | syscall-table baseline, model checks |
| s8 | TPM / measured boot | PCR rebuilt from the live files and from the event log, both compared with the sealed value |
| s9 | dm-verity | Merkle root of the root filesystem rebuilt and compared |
| s10 | OS start | root filesystem size sane |
| s11 | Runtime integrity | tag of every `modules/*.ko`, syscall table digest |
| s12, s13 | Attestation, trusted state | informational; trusted state reached when nothing failed |

**Interface of the library**

```
int  sbc_verify_boot(struct sbc_ctx *ctx);                   // the engine
void sbc_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
void sbc_hmac_sha256(const uint8_t key[32], const uint8_t *msg, size_t len, uint8_t out[32]);
int  sbc_merkle_root(const uint8_t *data, size_t len, uint8_t out[32]);
void sbc_pcr_extend(uint8_t pcr[32], const uint8_t meas[32]);
int  sbc_ct_compare(a, b, n);            // constant time, 0 = equal
size_t sbc_naive_compare(a, b, n);       // early exit: leaks the matching prefix (for the timing lab)
uint32_t sbc_cpuid_features(void);       // SSE4.1 / AVX2 / SHA-NI / SSSE3 bits
uint64_t sbc_time_ct(...), sbc_time_naive(...)   // TSC cycles
```

# 6. Demonstration

## 6.1 How to run

```
./setup.sh                 # once: virtual environment, dependencies, builds the assembly (needs gcc)
./demo.sh                  # runs the PURE ASSEMBLY program on a normal and on 22 suspicious images
./demo.sh -v               # same, with the full report of every image
native/build/sbc_verify --selftest
native/build/sbc_verify testcases/kernel_tamper/boot.img testcases/kernel_tamper/trust.bin
./run.sh                   # desktop application (Python UI on top of the same assembly backend)
```

## 6.2 Normal case

```
Secure Boot Chain - assembly verifier (x86-64, no libc)
  s0   PASS  System Power-On & POST
  s1   PASS  UEFI Shim & Secure Boot Handoff
  ...
  s13  PASS  Trusted State Achieved

RESULT: TRUSTED - the chain of trust was established (exit 0)
```

## 6.3 Suspicious case (a validly formed signature made with a leaked key)

```
  s0   PASS  System Power-On & POST
  s1   FAIL  UEFI Shim & Secure Boot Handoff
        FAIL signer not revoked (dbx) - signing key is revoked
  s2   SKIP  GRUB2 Bootloader Initialisation
  ...
RESULT: HALTED at stage s1 (UEFI Shim & Secure Boot Handoff)     (exit 1)
```

Here the HMAC tag is *correct* (the attacker owns the leaked key); the boot is stopped only because the key is
on the revocation list. This shows that the engine checks more than the tag.

## 6.4 All test cases (output of `./demo.sh`)

| Scenario | Kind | Expected | Result of the assembly program |
|---|---|---|---|
| none | normal boot | trusted | TRUSTED, exit 0 |
| bootloader_replace | bytes of `grub.efi` replaced | halt s2 | HALTED s2 |
| config_tamper | `grub.cfg` edited (`sig_enforce=0 init=/bin/sh`) | halt s3 | HALTED s3 |
| kernel_replace | kernel swapped, header invalid | halt s4 | HALTED s4 |
| kernel_tamper | 4 bytes of the kernel patched | halt s4 | HALTED s4 |
| sig_remove | `vmlinuz.sig` / `.mac` deleted | halt s5 | HALTED s5 |
| fs_tamper | two root filesystem blocks changed | halt s9 | HALTED s9 |
| rollback | older, validly authenticated config | halt s3 | HALTED s3 |
| key_remove | embedded boot-loader key removed | halt s2 | HALTED s2 |
| rootkit | syscall table hooked at run time | halt s11 | HALTED s11 |
| module_inject | unsigned `evil.ko` added | halt s11 | HALTED s11 |
| replay | superseded signed config replayed | halt s3 | HALTED s3 |
| timing | timing side-channel attack | mitigated | TRUSTED (attacker recovers 0 of 8 bytes) |
| cold_boot | key material left in DRAM | halt s0 | HALTED s0 |
| supply_chain | backdoored microcode blob | halt s0 | HALTED s0 |
| bios_implant | 512 bytes of firmware replaced | halt s0 | HALTED s0 |
| tpm_bypass | forged event-log entry | halt s8 | HALTED s8 |
| shim_tamper | bytes of `shim.efi` patched | halt s1 | HALTED s1 |
| grub_env_attack | `grubenv` redirected | halt s2 | HALTED s2 |
| initrd_tamper | backdoor written into initrd | halt s6 | HALTED s6 |
| dma_attack | rogue DMA device | mitigated | TRUSTED (IOMMU blocks it) |
| key_compromise | shim signed with a revoked key | halt s1 | HALTED s1 |
| acpi_tamper | AML injected into ACPI table | halt s0 | HALTED s0 |

**23 of 23 scenarios behave as expected.** Error handling was also demonstrated: missing files give exit code
2, random garbage as image or trust block gives HALTED at stage s0, and a truncated trust block is rejected.

# 7. Results

| Measurement | Result |
|---|---|
| Automated tests | 125 tests, all pass (`python -m unittest discover -s tests -t .`) |
| SHA-256 in assembly | identical to `hashlib` for NIST vectors, 1,000,000 x "a", 2,000 random inputs, all block-boundary lengths (both the portable and the SHA-NI routine) |
| HMAC-SHA256 and Merkle root | identical to Python's `hmac` and to the reference tree for random keys / messages / sizes up to 100 KiB |
| Differential test | assembly engine = Python reference engine in all 207 cases (23 scenarios x 9 configurations): same halted stage, same outcome, same status of all 14 stages |
| Fuzzing | 2,000 random single-bit flips over the whole image: 1,983 detected, 17 "neutral" (they leave every digest unchanged, e.g. the description column of the event log), **0 undetected** |
| Robustness | 800 random / corrupted images and trust blocks: no crash, always fail-closed |
| Throughput of SHA-256 | portable assembly about 250 MiB/s, SHA-NI assembly about 1,650 MiB/s (OpenSSL: about 1,750 MiB/s) |
| Time of one complete verification (including attack set-up) | about 0.14 ms (assembly) against 0.61 ms (Python reference) |
| Size of the stand-alone program | 15,666 bytes of code, no libc |

**What-if analysis** (every attack with each defence switched off): with all defences on no attack succeeds;
switching off dm-verity lets `fs_tamper` through, switching off the strict TPM check lets `tpm_bypass` through,
and a non-constant-time comparison lets the timing attack recover the secret. Many other defences are *redundant
on purpose*: when the revocation list is disabled the leaked-key attack is still stopped, one stage later (s8),
by the PCR check - a demonstration of defence in depth.

# 8. Conclusion

The verifier is a complete, working assembly-language program: it parses a disk image, computes SHA-256 and
HMAC with its own rotate/xor/add code (and, when the CPU has them, the SHA-NI instructions), rebuilds a Merkle
tree and a PCR chain, applies replay, rollback and revocation policy, and prints a precise verdict. It was
validated against independent implementations, by fuzzing and by 23 demonstration scenarios. The Python
desktop application, the reverse-engineering laboratory and the 16-bit emulator build on top of it.

**Possible extensions:** asymmetric signature verification (Ed25519) in assembly, a real UEFI/BIOS boot
sector that calls this code, AVX2 multi-buffer hashing.
