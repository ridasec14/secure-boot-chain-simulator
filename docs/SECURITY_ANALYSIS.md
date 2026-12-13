# 10. Security Analysis

## 10.1 What is protected, and what is trusted

**Assets:** the integrity of every stage of the boot chain (firmware, boot sectors, boot loader and its
configuration, kernel, initrd, kernel modules, root filesystem, syscall table) and of the record of what ran
(the measurement log / PCR).

**Trusted computing base (assumptions):** the verifier code itself, the *trust block* (keys, baseline digests,
sealed PCR, Merkle root, version counter, revoked keys, superseded nonces) and the CPU. In a real machine the
trust block would sit in a place the attacker cannot write (fuses, TPM NV storage, signed firmware). Here it
is a separate file that the attacker is assumed *not* to control.

## 10.2 Threat model

**Attacker capabilities.** The attacker can change any byte of the boot disk (offline access, malware with
disk access, compromised update server), can supply an old but genuine file, can observe the verifier's
timing, can have a leaked signing key, and can attach hardware (DMA device, cold-boot access).

| Threat | Example scenarios in this project | Attacker cannot ... |
|---|---|---|
| Modification of boot artefacts | bootloader_replace, shim_tamper, kernel_tamper, kernel_replace, initrd_tamper, config_tamper, grub_env_attack, acpi_tamper, bios_implant, supply_chain, fs_tamper, module_inject | produce a valid tag without a key |
| Removal of protection | sig_remove, key_remove | make a missing record count as valid |
| Re-use of genuine material | replay (superseded nonce), rollback (old version) | change the trust block |
| Key compromise | key_compromise (valid tag, revoked key) | un-revoke the key |
| Record forgery | tpm_bypass (forged event-log entry) | recompute the sealed PCR |
| Run-time tampering | rootkit (hooked syscall table) | change the baseline digest |
| Hardware / side channel | dma_attack, cold_boot, timing | disable the IOMMU or the constant-time compare through the image |

**Out of scope:** physical attacks on the CPU, compromise of the verifier binary or of the trust block, denial
of service, bugs in the hardware, an attacker who owns an *unrevoked* key.

## 10.3 Detection logic

Each check is a row of the table `sbc_desc_table`. The decision is always: *recompute from the bytes, compare
with a trusted value, treat every doubt as failure*.

| Mechanism | Assembly routine | Detects | Reason shown |
|---|---|---|---|
| Baseline digest | `h_gold` -> `sbc_sha256` + `cmpmem` | any change of unauthenticated fixed files: microcode, ACPI tables, boot sectors, kernel image, syscall table | "digest differs from baseline", "no baseline digest" |
| Authentication tag | `mac_core` -> `sbc_hmac_sha256` | any change of an authenticated file (its digest is inside the message) | "tag does not match the content" |
| Missing record | `mac_core` | deleted or malformed `.mac` file | "authentication record missing", "malformed" |
| Signer policy | `eq24` against 2 allowed names | a valid tag made by the wrong key | "signer not authorised" |
| Trust anchor | key table scan | removed or unknown key | "no trust anchor" |
| Revocation (dbx) | revoked flag of the key | a *correct* tag from a leaked key | "signing key is revoked" |
| Anti-replay | nonce list scan | re-use of a superseded signed object | "nonce belongs to a superseded object" |
| Anti-rollback | version vs. monotonic counter | an older genuine release | "version below the monotonic counter" |
| Kernel header | `h_khdr` | invalid magic, wrong declared size | "invalid magic", "declared size differs" |
| Measured boot | `h_pcr`, `h_log` -> `sbc_pcr_extend` | modified measured file, forged or malformed event log | "PCR does not match", "event log malformed" |
| dm-verity | `h_merkle` -> `sbc_merkle_root` | any changed 1 KiB block of the root filesystem | "Merkle root differs from sealed root" |
| Behavioural | `h_ram`, `h_iommu`, `h_timing` | cold boot residue, DMA without IOMMU, comparison that leaks timing | "key material found in DRAM", "DMA attack succeeded", "attacker recovered the secret" |
| Fail-closed stage logic | `sbc_verify_boot` | first failed stage halts, later stages SKIP; unusable trust block halts at s0 | "trust block or image unusable" |

**Defence in depth.** Several attacks are stopped by more than one mechanism. A leaked-key shim passes the tag
check and is stopped by revocation; if revocation is switched off it is still stopped at stage s8 because the
measured PCR no longer equals the sealed value. The what-if analysis (Python layer) lists exactly which
defence alone protects against which attack: `dm-verity` for filesystem tampering, the `strict TPM` flag for the
forged log, the constant-time comparison for the timing attack.

**Timing.** All comparisons of digests and tags go through `cmpmem`, which calls the constant-time routine
unless the configuration disables it. The assembly timing probe plays the attacker: with the constant-time
routine it recovers 0 of 8 secret bytes; with the early-exit routine it recovers all 8.

## 10.4 Evidence

* 23 of 23 scenarios behave as expected in the stand-alone assembly program (`./demo.sh`).
* The assembly engine and the independent Python engine agree in 207 of 207 comparisons (23 scenarios under 9
  configurations, including every defence switched off).
* 2,000 random single-bit flips over the whole image: all 1,983 effective flips were detected (the 17
  remaining ones changed only text that no digest covers).
* Tag forging: flipping any of the first or last bit of every byte of a tag stops the boot at the right stage.
* 800 random or corrupted images and trust blocks: no crash, always fail-closed.

## 10.5 Limitations

1. **Software model.** It does not run in firmware, there is no hardware root of trust, no real TPM and no
   protection against a compromised verifier or trust block.
2. **Symmetric authentication.** The assembly engine uses HMAC-SHA256 with secrets stored in the trust block, so
   whoever can read the trust block can forge tags. A real design verifies *asymmetric* signatures with a
   public key only. The Python layer does verify Ed25519 / ECDSA / RSA signatures, but the assembly engine does
   not (implementing Ed25519 in assembly was out of scope).
3. **Time of check to time of use.** The verifier checks a snapshot; a file changed after the check is not seen.
4. **Behavioural attacks are modelled**, not executed: cold boot, DMA and the timing attack are represented by
   flags and a probe, not by real hardware.
5. **Fixed hash.** The engine uses SHA-256 only; other hash settings fall back to the Python engine.
6. **Capacity limits.** 64 keys, 64 baseline digests, 256 nonces, 200 report entries, 4,096 directory entries,
   1,024 Merkle blocks; larger inputs are rejected (fail-closed) or truncated in the log.
7. **Not re-entrant.** The state is held in static variables, so one verification at a time per process.
8. **Platform coverage.** The Linux build was run here; the Windows (MinGW-w64) build uses the same sources and
   the Microsoft calling-convention macros but was not executed. The SHA-NI routine needs a CPU with the SHA
   extensions; otherwise the portable routine is used.
9. **The timing probe is deterministic**; real timing attacks over a network or in a noisy system are harder
   than the lab model, which is why only the comparison function itself is claimed to be constant time.

## 10.6 False positives and false negatives

**False positives (a good boot is stopped).**

* *Legitimate updates.* A new kernel, boot loader or configuration changes a digest or version. The baseline
  digests, MAC records, sealed PCR and Merkle root must be regenerated together; otherwise the update looks
  like an attack. The version counter must be raised, never lowered.
* *Revocation* of a key that is still in use stops everything signed with it.
* *Stale nonce list* entries: a superseded nonce must not be re-used by the vendor.
* *Dependence on the configuration:* with `fail on warning` enabled, a harmless warning (for example the IOMMU
  being off on a test machine) halts the boot.
* *Corrupted but harmless media errors* (a flipped bit in a log description) are not failures here: the
  verifier ignores text that no digest covers, which is why the fuzz test counts 17 changes as "neutral".
* The entropy-based implant detector in the Reverse Lab (a heuristic of the Python layer) can mark a compressed
  or encrypted but legitimate file as suspicious.

**False negatives (a bad boot is accepted).**

* An attacker who obtains an unrevoked key *and* the matching secret can create valid records.
* Switching off a defence (dm-verity, strict TPM, constant-time compare) removes the only barrier against the
  attack it covers - the what-if table shows these single points of failure.
* Changes the digests do not cover (descriptive text in the event log) are not detected.
* A run-time attack after verification (the verifier checks once).

**Design choices that reduce both kinds of error:** every check reports a precise reason; warnings and
failures are separate; the first failing stage is named; the default configuration enables every defence;
unknown or malformed input is always treated as a failure.

## 10.7 Recommendations

Use asymmetric signatures verified with a public key held in the trust block; keep the trust block in tamper
-evident storage; re-measure at run time; automate regeneration of baselines when a release is built; keep the
revocation list and the version counter in monotonic non-volatile storage.
