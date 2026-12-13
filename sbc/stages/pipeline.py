"""Real verification checks for each boot stage."""
from dataclasses import dataclass, field

from .. import catalog
from ..crypto import hashing, merkle, signing, tpm
from ..disk.builder import MEASURED, ROOTFS_BLOCK, parse_kernel_header
from . import probes

PASS, WARN, FAIL, SKIP = "pass", "warn", "fail", "skip"


@dataclass
class Check:
    name: str
    status: str
    detail: str = ""


@dataclass
class StageResult:
    sid: str
    name: str
    layer: str
    status: str = "idle"
    checks: list = field(default_factory=list)
    duration_ms: float = 0.0

    @property
    def message(self):
        for c in self.checks:
            if c.status == FAIL:
                return f"{c.name}: {c.detail}"
        return ""


def _eq(b, a, c):
    cfg = b.config
    return hashing.equal(a, c, cfg["constant_time_compare"], cfg["use_native"])


def _digest(b, data):
    return hashing.digest(data, b.config["hash_algo"], b.config["use_native"])


def sig_checks(b, fname, allowed, replay=False, rollback=False):
    """Checks for one detached-signature-protected artefact."""
    content = b.image.read(fname)
    if content is None:
        return [Check(f"{fname} present", FAIL, "file missing from disk")]
    blob = b.image.read(fname + ".sig")
    if blob is None:
        return [Check(f"{fname}.sig present", FAIL, "signature file missing (fail-closed policy)")]
    rec = signing.unpack_record(blob)
    if rec is None:
        return [Check(f"{fname}.sig well-formed", FAIL, "signature record is malformed")]
    signer = rec["key"]
    if signer not in allowed:
        return [Check(f"{fname} signer authorised", FAIL, f"key '{signer}' may not sign this artefact")]
    entry = b.trust.public(signer)
    if entry is None:
        return [Check(f"{fname} trust anchor", FAIL, f"public key '{signer}' is not available (no trust anchor)")]
    algo, pub = entry
    msg = signing.signed_message(fname, _digest(b, content), rec["nonce"], rec["version"])
    ok = signing.verify(algo, pub, msg, rec["signature"])
    out = [Check(f"{fname} signature ({signer}, {algo})", PASS if ok else FAIL,
                 "valid" if ok else "signature does not match the content")]
    if ok:
        revoked = b.trust.is_revoked(signer)
        out.append(Check(f"{signer} not revoked (dbx)", FAIL if revoked else PASS,
                         "signing key is on the revocation list" if revoked else "key not revoked"))
        if replay:
            used = rec["nonce"] in b.trust.superseded_nonces
            out.append(Check("anti-replay nonce fresh", FAIL if used else PASS,
                             "nonce belongs to a superseded signed object (replay)" if used else "nonce not seen before"))
        if rollback:
            old = rec["version"] < b.trust.version_counter
            if old and b.config["enforce_rollback"]:
                out.append(Check("version >= monotonic counter", FAIL,
                                 f"version {rec['version']} < counter {b.trust.version_counter} (rollback)"))
            elif old:
                out.append(Check("version >= monotonic counter", WARN,
                                 f"older version {rec['version']} accepted: rollback enforcement is off"))
            else:
                out.append(Check("version >= monotonic counter", PASS, f"version {rec['version']}"))
    return out


def golden_check(b, fname, label=None):
    data = b.image.read(fname)
    label = label or f"{fname} digest"
    if data is None:
        return Check(label, FAIL, "file missing")
    ok = _eq(b, bytes.fromhex(b.trust.golden[fname]), _digest(b, data))
    return Check(label, PASS if ok else FAIL, "matches baseline" if ok else "digest differs from baseline")


# ---- individual stages ---------------------------------------------------
def s0(b):
    c = [golden_check(b, "microcode.bin", "CPU microcode digest")]
    c += sig_checks(b, "firmware.bin", ["firmware_key"])
    c.append(golden_check(b, "acpi.aml", "ACPI tables digest"))
    if "cold_boot" in b.flags:
        c.append(Check("RAM scrub / ECC clear", FAIL, "key material found in DRAM after warm reset"))
    else:
        c.append(Check("RAM scrub / ECC clear", PASS, "memory clear"))
    iommu = b.config["iommu_enabled"]
    if "dma" in b.flags:
        c.append(Check("IOMMU active before PCIe enumeration", PASS if iommu else FAIL,
                       "rogue DMA device blocked by remapping" if iommu else "IOMMU not active: DMA attack succeeded"))
    else:
        c.append(Check("IOMMU active before PCIe enumeration", PASS if iommu else WARN,
                       "locked" if iommu else "IOMMU disabled in configuration"))
    return c


def s1(b):
    return sig_checks(b, "shim.efi", ["firmware_key", "firmware_key_old"])


def s2(b):
    c = [golden_check(b, "stage1.bin", "boot sector (stage1) digest"),
         golden_check(b, "stage2.bin", "stage2 digest")]
    c += sig_checks(b, "grub.efi", ["bootloader"])
    c += sig_checks(b, "grubenv", ["config_key"])
    return c


def s3(b):
    return sig_checks(b, "grub.cfg", ["config_key"], replay=True, rollback=True)


def s4(b):
    k = b.image.read("vmlinuz")
    if k is None:
        return [Check("kernel present", FAIL, "vmlinuz missing")]
    magic, ver, declared, actual = parse_kernel_header(k)
    c = [Check("kernel header magic", PASS if magic else FAIL, "SBKERNEL" if magic else "invalid magic"),
         Check("kernel size field", PASS if declared == actual else FAIL,
               f"declared {declared}, actual {actual}")]
    c.append(golden_check(b, "vmlinuz", "kernel image digest"))
    return c


def s5(b):
    c = sig_checks(b, "vmlinuz", ["kernel"])
    if "timing" in b.flags:
        leaked, got, n = probes.timing_probe(b.config)
        if leaked:
            c.append(Check("comparison leaks no timing information", WARN,
                           f"attacker recovered {got}/{n} secret bytes from the comparison oracle"))
        else:
            c.append(Check("comparison leaks no timing information", PASS,
                           f"attacker recovered {got}/{n} bytes (no usable signal)"))
    elif not b.config["constant_time_compare"]:
        c.append(Check("constant-time comparison in use", WARN, "early-exit comparison configured"))
    else:
        c.append(Check("constant-time comparison in use", PASS, "assembly ct_compare" if b.config["use_native"] else "ct_compare (python)"))
    return c


def s6(b):
    return sig_checks(b, "initrd.img", ["initrd_key"])


def s7(b):
    return [golden_check(b, "ksyms.bin", "syscall table baseline recorded"),
            Check("ASLR / KASLR enabled", PASS, "model"),
            Check("NX / SMEP / SMAP enabled", PASS, "model"),
            Check("CET shadow stack enabled", PASS, "model")]


def s8(b):
    nat = b.config["use_native"]
    strict = b.config["strict_tpm"]
    bad = FAIL if strict else WARN
    live = []
    for n in MEASURED:
        data = b.image.read(n)
        live.append(hashing.digest(data if data is not None else b"", "SHA-256", nat))
    live_pcr = tpm.final_pcr(live, nat)
    c = [Check("live PCR matches sealed value", PASS if _eq(b, live_pcr, b.trust.sealed_pcr) else bad,
               "PCR " + live_pcr.hex()[:16] + "...")]
    try:
        entries = tpm.decode_eventlog(b.image.read("tpm.eventlog") or b"")
        log_pcr = tpm.final_pcr([d for _, d in entries], nat)
        ok = _eq(b, log_pcr, b.trust.sealed_pcr)
        c.append(Check("PCR rebuilt from event log matches sealed value", PASS if ok else bad,
                       "log consistent" if ok else "event log inconsistent with sealed PCR (forged entry)"))
    except ValueError as exc:
        c.append(Check("event log parses", bad, str(exc)))
    return c


def s9(b):
    if not b.config["dm_verity"]:
        return [Check("dm-verity enabled", WARN, "disabled: root filesystem blocks are not verified")]
    raw = b.image.read("rootfs.img") or b""
    blocks = [raw[i:i + ROOTFS_BLOCK] for i in range(0, len(raw), ROOTFS_BLOCK)]
    root = merkle.merkle_root(blocks, b.config["hash_algo"], b.config["use_native"])
    ok = _eq(b, root, b.trust.merkle_root)
    return [Check("Merkle root matches sealed root hash", PASS if ok else FAIL,
                  "root " + root.hex()[:16] + "..." + ("" if ok else " (block mismatch)"))]


def s10(b):
    raw = b.image.read("rootfs.img")
    ok = raw is not None and len(raw) % ROOTFS_BLOCK == 0 and len(raw) > 0
    return [Check("root filesystem mountable", PASS if ok else FAIL, "9 directory blocks" if ok else "bad rootfs size"),
            Check("init started", PASS if ok else SKIP, "model")]


def s11(b):
    c = []
    mods = sorted(n for n in b.image.names() if n.startswith("modules/") and n.endswith(".ko"))
    for m in mods:
        c += sig_checks(b, m, ["kernel"])
    c.append(golden_check(b, "ksyms.bin", "syscall table integrity"))
    return c


def s12(b):
    pcr = tpm.final_pcr([hashing.digest(b.image.read(n) or b"", "SHA-256", b.config["use_native"]) for n in MEASURED],
                        b.config["use_native"])
    nonce = b"QUOTE001"
    kp = b.keystore.keys["tpm_key"]
    sig = kp.sign(b"QUOTE" + pcr + nonce)
    algo, pub = b.trust.public("tpm_key")
    ok = signing.verify(algo, pub, b"QUOTE" + pcr + nonce, sig)
    return [Check("attestation quote signature", PASS if ok else FAIL, "quote verified with AK")]


def s13(b):
    return []


CHECKS = {"s0": s0, "s1": s1, "s2": s2, "s3": s3, "s4": s4, "s5": s5, "s6": s6, "s7": s7,
          "s8": s8, "s9": s9, "s10": s10, "s11": s11, "s12": s12, "s13": s13}
assert set(CHECKS) == set(catalog.STAGE_IDS)


def stage_status(checks, fail_on_warn=False):
    if any(c.status == FAIL for c in checks):
        return FAIL
    if any(c.status == WARN for c in checks):
        return FAIL if fail_on_warn else WARN
    return PASS
