"""Python side of the assembly verification engine: builds the trust block, calls
sbc_verify_boot() and turns its binary report into StageResult / Check objects."""
import ctypes
import struct
from dataclasses import dataclass, field

from .. import catalog
from ..stages.pipeline import Check, StageResult
from .native import NATIVE

F_DMV, F_ROLL, F_TPM, F_IOMMU, F_CT, F_FOW = 1, 2, 4, 8, 16, 32
A_COLD, A_DMA, A_TIMING = 1, 2, 4
STATUS = {0: "idle", 1: "pass", 2: "warn", 3: "fail", 4: "skip"}

CHECK_NAMES = {
    0: "input", 1: "CPU microcode digest", 2: "firmware.bin authentication", 3: "ACPI tables digest",
    4: "RAM scrub / ECC clear", 5: "IOMMU active before PCIe enumeration", 6: "shim.efi authentication",
    7: "boot sector (stage1) digest", 8: "stage2 digest", 9: "grub.efi authentication", 10: "grubenv authentication",
    11: "grub.cfg authentication", 12: "kernel header", 13: "kernel image digest", 14: "vmlinuz authentication",
    15: "initrd.img authentication", 16: "syscall table baseline recorded", 17: "live PCR matches sealed value",
    18: "PCR rebuilt from event log matches sealed value", 19: "Merkle root matches sealed root hash",
    20: "root filesystem mountable", 21: "kernel module authentication", 22: "syscall table integrity",
    23: "attestation quote (model)", 24: "comparison leaks no timing information", 25: "model check",
    30: "signer not revoked (dbx)", 31: "anti-replay nonce fresh", 32: "version >= monotonic counter",
}
REASONS = {
    0: "ok", 1: "file missing from disk", 2: "authentication record (.mac) missing - fail-closed",
    3: "authentication record malformed", 4: "signer not authorised for this artefact",
    5: "no trust anchor for the signer key", 6: "tag does not match the content", 7: "signing key is revoked",
    8: "nonce belongs to a superseded object (replay)", 9: "version below the monotonic counter (rollback)",
    10: "older version accepted: rollback enforcement off", 11: "digest differs from baseline",
    12: "no baseline digest", 13: "invalid magic", 14: "declared size differs from actual size",
    15: "PCR does not match the sealed value", 16: "event log malformed", 17: "Merkle root differs from sealed root",
    18: "key material found in DRAM after warm reset", 19: "IOMMU not active: DMA attack succeeded",
    20: "rogue DMA device blocked by remapping", 21: "IOMMU disabled in configuration",
    22: "dm-verity disabled: blocks are not verified", 23: "attacker recovered the secret from the oracle",
    24: "root filesystem image has a bad size", 25: "attacker recovered nothing (no usable signal)",
    26: "early-exit comparison configured", 27: "trust block or image unusable", 28: "too many blocks",
}


@dataclass
class AsmReport:
    ok: bool
    halted_stage: int          # -1 if none
    trusted: bool
    stages: list = field(default_factory=list)    # (status, nfail, nwarn, first_fail_code)
    checks: list = field(default_factory=list)    # (stage, code, status, reason)


def build_trust_blob(ctx):
    """Serialise the trust store of a build context into the trust block the assembly code reads."""
    cfg, trust = ctx.config, ctx.trust
    flags = ((F_DMV if cfg["dm_verity"] else 0) | (F_ROLL if cfg["enforce_rollback"] else 0) |
             (F_TPM if cfg["strict_tpm"] else 0) | (F_IOMMU if cfg["iommu_enabled"] else 0) |
             (F_CT if cfg["constant_time_compare"] else 0) | (F_FOW if cfg["fail_on_warn"] else 0))
    aflags = ((A_COLD if "cold_boot" in ctx.flags else 0) | (A_DMA if "dma" in ctx.flags else 0) |
              (A_TIMING if "timing" in ctx.flags else 0))
    keys = []
    for name, secret in trust.mac_keys.items():
        keys.append(name.encode().ljust(24, b"\x00") + secret + struct.pack("<II", 1 if trust.is_revoked(name) else 0, 0))
    gold = [name.encode().ljust(32, b"\x00") + bytes.fromhex(d) for name, d in trust.golden.items()]
    nonces = sorted(trust.superseded_nonces)
    blob = b"SBT1" + struct.pack("<IIIIII", flags, trust.version_counter, aflags, len(keys), len(gold), len(nonces))
    blob += b"\x00" * 4 + trust.merkle_root.ljust(32, b"\x00") + trust.sealed_pcr.ljust(32, b"\x00")
    return blob + b"".join(keys) + b"".join(gold) + b"".join(nonces)


class _Ctx(ctypes.Structure):
    _fields_ = [("image", ctypes.c_void_p), ("imglen", ctypes.c_uint64), ("trust", ctypes.c_void_p),
                ("tlen", ctypes.c_uint64), ("report", ctypes.c_void_p)]


def run(image_bytes, blob):
    """Call the assembly engine. Returns an AsmReport."""
    if not NATIVE.available:
        raise RuntimeError("the assembly backend is not built")
    img = ctypes.create_string_buffer(bytes(image_bytes), len(image_bytes))
    tb = ctypes.create_string_buffer(bytes(blob), len(blob))
    rep = ctypes.create_string_buffer(1024)
    ctx = _Ctx(ctypes.addressof(img), len(image_bytes), ctypes.addressof(tb), len(blob), ctypes.addressof(rep))
    NATIVE.lib.sbc_verify_boot.argtypes = [ctypes.c_void_p]
    NATIVE.lib.sbc_verify_boot.restype = ctypes.c_int
    rc = NATIVE.lib.sbc_verify_boot(ctypes.byref(ctx))
    return decode_report(rep.raw, rc)


def decode_report(raw, rc=0):
    if raw[:4] != b"RPT1":
        raise ValueError("bad report")
    status, halted, trusted, n_checks, _warn = struct.unpack("<IIIII", raw[4:24])
    halted = -1 if halted == 0xFFFFFFFF else halted
    stages = [tuple(raw[32 + 4 * i:36 + 4 * i]) for i in range(14)]
    checks = [tuple(raw[96 + 4 * i:100 + 4 * i]) for i in range(min(n_checks, 200))]
    return AsmReport(rc == 0 and status == 0, halted, bool(trusted), stages, checks)


def to_stage_results(rep):
    """Convert a report into the same StageResult / Check objects the Python pipeline produces."""
    out = []
    for i, (sid, name, layer, _d) in enumerate(catalog.STAGES):
        st = StageResult(sid, name, layer, STATUS[rep.stages[i][0]])
        st.checks = [Check(CHECK_NAMES.get(code, f"check {code}"), STATUS[status], REASONS.get(reason, str(reason)))
                     for (stage, code, status, reason) in rep.checks if stage == i]
        out.append(st)
    return out
