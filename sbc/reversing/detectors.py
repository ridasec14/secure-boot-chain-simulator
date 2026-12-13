"""Patch and implant detection rules."""
from dataclasses import dataclass

from . import disasm, entropy


@dataclass
class Finding:
    kind: str
    offset: int
    detail: str


def _is_jcc(b):
    return 0x70 <= b <= 0x7F


def analyze_patch(original, patched, base=0):
    """Compare two versions of a small binary and classify what changed."""
    findings = []
    if len(original) != len(patched):
        findings.append(Finding("size_changed", min(len(original), len(patched)),
                                f"size {len(original)} -> {len(patched)}"))
    n = min(len(original), len(patched))
    changed = [i for i in range(n) if original[i] != patched[i]]
    if n >= 512 and original[510:512] == b"\x55\xaa" and patched[510:512] != b"\x55\xaa":
        findings.append(Finding("boot_signature_damaged", 510, "55 AA signature changed"))
    handled = set()
    for i in changed:
        if i in handled:
            continue
        o, p = original[i], patched[i]
        if _is_jcc(o):
            two = patched[i:i + 2]
            if two == b"\x90\x90":
                findings.append(Finding("jump_nopped", i, f"conditional jump at {base + i:#x} replaced by NOP NOP (check bypassed)"))
            elif p == 0xEB:
                findings.append(Finding("jump_forced", i, f"conditional jump at {base + i:#x} turned into an unconditional jump"))
            elif _is_jcc(p) and p != o:
                findings.append(Finding("jump_inverted", i, f"condition changed {disasm.CC[o - 0x70]} -> {disasm.CC[p - 0x70]} at {base + i:#x}"))
            elif _is_jcc(p) and p == o:
                findings.append(Finding("jump_retargeted", i + 1, f"jump target changed at {base + i:#x}"))
            else:
                findings.append(Finding("bytes_modified", i, f"opcode {o:02x} -> {p:02x}"))
            handled.update((i, i + 1))
        elif o in (0xE8, 0xE9, 0xEA, 0xEB) or p in (0xE8, 0xE9, 0xEA, 0xEB):
            findings.append(Finding("branch_modified", i, f"branch opcode {o:02x} -> {p:02x} at {base + i:#x}"))
        else:
            findings.append(Finding("bytes_modified", i, f"{o:02x} -> {p:02x}"))
    # NOP sled that was not there before
    run = 0
    for i in range(len(patched)):
        run = run + 1 if patched[i] == 0x90 else 0
        if run == 4 and not (i < len(original) and original[max(0, i - 3):i + 1] == b"\x90" * 4):
            findings.append(Finding("nop_sled", i - 3, "four or more consecutive NOP bytes introduced"))
    return findings


def scan_image(img):
    """Heuristic scan of a disk image without a baseline: implants and a broken stage1."""
    out = []
    for name in img.names():
        data = img.read(name)
        if name.endswith(".sig") or name.endswith(".eventlog") or len(data) < 1024:
            continue
        for start, end, peak in entropy.high_entropy_regions(data):
            out.append(Finding("high_entropy_region", start,
                               f"{name}: bytes {start}-{end} entropy {peak:.2f} bits/byte (possible encrypted implant)"))
    s1 = img.read("stage1.bin")
    if s1 is not None:
        if s1[510:512] != b"\x55\xaa":
            out.append(Finding("boot_signature_damaged", 510, "stage1.bin: boot signature missing"))
        if s1[0x35] != 0x75:
            out.append(Finding("check_site_modified", 0x35, f"stage1.bin: byte at 0x35 is {s1[0x35]:02x}, expected 75 (jne)"))
    return out
