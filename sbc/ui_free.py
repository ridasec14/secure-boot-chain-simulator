"""Helpers shared by the CLI and the tests that do not need Qt."""
from .reversing import emu16, labs


def emulate_preset(preset, trace=False):
    """Run stage1 + stage2 in the emulator. preset: clean, tampered (bad stage2) or bypass (bad stage2 + patched jne)."""
    s1, s2 = labs.stage1_bytes(), labs.builder.read_target("stage2.bin")
    if preset in ("tampered", "bypass"):
        s2 = labs.malicious_stage2()
    if preset == "bypass":
        patched = bytearray(s1)
        patched[labs.CHECK_OFFSET:labs.CHECK_OFFSET + 2] = b"\x90\x90"
        s1 = bytes(patched)
    return emu16.boot(s1 + s2, trace=trace)
