"""Reverse engineering lab: five levels built on the project's own boot images."""
import random
from dataclasses import dataclass, field

from .. import config as cfgmod
from ..attacks import mutators
from ..crypto.native import NATIVE
from ..disk import builder
from . import diff, emu16

CHECK_OFFSET = 0x35      # "jne fail" in stage1.bin
SUM_OFFSET = 0x74        # 16-bit expected checksum of stage2
SECTOR_BASE = 0x7C00


@dataclass
class Level:
    number: int
    title: str
    skill: str
    goal: str
    hints: list = field(default_factory=list)
    defence: str = ""
    stretch: bool = False


LEVELS = [
    Level(1, "Find the integrity check", "Static analysis",
          "Open stage1.bin in the Reverse Lab. Find the offset of the conditional jump that decides "
          "whether stage2 is trusted.",
          ["Run the strings view: which message is printed when the check fails?",
           "Disassemble and follow the code that runs just before that message is loaded.",
           "Look for cmp followed by a conditional jump."],
          "Security must not depend on hiding where the check is."),
    Level(2, "Patch the jump", "Binary patching",
          "Create a patched copy of stage1.bin in which the integrity check can no longer stop the boot. "
          "Then boot it in the simulator.",
          ["The check is cmp then jne. What happens if jne becomes two NOP bytes (0x90)?",
           "Keep the file at 512 bytes and keep the 55 AA signature."],
          "The boot sector digest is verified at stage s2 and measured into the PCR, so the patch is caught."),
    Level(3, "Timing leak", "Side-channel analysis",
          "The oracle compares your guess with an 8-byte secret using an early-exit comparison. "
          "Recover the secret from the oracle responses.",
          ["The oracle returns how many leading bytes matched.",
           "Fix one byte at a time and keep the value that gives the largest response."],
          "The constant-time assembly comparison returns only equal / not equal."),
    Level(4, "Spot the implant", "Forensic comparison",
          "Two disk images are given: a clean one and a tampered one. Find the file and the offset "
          "where they differ.",
          ["Use the diff view to list changed files.",
           "Use the entropy graph: encrypted code looks like noise."],
          "Per-artefact signatures, golden digests and the Merkle tree expose any change."),
    Level(5, "Debug it live", "Dynamic analysis",
          "Run stage1 in the built-in 16-bit emulator (Emulator tab). Set a breakpoint on the compare and "
          "tell me the value of BX when the cmp instruction is about to execute.",
          ["Disassemble first: the compare is at 0x7C31.",
           "Add a breakpoint at 0x7C31 and press Run; the registers show BX.",
           "BX is the 16-bit sum of the 512 bytes of stage2 that stage1 just read from disk."],
          "Measured boot and attestation make exactly this kind of behaviour visible to a verifier."),
]


def stage1_bytes():
    return builder.read_target("stage1.bin")


# ---- level 1 ---------------------------------------------------------------
def check_level1(offset):
    return offset == CHECK_OFFSET


# ---- level 2 ---------------------------------------------------------------
def check_level2(patched):
    """Returns (ok, message). A patch passes when the sector is still valid but the
    jump at CHECK_OFFSET can no longer divert to the failure path."""
    original = stage1_bytes()
    if len(patched) != 512:
        return False, "patched sector must stay 512 bytes"
    if patched[510:512] != b"\x55\xaa":
        return False, "boot signature 55 AA was damaged"
    if patched == original:
        return False, "no change made"
    two = patched[CHECK_OFFSET:CHECK_OFFSET + 2]
    if two == b"\x90\x90":
        return True, "jne replaced by NOP NOP: the check can no longer halt the boot"
    if two[0] == 0x74:
        return True, "jne inverted to je: tampered stage2 now passes the check"
    if (0x70 <= two[0] <= 0x7F or two[0] == 0xEB) and two[1] == 0x00:
        return True, "jump retargeted to the next instruction: the check is neutralised"
    return False, "the check at 0x35 still diverts to the failure path"


def level2_defence(patched, config=None):
    """Boot the patched stage1 in the simulator. Returns the BootResult."""
    from ..simulation.engine import Simulation
    sim = Simulation(config)
    ctx = sim.new_context("none")
    ctx.image.write("stage1.bin", patched)
    return sim.run("none", ctx=ctx)


def malicious_stage2():
    """stage2 with its banner changed ('OK' -> 'XX'): same size, different checksum."""
    s2 = bytearray(builder.read_target("stage2.bin"))
    i = bytes(s2).index(b"OK")
    s2[i:i + 2] = b"XX"
    return bytes(s2)


def boot_in_emulator(stage1, stage2=None, trace=False, max_steps=200000):
    """Boot stage1 + stage2 in the 16-bit emulator and return an EmuResult."""
    return emu16.boot(bytes(stage1) + bytes(stage2 or builder.read_target("stage2.bin")), max_steps, trace)


def level2_dynamic(patched):
    """Dynamic proof for level 2: boot a malicious stage2 with the original and the patched stage1.
    Returns (result_with_original_stage1, result_with_patched_stage1)."""
    bad = malicious_stage2()
    return boot_in_emulator(stage1_bytes(), bad), boot_in_emulator(patched, bad)


# ---- level 5 ---------------------------------------------------------------
COMPARE_ADDRESS = 0x7C31


def level5_answer():
    """Value of BX when the cmp at 0x7C31 is about to run (found by actually running the code)."""
    cpu = emu16.CPU16(stage1_bytes() + builder.read_target("stage2.bin"))
    cpu.breakpoints.add(COMPARE_ADDRESS)
    cpu.run()
    return cpu.r[emu16.BX]


def check_level5(value):
    return value == level5_answer()


# ---- level 3 ---------------------------------------------------------------
class TimingOracle:
    """Early-exit comparison oracle (leaks the matching prefix length)."""

    def __init__(self, seed=None, length=8, constant_time=False):
        rng = random.Random(seed)
        self._secret = bytes(rng.randrange(1, 256) for _ in range(length))
        self.length = length
        self.constant_time = constant_time
        self.queries = 0

    def guess(self, data):
        self.queries += 1
        data = bytes(data).ljust(self.length, b"\x00")[:self.length]
        if self.constant_time:
            return 1 if NATIVE.ct_equal(self._secret, data) else 0
        return NATIVE.naive_match_len(self._secret, data)

    def check(self, answer):
        return bytes(answer) == self._secret


def solve_timing(oracle):
    """Reference solver: byte-by-byte recovery using the oracle responses."""
    known = bytearray()
    for pos in range(oracle.length):
        best, best_score = 0, -1
        for v in range(256):
            score = oracle.guess(bytes(known) + bytes([v]))
            if score > best_score:
                best, best_score = v, score
        known.append(best)
    return bytes(known)


# ---- level 4 ---------------------------------------------------------------
_IMPLANTS = ["bios_implant", "supply_chain", "shim_tamper", "initrd_tamper", "acpi_tamper"]


def make_level4(seed=0):
    """Returns (clean_image, tampered_image, answer) where answer is (file, offset, length)."""
    cfg = cfgmod.new_config()
    clean = builder.build_clean(cfg)
    attack = random.Random(seed).choice(_IMPLANTS)
    tampered = builder.build_clean(cfg, clean.keystore)
    mutators.apply(attack, tampered)
    changes = {n: v for n, v in diff.diff_images(clean.image, tampered.image).items() if v[0] == "changed"
               and not n.endswith(".sig")}
    name = sorted(changes)[0]
    region = changes[name][1][0]
    return clean.image, tampered.image, (name, region.offset, region.length)


def check_level4(answer, file_name, offset):
    name, off, length = answer
    return file_name == name and off <= offset < off + length


def timing_profile(secret=b"ABCDEFGH", iters=100000, repeats=7):
    """Measured CPU cycles (TSC) of the early-exit and the constant-time comparison for guesses that
    share 0..len(secret) leading bytes with the secret. The early-exit time grows with the number of
    matching bytes (that is the leak); the constant-time one stays flat."""
    n = len(secret)
    naive, ct = [], []
    for k in range(n + 1):
        guess = secret if k == n else secret[:k] + bytes([secret[k] ^ 0xFF]) + bytes(n - k - 1)
        naive.append(min(NATIVE.time_compare(secret, guess, iters, False) for _ in range(repeats)))
        ct.append(min(NATIVE.time_compare(secret, guess, iters, True) for _ in range(repeats)))
    return {"matching_bytes": list(range(n + 1)), "naive": naive, "constant_time": ct}
