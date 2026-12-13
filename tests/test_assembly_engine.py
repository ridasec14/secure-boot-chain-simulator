"""Tests of the assembly verification engine (sbc_verify.S) against the Python reference."""
import dataclasses
import os
import random
import struct
import unittest

from tests import helpers  # noqa: F401
from sbc import catalog, config
from sbc.analysis import fuzz
from sbc.attacks import mutators
from sbc.crypto import asmverify
from sbc.crypto.keystore import KeyStore
from sbc.crypto.native import NATIVE
from sbc.simulation.engine import Simulation, clone_context

NEEDS = unittest.skipUnless(NATIVE.available, "native library not built: python native/build.py")
KS = KeyStore("Ed25519")

# every weakened configuration the interface can produce
VARIANTS = {
    "default": {},
    "no_dbx": {"dbx_enabled": False},
    "no_rollback": {"enforce_rollback": False},
    "no_dm_verity": {"dm_verity": False},
    "no_strict_tpm": {"strict_tpm": False},
    "no_iommu": {"iommu_enabled": False},
    "no_constant_time": {"constant_time_compare": False},
    "fail_on_warn": {"dm_verity": False, "fail_on_warn": True},
    "everything_off": {"dbx_enabled": False, "enforce_rollback": False, "dm_verity": False, "strict_tpm": False,
                       "iommu_enabled": False, "constant_time_compare": False},
}


def pair(**kw):
    sims = {}
    for engine in ("assembly", "python"):
        s = Simulation(config.new_config(engine=engine, **kw))
        s.keystore = KS
        sims[engine] = s
    return sims


def asm_report(sim, attack="none", mutate=None):
    ctx = sim.new_context(attack)
    mutators.apply(attack, ctx, "runtime")
    if mutate:
        mutate(ctx)
    return asmverify.run(ctx.image.to_bytes(), asmverify.build_trust_blob(ctx)), ctx


@NEEDS
class DifferentialTests(unittest.TestCase):
    def test_assembly_matches_python_for_every_attack_and_setting(self):
        for name, kw in VARIANTS.items():
            sims = pair(**kw)
            base = sims["python"].new_context("none")
            for aid in catalog.ATTACKS:
                a = sims["assembly"].run_on(base, aid)
                p = sims["python"].run_on(base, aid)
                self.assertEqual(a.engine, "assembly")
                self.assertEqual((a.status, a.halted_stage, a.outcome), (p.status, p.halted_stage, p.outcome),
                                 (name, aid))
                self.assertEqual([s.status for s in a.stages], [s.status for s in p.stages], (name, aid))

    def test_clean_boot_has_every_check_passing(self):
        res = pair()["assembly"].run("none")
        self.assertEqual((res.status, res.outcome, res.warnings), ("trusted", "clean", 0))
        self.assertTrue(all(s.status == "pass" for s in res.stages))
        self.assertGreaterEqual(sum(len(s.checks) for s in res.stages), 30)


@NEEDS
class DetectionReasonTests(unittest.TestCase):
    def reasons(self, attack, **kw):
        sim = pair(**kw)["assembly"]
        res = sim.run(attack)
        return {(c.name, c.detail) for s in res.stages for c in s.checks if c.status == "fail"}

    def test_reasons(self):
        self.assertTrue(any("tag does not match" in d for _, d in self.reasons("shim_tamper")))
        self.assertTrue(any("revoked" in d for _, d in self.reasons("key_compromise")))
        self.assertTrue(any("replay" in d for _, d in self.reasons("replay")))
        self.assertTrue(any("rollback" in d for _, d in self.reasons("rollback")))
        self.assertTrue(any("Merkle" in n for n, _ in self.reasons("fs_tamper")))
        self.assertTrue(any("event log" in n for n, _ in self.reasons("tpm_bypass")))
        self.assertTrue(any("trust anchor" in d for _, d in self.reasons("key_remove")))
        self.assertTrue(any("missing" in d for _, d in self.reasons("sig_remove")))
        self.assertTrue(any("digest differs" in d for _, d in self.reasons("kernel_tamper")))
        self.assertTrue(any("invalid magic" in d for _, d in self.reasons("kernel_replace")))
        self.assertTrue(any("DRAM" in d for _, d in self.reasons("cold_boot")))
        self.assertTrue(any("DMA attack succeeded" in d for _, d in self.reasons("dma_attack", iommu_enabled=False)))

    def test_valid_mac_for_a_leaked_key_is_refused_only_by_revocation(self):
        rep, _ = asm_report(pair()["assembly"], "key_compromise")
        stage1 = [c for c in rep.checks if c[0] == 1]
        self.assertEqual([(c[1], c[2]) for c in stage1], [(6, 1), (30, 3)])   # tag valid, revoked

    def test_timing_oracle_runs_in_assembly(self):
        leaky = pair(constant_time_compare=False)["assembly"].run("timing")
        self.assertEqual(leaky.outcome, "compromised")
        self.assertTrue(any("recovered the secret" in c.detail for s in leaky.stages for c in s.checks))
        safe = pair()["assembly"].run("timing")
        self.assertEqual(safe.outcome, "mitigated")
        self.assertTrue(any("nothing" in c.detail for s in safe.stages for c in s.checks))


@NEEDS
class RobustnessTests(unittest.TestCase):
    """Suspicious or broken input must fail closed and never crash the assembly code."""

    def setUp(self):
        self.sim = pair()["assembly"]
        self.ctx = self.sim.new_context("none")
        self.image = self.ctx.image.to_bytes()
        self.blob = asmverify.build_trust_blob(self.ctx)

    def test_bad_trust_blobs_are_rejected(self):
        cases = [b"", b"SBT1", b"XXXX" + self.blob[4:], self.blob[:-1], self.blob[:200],
                 self.blob[:16] + struct.pack("<I", 9999) + self.blob[20:]]
        for blob in cases:
            rep = asmverify.run(self.image, blob)
            self.assertFalse(rep.ok)
            self.assertFalse(rep.trusted)
            self.assertEqual(rep.halted_stage, 0)

    def test_bad_images_halt(self):
        for img in (b"", b"\x00" * 100, os.urandom(5000), self.image[:1024], self.image[:len(self.image) // 2]):
            rep = asmverify.run(img, self.blob)
            self.assertFalse(rep.trusted)
            self.assertEqual(rep.halted_stage, 0)

    def test_random_garbage_never_crashes(self):
        rng = random.Random(1)
        for _ in range(200):
            blob = rng.randbytes(rng.randrange(0, 600))
            img = rng.randbytes(rng.randrange(0, 3000))
            self.assertFalse(asmverify.run(img, blob).trusted)

    def test_corrupted_trust_block_fields_never_crash(self):
        rng = random.Random(2)
        for _ in range(300):
            b = bytearray(self.blob)
            for _ in range(rng.randrange(1, 6)):
                b[rng.randrange(len(b))] = rng.randrange(256)
            asmverify.run(self.image, bytes(b))     # must return, whatever the verdict

    def test_corrupted_directory_never_crashes(self):
        rng = random.Random(3)
        for _ in range(300):
            img = bytearray(self.image)
            for _ in range(rng.randrange(1, 8)):
                img[rng.randrange(0x400, 0x800)] = rng.randrange(256)
            rep = asmverify.run(bytes(img), self.blob)
            self.assertIn(rep.halted_stage, range(-1, 14))

    def test_every_single_bit_of_a_mac_tag_matters(self):
        raw = self.ctx.image.read("grub.efi.mac")
        for byte in range(len(raw) - 32, len(raw)):
            for bit in (0, 7):
                ctx = clone_context(self.ctx)
                ctx.image.write("grub.efi.mac", raw[:byte] + bytes([raw[byte] ^ (1 << bit)]) + raw[byte + 1:])
                rep = asmverify.run(ctx.image.to_bytes(), asmverify.build_trust_blob(ctx))
                self.assertEqual(rep.halted_stage, 2, (byte, bit))

    def test_wrong_signer_is_not_authorised(self):
        # a kernel-key MAC record on the bootloader is valid cryptographically but not allowed there
        from sbc.crypto import macrec
        ctx = clone_context(self.ctx)
        data = ctx.image.read("grub.efi")
        rec = macrec.make_record(ctx.keystore.mac_keys["kernel"], "kernel", "grub.efi", data, b"12345678", 1)
        ctx.image.write("grub.efi.mac", rec)
        rep = asmverify.run(ctx.image.to_bytes(), asmverify.build_trust_blob(ctx))
        self.assertEqual(rep.halted_stage, 2)
        self.assertIn(4, [c[3] for c in rep.checks if c[0] == 2])      # reason 4 = not authorised

    def test_repeated_calls_are_stable(self):
        first = asmverify.run(self.image, self.blob)
        for _ in range(50):
            again = asmverify.run(self.image, self.blob)
            self.assertEqual((again.checks, again.stages), (first.checks, first.stages))


@NEEDS
class AssemblyFuzzTests(unittest.TestCase):
    def test_no_bit_flip_goes_undetected(self):
        rep = fuzz.fuzz(250, seed=11, config=config.new_config(engine="assembly"), keystore=KS)
        self.assertEqual(rep.undetected, [], rep.undetected[:3])
        self.assertEqual(rep.detection_rate, 1.0)
        self.assertGreater(len(rep.per_file), 10)


class EngineSelectionTests(unittest.TestCase):
    def test_fallbacks(self):
        self.assertFalse(Simulation(config.new_config(engine="python")).uses_assembly())
        self.assertFalse(Simulation(config.new_config(use_native=False)).uses_assembly())
        self.assertFalse(Simulation(config.new_config(hash_algo="SHA3-256")).uses_assembly())
        res = Simulation(config.new_config(hash_algo="SHA3-256")).run("kernel_tamper")
        self.assertEqual((res.engine, res.halted_stage), ("python", "s4"))

    @NEEDS
    def test_default_engine_is_assembly(self):
        res = Simulation().run("kernel_tamper")
        self.assertEqual((res.engine, res.halted_stage), ("assembly", "s4"))


if __name__ == "__main__":
    unittest.main()
