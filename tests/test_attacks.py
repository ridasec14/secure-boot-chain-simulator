import unittest
from unittest import mock

from tests import helpers  # noqa: F401
from sbc import catalog, config
from sbc.simulation.engine import Simulation
from sbc.stages import pipeline

_SIM = Simulation(config.new_config(engine="python"))   # reference engine: check names are asserted below
_ASM = Simulation(config.new_config(engine="assembly"))


def failing(result):
    return [(s.sid, c.name, c.detail) for s in result.stages for c in s.checks if c.status == "fail"]


class AttackTests(unittest.TestCase):
    def test_every_attack_stops_at_expected_stage(self):
        for aid, exp in catalog.EXPECTED_FAIL_STAGE.items():
            for sim in (_SIM, _ASM):
                r = sim.run(aid)
                self.assertEqual(r.halted_stage or None, exp, (aid, r.engine))

    def test_clean_boot_has_no_failures_or_warnings(self):
        r = _SIM.run("none")
        self.assertEqual((r.status, r.outcome, r.warnings), ("trusted", "clean", 0))
        self.assertEqual(len(r.stages), 14)
        self.assertTrue(all(s.status == "pass" for s in r.stages))

    def test_outcomes(self):
        self.assertEqual(_SIM.run("timing").outcome, "mitigated")
        self.assertEqual(_SIM.run("dma_attack").outcome, "mitigated")
        for aid in ("kernel_tamper", "rootkit", "fs_tamper"):
            self.assertEqual(_SIM.run(aid).outcome, "halted", aid)

    def test_stages_after_halt_are_skipped(self):
        r = _SIM.run("shim_tamper")
        self.assertEqual([s.status for s in r.stages[:2]], ["pass", "fail"])
        self.assertTrue(all(s.status == "skip" for s in r.stages[2:]))

    def test_detection_reasons_are_real(self):
        self.assertTrue(any("signature" in n for _, n, _ in failing(_SIM.run("shim_tamper"))))
        self.assertTrue(any("dbx" in n for _, n, _ in failing(_SIM.run("key_compromise"))))
        self.assertTrue(any("anti-replay" in n for _, n, _ in failing(_SIM.run("replay"))))
        self.assertTrue(any("counter" in n for _, n, _ in failing(_SIM.run("rollback"))))
        self.assertTrue(any("Merkle" in n for _, n, _ in failing(_SIM.run("fs_tamper"))))
        self.assertTrue(any("event log" in n for _, n, _ in failing(_SIM.run("tpm_bypass"))))
        self.assertTrue(any("trust anchor" in n for _, n, _ in failing(_SIM.run("key_remove"))))
        self.assertTrue(any(".sig present" in n for _, n, _ in failing(_SIM.run("sig_remove"))))
        self.assertTrue(any("evil" in n for _, n, _ in failing(_SIM.run("module_inject"))))

    def test_key_compromise_signature_itself_is_valid(self):
        r = _SIM.run("key_compromise")
        sigs = [c for s in r.stages for c in s.checks if "shim.efi signature" in c.name]
        self.assertEqual(sigs[0].status, "pass")  # valid signature, refused only because of dbx


class WeakenedConfigTests(unittest.TestCase):
    def run_cfg(self, attack, **kw):
        sim = Simulation(config.new_config(engine="python", **kw))
        return sim.run(attack)

    def test_without_dbx_measured_boot_is_the_second_line_of_defence(self):
        r = self.run_cfg("key_compromise", dbx_enabled=False)
        self.assertEqual((r.status, r.halted_stage), ("halted", "s8"))  # PCR mismatch
        r = self.run_cfg("key_compromise", dbx_enabled=False, strict_tpm=False)
        self.assertEqual(r.outcome, "compromised")

    def test_without_rollback_enforcement(self):
        r = self.run_cfg("rollback", enforce_rollback=False)
        self.assertEqual((r.status, r.halted_stage), ("halted", "s8"))
        r = self.run_cfg("rollback", enforce_rollback=False, strict_tpm=False)
        self.assertEqual(r.outcome, "compromised")

    def test_without_dm_verity(self):
        r = self.run_cfg("fs_tamper", dm_verity=False)
        self.assertEqual(r.outcome, "compromised")
        self.assertGreaterEqual(r.warnings, 1)

    def test_non_strict_tpm(self):
        self.assertEqual(self.run_cfg("tpm_bypass", strict_tpm=False).outcome, "compromised")

    def test_naive_compare_leaks_timing(self):
        r = self.run_cfg("timing", constant_time_compare=False)
        self.assertEqual(r.outcome, "compromised")

    def test_dma_without_iommu(self):
        r = self.run_cfg("dma_attack", iommu_enabled=False)
        self.assertEqual((r.status, r.halted_stage), ("halted", "s0"))

    def test_fail_on_warn(self):
        r = self.run_cfg("fs_tamper", dm_verity=False, fail_on_warn=True)
        self.assertEqual((r.status, r.halted_stage), ("halted", "s9"))

    def test_clean_boot_every_algorithm(self):
        for sig in ("Ed25519", "ECDSA-P256", "RSA-2048"):
            for h in config.HASH_ALGOS:
                r = self.run_cfg("none", sig_algo=sig, hash_algo=h)
                self.assertEqual(r.outcome, "clean", (sig, h))

    def test_detection_holds_with_python_fallback(self):
        for aid in ("bootloader_replace", "kernel_tamper", "tpm_bypass", "fs_tamper"):
            r = self.run_cfg(aid, use_native=False)
            self.assertEqual(r.halted_stage, catalog.EXPECTED_FAIL_STAGE[aid], aid)


class FailClosedTests(unittest.TestCase):
    def test_exception_in_check_halts_boot(self):
        def boom(_ctx):
            raise RuntimeError("check crashed")
        with mock.patch.dict(pipeline.CHECKS, {"s6": boom}):
            r = _SIM.run("none")
        self.assertEqual((r.status, r.halted_stage), ("halted", "s6"))
        self.assertIn("internal error", r.stages[6].message)

    def test_unknown_attack(self):
        with self.assertRaises(KeyError):
            _SIM.run("no_such_attack")

    def test_events_are_emitted(self):
        events = []
        _SIM.run("none", on_event=events.append)
        kinds = [e["type"] for e in events]
        self.assertEqual(kinds[0], "boot_start")
        self.assertEqual(kinds[-1], "boot_end")
        self.assertEqual(kinds.count("stage_start"), 14)


if __name__ == "__main__":
    unittest.main()
