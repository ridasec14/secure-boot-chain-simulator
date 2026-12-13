"""The pure-assembly command line verifier (Linux only)."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from tests import helpers  # noqa: F401
from sbc import catalog, config
from sbc.testcases import make_testcases

BIN = os.path.join(config.ROOT, "native", "build", "sbc_verify")
OK = sys.platform.startswith("linux") and os.path.isfile(BIN)


def run(*args):
    p = subprocess.run([BIN, *args], capture_output=True, text=True)
    return p.returncode, p.stdout


@unittest.skipUnless(OK, "standalone verifier not built (Linux: python native/build.py)")
class StandaloneTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.cases = {c[0]: c for c in make_testcases(cls.tmp)}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def verify(self, name, *extra):
        d = self.cases[name][1]
        return run(os.path.join(d, "boot.img"), os.path.join(d, "trust.bin"), *extra)

    def test_selftest(self):
        code, out = run("--selftest")
        self.assertEqual(code, 0)
        self.assertIn("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  OK", out)
        self.assertEqual(out.count("  OK"), 4)
        self.assertNotIn("FAILED", out)

    def test_normal_boot(self):
        code, out = self.verify("none")
        self.assertEqual(code, 0)
        self.assertIn("RESULT: TRUSTED", out)
        self.assertGreaterEqual(out.count("PASS"), 12)
        self.assertNotIn("FAIL", out)

    def test_every_scenario_matches_the_expected_result(self):
        for aid, (_n, _d, code, stage) in self.cases.items():
            got_code, out = self.verify(aid)
            self.assertEqual(got_code, code, aid)
            if stage:
                self.assertIn(f"RESULT: HALTED at stage {stage} ", out, aid)
            else:
                self.assertIn("RESULT: TRUSTED", out, aid)

    def test_reports_the_reason(self):
        self.assertIn("signing key is revoked", self.verify("key_compromise")[1])
        self.assertIn("digest differs from baseline", self.verify("kernel_tamper")[1])
        self.assertIn("tag does not match the content", self.verify("shim_tamper")[1])
        self.assertIn("SKIP  Trusted State Achieved", self.verify("kernel_tamper")[1])

    def test_verbose_lists_every_check(self):
        _c, out = self.verify("none", "-v")
        self.assertGreater(out.count("PASS"), 40)

    def test_bad_input(self):
        self.assertEqual(run()[0], 2)
        self.assertEqual(run("/does/not/exist", "/nor/this")[0], 2)
        d = self.cases["none"][1]
        junk = os.path.join(self.tmp, "junk.bin")
        with open(junk, "wb") as fh:
            fh.write(os.urandom(3000))
        code, out = run(os.path.join(d, "boot.img"), junk)
        self.assertEqual(code, 1)
        self.assertIn("HALTED at stage s0", out)
        code, out = run(junk, os.path.join(d, "trust.bin"))
        self.assertEqual(code, 1)
        empty = os.path.join(self.tmp, "empty.bin")
        open(empty, "wb").close()
        self.assertEqual(run(empty, empty)[0], 1)


if __name__ == "__main__":
    unittest.main()
