import io
import json
import os
import tempfile
import unittest

from tests import helpers  # noqa: F401
from sbc import cli


def run(*argv):
    out = io.StringIO()
    code = cli.main(list(argv), out)
    return code, out.getvalue()


class CliTests(unittest.TestCase):
    def test_single_attack(self):
        code, text = run("--attack", "kernel_tamper")
        self.assertEqual(code, 0)
        self.assertIn("HALTED", text)
        self.assertIn("at s4", text)

    def test_all_and_verbose(self):
        code, text = run("--all", "-v")
        self.assertEqual(code, 0)
        self.assertEqual(text.count("[HALTED"), 20)
        self.assertEqual(text.count("[MITIGATED"), 2)
        self.assertIn("[CLEAN", text)

    def test_weakened_defence_returns_nonzero(self):
        code, text = run("--attack", "fs_tamper", "--weaken", "dm-verity")
        self.assertEqual(code, 1)
        self.assertIn("COMPROMISED", text)

    def test_python_fallback_flag(self):
        code, text = run("--attack", "bootloader_replace", "--no-native")
        self.assertEqual(code, 0)
        self.assertIn("Python fallback", text)

    def test_export(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "r.json")
            code, _ = run("--attack", "none", "--export", "json:" + path)
            self.assertEqual(code, 0)
            with open(path, encoding="utf-8") as fh:
                self.assertEqual(json.load(fh)["results"][0]["attack"], "none")
            self.assertEqual(run("--attack", "none", "--export", "pdf:" + path)[0], 2)

    def test_selftest_list_and_help(self):
        code, text = run("--selftest")
        self.assertIn("CPU features", text)
        self.assertIn("kernel_tamper", run("--list")[1])
        self.assertEqual(run()[0], 2)


class AdvancedCliTests(unittest.TestCase):
    def test_emulate(self):
        self.assertIn("'SBC Stage1\\r\\nSBC Stage2 OK\\r\\n'", run("--emulate", "clean")[1])
        self.assertIn("CHK FAIL", run("--emulate", "tampered")[1])
        self.assertIn("Stage2 XX", run("--emulate", "bypass")[1])
        self.assertIn("jne", run("--emulate", "clean", "-v")[1])

    def test_fuzz(self):
        code, text = run("--fuzz", "40", "--seed", "4")
        self.assertEqual(code, 0)
        self.assertIn("detection rate 100.00%", text)

    def test_whatif(self):
        code, text = run("--whatif")
        self.assertEqual(code, 0)
        self.assertIn("single point of failure: fs_tamper needs dm_verity", text)
        self.assertIn("all_on=0", text)


if __name__ == "__main__":
    unittest.main()
