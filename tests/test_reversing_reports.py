import csv
import io
import json
import os
import re
import shutil
import subprocess
import unittest

from tests import helpers  # noqa: F401
from sbc import config
from sbc.attacks import mutators
from sbc.crypto.native import NATIVE
from sbc.disk import builder
from sbc.reports import exporters
from sbc.reversing import detectors, diff, disasm, entropy, hexview, labs, parsers, strings_
from sbc.simulation.engine import Simulation


class ToolTests(unittest.TestCase):
    def test_hexdump_and_search(self):
        lines = hexview.hexdump(b"ABC\x00" * 8, base=0x100)
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[0].startswith("00000100  41 42 43 00"))
        self.assertEqual(hexview.find_all(b"xxABxxAB", b"AB"), [2, 6])
        self.assertEqual(hexview.parse_hex("0xDE, ad be"), b"\xde\xad\xbe")
        with self.assertRaises(ValueError):
            hexview.parse_hex("zz")

    def test_diff_bytes(self):
        a = bytes(64)
        b = bytearray(a)
        b[3] = 1
        b[5] = 1
        b[40] = 9
        regs = diff.diff_bytes(a, bytes(b))
        self.assertEqual([(r.offset, r.length) for r in regs], [(3, 3), (40, 1)])
        self.assertEqual(diff.diff_bytes(a, a), [])
        self.assertEqual(diff.diff_bytes(a, a + b"x")[-1].length, 1)

    def test_diff_images(self):
        c = builder.build_clean()
        t = builder.build_clean(None, c.keystore)
        mutators.apply("sig_remove", t)
        mutators.apply("module_inject", t)
        mutators.apply("kernel_tamper", t)
        d = diff.diff_images(c.image, t.image)
        self.assertEqual(d["vmlinuz.sig"][0], "removed")
        self.assertEqual(d["modules/evil.ko"][0], "added")
        self.assertEqual(d["vmlinuz"][0], "changed")

    def test_entropy_finds_implant_without_false_positives(self):
        c = builder.build_clean()
        for name in c.image.names():
            d = c.image.read(name)
            if len(d) >= 1024 and not name.endswith(".sig"):
                self.assertEqual(entropy.high_entropy_regions(d), [], name)
        mutators.apply("bios_implant", c)
        regs = entropy.high_entropy_regions(c.image.read("firmware.bin"))
        self.assertEqual(len(regs), 1)
        self.assertTrue(regs[0][0] <= 4096 and regs[0][1] >= 4608)
        self.assertEqual(entropy.shannon(b""), 0.0)
        self.assertAlmostEqual(entropy.shannon(bytes(range(256))), 8.0)
        with self.assertRaises(ValueError):
            entropy.profile(b"x", 0, 1)

    def test_strings(self):
        data = b"\x00hello world\x00ab\x00\x01\x01" + "wide".encode("utf-16le") + b"\x01"
        self.assertEqual(strings_.ascii_strings(data)[0], (1, "hello world"))
        self.assertEqual(strings_.utf16_strings(data)[0][1], "wide")
        s1 = builder.read_target("stage1.bin")
        found = [t for _, t in strings_.ascii_strings(s1)]
        self.assertIn("CHK FAIL - HALT", found)

    def test_parsers(self):
        s1 = builder.read_target("stage1.bin")
        self.assertTrue(parsers.parse_boot_sector(s1)["signature_ok"])
        img = builder.build_clean().image.to_bytes()
        self.assertEqual(parsers.identify(img), "SBIMG disk image")
        self.assertEqual(parsers.identify(s1), "boot sector")
        self.assertGreater(len(parsers.parse_sbimg(img)["entries"]), 10)
        pe = bytearray(0x200)
        pe[:2] = b"MZ"
        pe[0x3C:0x40] = (0x80).to_bytes(4, "little")
        pe[0x80:0x84] = b"PE\x00\x00"
        pe[0x84:0x98] = (0x8664).to_bytes(2, "little") + (1).to_bytes(2, "little") + bytes(12) + (0xF0).to_bytes(2, "little") + (0x22).to_bytes(2, "little")
        sec = 0x80 + 24 + 0xF0
        pe[sec:sec + 8] = b".text\x00\x00\x00"
        info = parsers.parse_pe(bytes(pe))
        self.assertEqual((info["machine"], info["sections"][0]["name"]), ("0x8664", ".text"))
        with self.assertRaises(ValueError):
            parsers.parse_pe(b"nope")
        if NATIVE.available:
            with open(NATIVE.path, "rb") as fh:
                head = fh.read(4096)
            if head[:4] == b"\x7fELF":
                self.assertEqual(parsers.parse_elf(head)["bits"], 64)

    @unittest.skipUnless(shutil.which("objdump"), "objdump not installed")
    def test_disassembler_matches_objdump_boundaries(self):
        path = os.path.join(config.TARGETS_DIR, "stage1.bin")
        data = builder.read_target("stage1.bin")
        mine = [(i.address, len(i.raw)) for i in disasm.disassemble(data, 0x7C00, 0, 0x55, prefer_capstone=False)]
        out = subprocess.run(["objdump", "-D", "-b", "binary", "-mi8086", "-M", "intel", "--adjust-vma=0x7c00",
                              "--stop-address=0x7c55", path], capture_output=True, text=True).stdout
        ref = []
        for line in out.splitlines():
            m = re.match(r"\s*([0-9a-f]+):\t([0-9a-f ]+?)\s*\t", line)
            if m:
                ref.append((int(m.group(1), 16), len(m.group(2).split())))
        self.assertEqual(mine, ref)

    def test_disassembly_content(self):
        data = builder.read_target("stage1.bin")
        ins = {i.address: i for i in disasm.disassemble(data, 0x7C00, 0, 0x55, prefer_capstone=False)}
        self.assertEqual(ins[0x7C35].mnemonic, "jne")
        self.assertEqual(ins[0x7C35].operands, "0x7c3c")
        self.assertEqual(ins[0x7C31].mnemonic, "cmp")
        self.assertEqual(ins[0x7C37].text, "jmp 0x0:0x7e00")
        self.assertEqual(disasm.disassemble(b"\x0f\xff", prefer_capstone=False)[0].mnemonic, "db")


class LabTests(unittest.TestCase):
    def test_level1(self):
        self.assertTrue(labs.check_level1(0x35))
        self.assertFalse(labs.check_level1(0x10))

    def test_level2_valid_and_invalid_patches(self):
        orig = builder.read_target("stage1.bin")
        nop = bytearray(orig)
        nop[0x35:0x37] = b"\x90\x90"
        ok, _ = labs.check_level2(bytes(nop))
        self.assertTrue(ok)
        self.assertFalse(labs.check_level2(orig)[0])
        bad_sig = bytearray(nop)
        bad_sig[511] = 0
        self.assertFalse(labs.check_level2(bytes(bad_sig))[0])
        irrelevant = bytearray(orig)
        irrelevant[0x60] ^= 1
        self.assertFalse(labs.check_level2(bytes(irrelevant))[0])
        self.assertFalse(labs.check_level2(orig[:511])[0])

    def test_level2_patch_is_caught_by_secure_boot(self):
        orig = builder.read_target("stage1.bin")
        patched = bytearray(orig)
        patched[0x35:0x37] = b"\x90\x90"
        res = labs.level2_defence(bytes(patched))
        self.assertEqual((res.status, res.halted_stage), ("halted", "s2"))
        kinds = [f.kind for f in detectors.analyze_patch(orig, bytes(patched), 0x7C00)]
        self.assertEqual(kinds, ["jump_nopped"])

    def test_patch_detectors(self):
        orig = builder.read_target("stage1.bin")
        inv = bytearray(orig)
        inv[0x35] = 0x74
        self.assertEqual(detectors.analyze_patch(orig, bytes(inv))[0].kind, "jump_inverted")
        frc = bytearray(orig)
        frc[0x35] = 0xEB
        self.assertEqual(detectors.analyze_patch(orig, bytes(frc))[0].kind, "jump_forced")
        sled = bytearray(orig)
        sled[0x20:0x24] = b"\x90" * 4
        self.assertIn("nop_sled", [f.kind for f in detectors.analyze_patch(orig, bytes(sled))])
        sig = bytearray(orig)
        sig[510] = 0
        self.assertIn("boot_signature_damaged", [f.kind for f in detectors.analyze_patch(orig, bytes(sig))])

    def test_scan_image(self):
        c = builder.build_clean()
        self.assertEqual(detectors.scan_image(c.image), [])
        mutators.apply("bios_implant", c)
        kinds = [f.kind for f in detectors.scan_image(c.image)]
        self.assertEqual(kinds, ["high_entropy_region"])
        s1 = bytearray(c.image.read("stage1.bin"))
        s1[0x35] = 0x90
        c.image.write("stage1.bin", bytes(s1))
        self.assertIn("check_site_modified", [f.kind for f in detectors.scan_image(c.image)])

    @unittest.skipUnless(NATIVE.available, "native library not built")
    def test_level3_naive_leaks_and_constant_time_does_not(self):
        o = labs.TimingOracle(seed=11)
        answer = labs.solve_timing(o)
        self.assertTrue(o.check(answer))
        self.assertLessEqual(o.queries, 8 * 256)
        ct = labs.TimingOracle(seed=11, constant_time=True)
        responses = {ct.guess(bytes([v]) * 8) for v in range(256)}
        self.assertEqual(responses, {0})
        self.assertFalse(ct.check(labs.solve_timing(ct)))

    def test_level4(self):
        seen = set()
        for seed in range(12):
            clean, tampered, ans = labs.make_level4(seed)
            seen.add(ans[0])
            d = diff.diff_images(clean, tampered)
            self.assertIn(ans[0], d)
            self.assertTrue(labs.check_level4(ans, ans[0], ans[1]))
            self.assertFalse(labs.check_level4(ans, "stage1.bin", ans[1]))
            self.assertFalse(labs.check_level4(ans, ans[0], ans[1] + ans[2] + 5))
        self.assertGreaterEqual(len(seen), 3)

    def test_levels_defined(self):
        self.assertEqual([lv.number for lv in labs.LEVELS], [1, 2, 3, 4, 5])
        self.assertEqual(labs.LEVELS[4].title, "Debug it live")


class ReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sim = Simulation()
        cls.results = [sim.run(a) for a in ("none", "kernel_tamper", "timing")]

    def test_json(self):
        data = json.loads(exporters.to_json(self.results))
        self.assertEqual(len(data["results"]), 3)
        self.assertEqual(data["results"][1]["halted_stage"], "s4")

    def test_csv(self):
        rows = list(csv.reader(io.StringIO(exporters.to_csv(self.results))))
        self.assertEqual(len(rows), 4)
        self.assertEqual(rows[2][5], "s4")

    def test_text_and_html(self):
        txt = exporters.to_text(self.results)
        self.assertIn("kernel image digest", txt.lower())
        self.assertIn("Summary: 3 boots", txt)
        html = exporters.to_html(self.results)
        self.assertTrue(html.startswith("<!DOCTYPE html>"))
        self.assertIn("Kernel Binary Patching", html)
        with self.assertRaises(KeyError):
            exporters.export(self.results, "pdf")


if __name__ == "__main__":
    unittest.main()
