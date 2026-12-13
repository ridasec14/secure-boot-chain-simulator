import unittest

from tests import helpers  # noqa: F401
from sbc import catalog
from sbc.analysis import fuzz, whatif
from sbc.crypto.keystore import KeyStore
from sbc.crypto.native import NATIVE
from sbc.disk import builder
from sbc.reversing import detectors, emu16, labs


def run_prog(code, steps=1000):
    cpu = emu16.CPU16(bytes(code).ljust(512, b"\x00") + bytes(512))
    cpu.run(steps)
    return cpu


class EmulatorInstructionTests(unittest.TestCase):
    def test_sub_sets_zero_flag(self):
        cpu = run_prog(b"\xb8\x05\x00\x2d\x05\x00\x74\x01\xcc\xf4")  # mov ax,5; sub ax,5; jz +1; int3; hlt
        self.assertEqual(cpu.reason, "hlt")
        self.assertTrue(cpu.zf)

    def test_add_sets_carry(self):
        cpu = run_prog(b"\xb0\xff\x04\x01\x72\x01\xcc\xf4")  # mov al,ff; add al,1; jc +1; int3; hlt
        self.assertEqual(cpu.reason, "hlt")
        self.assertEqual(cpu.r[emu16.AX] & 0xFF, 0)

    def test_loop_and_inc(self):
        cpu = run_prog(b"\xb9\x03\x00\x31\xc0\x40\xe2\xfd\xf4")
        self.assertEqual(cpu.r[emu16.AX], 3)
        self.assertEqual(cpu.r[emu16.CX], 0)

    def test_call_ret_and_stack(self):
        cpu = run_prog(b"\xbc\x00\x7d\xe8\x01\x00\xf4\xc3")  # mov sp,7d00; call +1; hlt; ret
        self.assertEqual(cpu.reason, "hlt")
        self.assertEqual(cpu.r[emu16.SP], 0x7D00)

    def test_memory_operands(self):
        cpu = run_prog(b"\xbb\x00\x05\xb8\x34\x12\x89\x07\x8b\x0f\xf4")  # mov bx,500; mov ax,1234; mov [bx],ax; mov cx,[bx]
        self.assertEqual(cpu.r[emu16.CX], 0x1234)
        self.assertEqual(cpu.mem[0x500:0x502], b"\x34\x12")

    def test_conditional_jumps_signed(self):
        # mov ax,1; cmp ax,2 -> less: jl taken skips int3
        cpu = run_prog(b"\xb8\x01\x00\x3d\x02\x00\x7c\x01\xcc\xf4")
        self.assertEqual(cpu.reason, "hlt")

    def test_unsupported_opcode_faults(self):
        cpu = run_prog(b"\x0f\xff")
        self.assertTrue(cpu.reason.startswith("fault: unsupported opcode"))

    def test_step_limit_and_breakpoint(self):
        cpu = run_prog(b"\xeb\xfe", steps=50)
        self.assertEqual(cpu.reason, "step limit")
        cpu = emu16.CPU16(b"\x90\x90\x90\xf4".ljust(512, b"\x00"))
        cpu.breakpoints.add(0x7C02)
        cpu.run()
        self.assertEqual((cpu.reason, cpu.ip), ("breakpoint", 0x7C02))

    def test_bios_disk_errors(self):
        cpu = emu16.CPU16(bytes(1024))
        cpu.r[emu16.AX], cpu.r[emu16.CX], cpu.r[emu16.BX] = 0x0201, 0x0063, 0x8000  # sector 99 does not exist
        cpu.bios(0x13)
        self.assertTrue(cpu.cf)
        cpu.r[emu16.AX], cpu.r[emu16.CX] = 0x0201, 0x0002
        cpu.bios(0x13)
        self.assertFalse(cpu.cf)

    def test_peek_text(self):
        cpu = emu16.CPU16(builder.read_target("stage1.bin"))
        self.assertEqual(cpu.peek().text, "cli")


class EmulatorBootTests(unittest.TestCase):
    def test_clean_boot_prints_both_stages(self):
        raw = builder.build_clean().image.to_bytes()
        r = emu16.boot(raw)
        self.assertEqual(r.output, "SBC Stage1\r\nSBC Stage2 OK\r\n")
        self.assertEqual((r.halted, r.reason), (True, "hlt"))

    def test_tampered_stage2_is_refused_by_the_checksum(self):
        r = labs.boot_in_emulator(labs.stage1_bytes(), labs.malicious_stage2())
        self.assertEqual(r.output, "SBC Stage1\r\nCHK FAIL - HALT\r\n")

    def test_patched_jump_lets_the_malicious_stage2_run(self):
        patched = bytearray(labs.stage1_bytes())
        patched[0x35:0x37] = b"\x90\x90"
        orig, bypass = labs.level2_dynamic(bytes(patched))
        self.assertIn("CHK FAIL", orig.output)
        self.assertIn("SBC Stage2 XX", bypass.output)

    def test_level5_answer_is_the_checksum(self):
        s1 = labs.stage1_bytes()
        self.assertEqual(labs.level5_answer(), s1[0x74] | s1[0x75] << 8)
        self.assertTrue(labs.check_level5(labs.level5_answer()))
        self.assertFalse(labs.check_level5(0x1234))

    def test_trace(self):
        r = emu16.boot(builder.build_clean().image.to_bytes(), trace=True)
        self.assertTrue(r.trace[0].endswith("cli"))
        self.assertTrue(any("jne" in line for line in r.trace))


class NativeExtraTests(unittest.TestCase):
    @unittest.skipUnless(NATIVE.available and NATIVE.has_shani(), "needs the native library and a CPU with SHA-NI")
    def test_shani_and_portable_agree_with_hashlib(self):
        import hashlib
        import os
        try:
            for mode in ("portable", "shani", "auto"):
                self.assertTrue(NATIVE.set_sha_mode(mode))
                for n in (0, 1, 55, 56, 63, 64, 65, 1000, 70000):
                    d = os.urandom(n)
                    self.assertEqual(NATIVE.sha256(d), hashlib.sha256(d).digest(), (mode, n))
            NATIVE.set_sha_mode("shani")
            self.assertIn("SHA-NI", NATIVE.sha_impl())
            NATIVE.set_sha_mode("portable")
            self.assertIn("portable", NATIVE.sha_impl())
        finally:
            NATIVE.set_sha_mode("auto")

    @unittest.skipUnless(NATIVE.available, "native library not built")
    def test_benchmark_has_expected_entries(self):
        res = NATIVE.benchmark_sha256(size=1 << 18, repeat=2)
        self.assertIn("hashlib (OpenSSL)", res)
        self.assertIn("assembly (portable)", res)
        self.assertTrue(all(v > 0 for v in res.values()))

    @unittest.skipUnless(NATIVE.available, "native library not built")
    def test_cycle_counter_shows_the_timing_leak(self):
        ok = False
        for _ in range(3):  # timing is noisy: allow a few attempts
            prof = labs.timing_profile(iters=50000, repeats=5)
            naive, ct = prof["naive"], prof["constant_time"]
            if naive[-1] > 1.5 * naive[0] and max(ct) < 1.3 * min(ct):
                ok = True
                break
        self.assertTrue(ok, f"naive={naive} ct={ct}")


class AnalysisTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ks = KeyStore("Ed25519")

    def test_whatif_matrix(self):
        subset = ["none", "key_compromise", "rollback", "fs_tamper", "timing", "tpm_bypass", "dma_attack", "kernel_tamper"]
        m = whatif.whatif_matrix(subset, keystore=self.ks)
        for a in subset:  # with every defence on, nothing succeeds
            self.assertNotEqual(m["cells"][(a, "all_on")][0], "compromised", a)
        self.assertEqual(m["cells"][("fs_tamper", "dm_verity")][0], "compromised")
        self.assertEqual(m["cells"][("timing", "constant_time")][0], "compromised")
        self.assertEqual(m["cells"][("tpm_bypass", "strict_tpm")][0], "compromised")
        self.assertEqual(m["cells"][("dma_attack", "iommu")], ("halted", "s0"))
        # defence in depth: without dbx the measured boot still stops the leaked-key attack at s8
        self.assertEqual(m["cells"][("key_compromise", "dbx")], ("halted", "s8"))
        self.assertEqual(m["cells"][("rollback", "rollback")], ("halted", "s8"))
        self.assertEqual(m["cells"][("key_compromise", "all_off")][0], "compromised")
        spof = whatif.single_points_of_failure(m)
        self.assertEqual(spof["fs_tamper"], ["dm_verity"])
        self.assertNotIn("kernel_tamper", spof)
        self.assertEqual(whatif.blast_radius(m)["all_on"], 0)

    def test_fuzzing_finds_no_undetected_change(self):
        rep = fuzz.fuzz(150, seed=2, keystore=self.ks)
        self.assertEqual(rep.total, 150)
        self.assertEqual(rep.undetected, [], rep.undetected[:3])
        self.assertEqual(rep.detection_rate, 1.0)
        self.assertGreater(len(rep.per_file), 10)
        self.assertGreater(len(rep.by_stage), 5)

    def test_fuzzing_with_dm_verity_off_exposes_the_gap(self):
        from sbc import config
        rep = fuzz.fuzz(120, seed=3, config=config.new_config(dm_verity=False), keystore=self.ks, files=["rootfs.img"])
        self.assertGreater(len(rep.undetected), 100)
        self.assertLess(rep.detection_rate, 0.2)

    def test_fuzz_is_deterministic(self):
        a = fuzz.fuzz(40, seed=9, keystore=self.ks)
        b = fuzz.fuzz(40, seed=9, keystore=self.ks)
        self.assertEqual((a.detected, a.neutral, a.by_stage), (b.detected, b.neutral, b.by_stage))


if __name__ == "__main__":
    unittest.main()
