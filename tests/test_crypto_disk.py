import unittest

from tests import helpers  # noqa: F401
from sbc.crypto import merkle, signing, tpm
from sbc.crypto.keystore import KeyStore
from sbc.crypto.native import NATIVE
from sbc.disk import builder
from sbc.disk.image import DiskImage, ImageError


class SigningTests(unittest.TestCase):
    def test_all_algorithms_sign_and_verify(self):
        for algo in ("Ed25519", "ECDSA-P256", "ECDSA-P384", "RSA-2048"):
            kp = signing.KeyPair.generate("k", algo)
            sig = kp.sign(b"message")
            self.assertTrue(signing.verify(algo, kp.public, b"message", sig), algo)
            self.assertFalse(signing.verify(algo, kp.public, b"messagE", sig), algo)
            bad = bytes([sig[0] ^ 1]) + sig[1:]
            self.assertFalse(signing.verify(algo, kp.public, b"message", bad), algo)

    def test_wrong_key_rejected(self):
        a, b = signing.KeyPair.generate("a", "Ed25519"), signing.KeyPair.generate("b", "Ed25519")
        self.assertFalse(signing.verify("Ed25519", b.public, b"m", a.sign(b"m")))

    def test_forged_sentinel_signature_rejected(self):
        kp = signing.KeyPair.generate("a", "Ed25519")
        for fake in (b"", b"INVALID", b"x" * 64):
            self.assertFalse(signing.verify("Ed25519", kp.public, b"m", fake))

    def test_record_roundtrip_and_malformed(self):
        rec = signing.pack_record("kernel", b"12345678", 7, b"sig")
        r = signing.unpack_record(rec)
        self.assertEqual((r["key"], r["nonce"], r["version"], r["signature"]), ("kernel", b"12345678", 7, b"sig"))
        for bad in (b"", b"XXXX", rec[:8], rec[:-1]):
            self.assertIsNone(signing.unpack_record(bad))

    def test_keystore(self):
        ks = KeyStore("Ed25519")
        self.assertEqual(len(ks.keys), 10)
        trust = ks.export_trust(True)
        self.assertTrue(trust.is_revoked("firmware_key_old"))
        self.assertFalse(trust.is_revoked("kernel"))
        self.assertFalse(ks.export_trust(False).is_revoked("firmware_key_old"))


class MerkleTpmTests(unittest.TestCase):
    def test_merkle_detects_change_and_order(self):
        blocks = [bytes([i]) * 100 for i in range(9)]
        root = merkle.merkle_root(blocks)
        changed = list(blocks)
        changed[4] = b"x" + changed[4][1:]
        self.assertNotEqual(root, merkle.merkle_root(changed))
        self.assertNotEqual(root, merkle.merkle_root(blocks[::-1]))
        self.assertEqual(merkle.merkle_levels(blocks)[-1][0], root)
        self.assertEqual(merkle.merkle_root(blocks, use_native=False), root)

    def test_pcr_chain(self):
        ms = [bytes([i]) * 32 for i in range(5)]
        self.assertEqual(tpm.final_pcr(ms, True), tpm.final_pcr(ms, False))
        self.assertEqual(tpm.final_pcr([]), tpm.ZERO_PCR)
        self.assertNotEqual(tpm.final_pcr(ms), tpm.final_pcr(ms[::-1]))
        entries = [("a", ms[0]), ("b", ms[1])]
        self.assertEqual(tpm.decode_eventlog(tpm.encode_eventlog(entries)), entries)
        with self.assertRaises(ValueError):
            tpm.decode_eventlog(b"oneword\n")


class DiskTests(unittest.TestCase):
    def test_roundtrip_and_layout(self):
        b = builder.build_clean()
        raw = b.image.to_bytes()
        img2 = DiskImage.from_bytes(raw)
        self.assertEqual(img2.files, b.image.files)
        self.assertEqual(raw[510:512], b"\x55\xaa")
        self.assertEqual(raw[0x400:0x408], b"SBIMG1\x00\x00")
        names = [n for n, _, _ in b.image.directory()]
        self.assertEqual(names[:2], ["stage1.bin", "stage2.bin"])
        self.assertIn("vmlinuz.sig", names)

    def test_build_is_deterministic_for_ed25519(self):
        ks = KeyStore("Ed25519")
        a = builder.build_clean(None, ks).image.to_bytes()
        b = builder.build_clean(None, ks).image.to_bytes()
        self.assertEqual(a, b)

    def test_patch_bounds_and_errors(self):
        img = builder.build_clean().image
        with self.assertRaises(ImageError):
            img.patch("grub.cfg", 10_000, b"x")
        with self.assertRaises(ImageError):
            img.write("stage1.bin", b"short")
        with self.assertRaises(ImageError):
            DiskImage.from_bytes(b"junk" * 1000)

    def test_boot_sector_is_real_code(self):
        s1 = builder.build_clean().image.read("stage1.bin")
        self.assertEqual(len(s1), 512)
        self.assertEqual(s1[0], 0xFA)  # cli
        self.assertEqual(s1[0x35], 0x75)  # jne at the check site

    def test_stage1_checksum_matches_stage2(self):
        img = builder.build_clean().image
        s1, s2 = img.read("stage1.bin"), img.read("stage2.bin")
        expected = s1[0x74] | s1[0x75] << 8
        self.assertEqual(sum(s2) & 0xFFFF, expected)
        self.assertEqual(NATIVE.fletcher16(s2) >= 0, True)


if __name__ == "__main__":
    unittest.main()
