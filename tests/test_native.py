import hashlib
import os
import random
import unittest

from tests import helpers  # noqa: F401
from sbc.crypto.native import NATIVE, NativeBackend, _py_fletcher16
from sbc.crypto import hashing

NIST = {
    b"": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    b"abc": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq":
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
}


@unittest.skipUnless(NATIVE.available, "native library not built: python native/build.py")
class AssemblyTests(unittest.TestCase):
    def test_nist_vectors(self):
        for msg, want in NIST.items():
            self.assertEqual(NATIVE.sha256(msg).hex(), want)

    def test_million_a(self):
        self.assertEqual(NATIVE.sha256(b"a" * 1_000_000).hex(),
                         "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0")

    def test_random_inputs_match_hashlib(self):
        rng = random.Random(1)
        for _ in range(2000):
            d = rng.randbytes(rng.randrange(0, 300))
            self.assertEqual(NATIVE.sha256(d), hashlib.sha256(d).digest())

    def test_block_boundaries(self):
        for n in (54, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129):
            d = os.urandom(n)
            self.assertEqual(NATIVE.sha256(d), hashlib.sha256(d).digest(), n)

    def test_ct_compare(self):
        self.assertTrue(NATIVE.ct_equal(b"abcdef", b"abcdef"))
        for i in range(6):
            b = bytearray(b"abcdef")
            b[i] ^= 1
            self.assertFalse(NATIVE.ct_equal(b"abcdef", bytes(b)))
        self.assertTrue(NATIVE.ct_equal(b"", b""))
        self.assertFalse(NATIVE.ct_equal(b"a", b"ab"))

    def test_naive_leaks_prefix_length(self):
        self.assertEqual(NATIVE.naive_match_len(b"abcdef", b"abcxef"), 3)
        self.assertEqual(NATIVE.naive_match_len(b"abcdef", b"abcdef"), 6)
        self.assertEqual(NATIVE.naive_match_len(b"abcdef", b"zbcdef"), 0)

    def test_fletcher_and_pcr(self):
        for _ in range(100):
            d = os.urandom(random.randrange(0, 2000))
            self.assertEqual(NATIVE.fletcher16(d), _py_fletcher16(d))
        pcr, m = b"\x00" * 32, b"\x11" * 32
        self.assertEqual(NATIVE.pcr_extend(pcr, m), hashlib.sha256(pcr + m).digest())

    def test_cpu_features(self):
        f = NATIVE.cpu_features()
        self.assertEqual(set(f), {"SSE4.1", "AVX2", "SHA-NI", "SSSE3"})

    def test_constant_time_has_no_early_exit(self):
        """ct_compare returns the same result no matter where the difference is, and
        naive_match_len differs by position (the leak)."""
        a = bytes(64)
        first, last = bytearray(a), bytearray(a)
        first[0], last[63] = 1, 1
        self.assertEqual(NATIVE.lib.sbc_ct_compare(a, bytes(first), 64), NATIVE.lib.sbc_ct_compare(a, bytes(last), 64))
        self.assertNotEqual(NATIVE.naive_match_len(a, bytes(first)), NATIVE.naive_match_len(a, bytes(last)))


class FallbackTests(unittest.TestCase):
    def test_missing_library_falls_back(self):
        nb = NativeBackend().load("/definitely/not/here.so")
        self.assertFalse(nb.available)
        self.assertEqual(nb.sha256(b"abc").hex(), NIST[b"abc"])
        self.assertTrue(nb.ct_equal(b"x", b"x"))
        self.assertEqual(nb.naive_match_len(b"abc", b"abd"), 2)
        self.assertEqual(nb.cpu_features()["SHA-NI"], False)
        self.assertIn("OFF", nb.describe())

    def test_use_native_false_matches(self):
        for algo in ("SHA-256", "SHA-512", "SHA3-256", "SHA3-512", "BLAKE2b"):
            self.assertEqual(hashing.digest(b"data", algo, True), hashing.digest(b"data", algo, False))
        with self.assertRaises(ValueError):
            hashing.digest(b"x", "MD5")

    def test_equal_modes(self):
        self.assertTrue(hashing.equal(b"ab", b"ab", True))
        self.assertTrue(hashing.equal(b"ab", b"ab", False))
        self.assertFalse(hashing.equal(b"ab", b"ac", False))
        self.assertFalse(hashing.equal(b"ab", b"abc", False))


if __name__ == "__main__":
    unittest.main()
