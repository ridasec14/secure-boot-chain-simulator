"""ctypes binding for the assembly backend, with a pure-Python fallback.

The library is loaded from native/build/ (built with `python native/build.py`).
If it is missing, cannot be loaded, or fails its start-up self-test, every
function silently uses the Python implementation and `NATIVE.available` is False.
"""
import ctypes
import hashlib
import os
import platform

from .. import config

FEATURE_NAMES = {1: "SSE4.1", 2: "AVX2", 4: "SHA-NI", 8: "SSSE3"}


def _py_fletcher16(data):
    s1 = s2 = 0
    for b in data:
        s1 = (s1 + b) % 255
        s2 = (s2 + s1) % 255
    return (s2 << 8) | s1


class NativeBackend:
    def __init__(self):
        self.lib = None
        self.available = False
        self.reason = "not loaded"
        self.path = None

    # ---- loading -------------------------------------------------------
    def load(self, path=None):
        self.lib, self.available, self.path = None, False, None
        if platform.machine().lower() not in ("amd64", "x86_64"):
            self.reason = "assembly backend needs an x86-64 CPU"
            return self
        name = "sbc_native.dll" if os.name == "nt" else "sbc_native.so"
        path = path or os.environ.get("SBC_NATIVE_LIB") or os.path.join(config.NATIVE_DIR, name)
        if not os.path.isfile(path):
            self.reason = "library not built (run: python native/build.py)"
            return self
        try:
            lib = ctypes.CDLL(path)
            lib.sbc_sha256.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]
            lib.sbc_sha256.restype = None
            lib.sbc_pcr_extend.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
            lib.sbc_pcr_extend.restype = None
            lib.sbc_ct_compare.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t]
            lib.sbc_ct_compare.restype = ctypes.c_int
            lib.sbc_naive_compare.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t]
            lib.sbc_naive_compare.restype = ctypes.c_size_t
            lib.sbc_fletcher16.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
            lib.sbc_fletcher16.restype = ctypes.c_uint32
            lib.sbc_cpuid_features.argtypes = []
            lib.sbc_cpuid_features.restype = ctypes.c_uint32
            lib.sbc_version.argtypes = []
            lib.sbc_version.restype = ctypes.c_int
            lib.sbc_has_shani.argtypes = []
            lib.sbc_has_shani.restype = ctypes.c_int
            lib.sbc_set_mode.argtypes = [ctypes.c_int]
            lib.sbc_set_mode.restype = ctypes.c_int
            lib.sbc_get_mode.argtypes = []
            lib.sbc_get_mode.restype = ctypes.c_int
            for fn in (lib.sbc_time_ct, lib.sbc_time_naive):
                fn.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_size_t]
                fn.restype = ctypes.c_uint64
            lib.sbc_hmac_sha256.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]
            lib.sbc_hmac_sha256.restype = None
            lib.sbc_merkle_root.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]
            lib.sbc_merkle_root.restype = ctypes.c_int
        except (OSError, AttributeError) as exc:
            self.reason = f"could not load library: {exc}"
            return self
        self.lib, self.path = lib, path
        ok, why = self.self_test()
        if not ok:
            self.lib, self.path, self.reason = None, None, f"self-test failed: {why}"
            return self
        self.available, self.reason = True, "ok"
        return self

    def self_test(self):
        """Compare the assembly routines with known answers. Returns (ok, message)."""
        if self.lib is None:
            return False, self.reason
        vectors = [b"", b"abc", b"a" * 55, b"a" * 56, b"a" * 64, bytes(range(256)) * 5]
        modes = ["portable"] + (["shani"] if self.has_shani() else [])
        try:
            for mode in modes:
                self.set_sha_mode(mode)
                for v in vectors:
                    if self._native_sha256(v) != hashlib.sha256(v).digest():
                        return False, f"sha256 ({mode}) mismatch for length {len(v)}"
        finally:
            self.set_sha_mode("auto")
        if self.lib.sbc_ct_compare(b"abcd", b"abcd", 4) != 0 or self.lib.sbc_ct_compare(b"abcd", b"abce", 4) != 1:
            return False, "ct_compare wrong"
        if self.lib.sbc_naive_compare(b"abcd", b"abxd", 4) != 2:
            return False, "naive_compare wrong"
        if self.lib.sbc_fletcher16(b"abcde", 5) != 0xC8F0:
            return False, "fletcher16 wrong"
        return True, "ok"

    # ---- SHA-256 implementation selection --------------------------------
    def has_shani(self):
        return bool(self.lib is not None and self.lib.sbc_has_shani())

    def set_sha_mode(self, mode):
        """mode: 'auto', 'portable' (assembly) or 'shani' (hardware instructions)."""
        if self.lib is None:
            return False
        code = {"auto": 0, "portable": 1, "shani": 2}[mode]
        return self.lib.sbc_set_mode(code) == 0

    def sha_impl(self):
        """Name of the SHA-256 implementation in use."""
        if not self.available:
            return "python (hashlib)"
        return "assembly SHA-NI" if self.lib.sbc_get_mode() == 2 else "assembly (portable)"

    def time_compare(self, a, b, iters=100000, constant_time=False):
        """CPU cycles (TSC) for `iters` comparisons. Used by the timing side-channel lab."""
        if not self.available:
            raise RuntimeError("cycle counter needs the native library")
        a, b = bytes(a), bytes(b)
        n = min(len(a), len(b))
        fn = self.lib.sbc_time_ct if constant_time else self.lib.sbc_time_naive
        return int(fn(a, b, n, iters))

    def benchmark_sha256(self, size=1 << 20, repeat=5):
        """MiB/s for hashlib and each available assembly implementation."""
        import time
        data = os.urandom(size)
        out = {}

        def rate(fn):
            best = float("inf")
            for _ in range(repeat):
                t = time.perf_counter()
                fn(data)
                best = min(best, time.perf_counter() - t)
            return size / (1 << 20) / best

        out["hashlib (OpenSSL)"] = rate(lambda d: hashlib.sha256(d).digest())
        if self.available:
            try:
                self.set_sha_mode("portable")
                out["assembly (portable)"] = rate(self._native_sha256)
                if self.has_shani():
                    self.set_sha_mode("shani")
                    out["assembly SHA-NI"] = rate(self._native_sha256)
            finally:
                self.set_sha_mode("auto")
        return out

    # ---- primitives ----------------------------------------------------
    def _native_sha256(self, data):
        out = ctypes.create_string_buffer(32)
        self.lib.sbc_sha256(bytes(data), len(data), out)
        return out.raw

    def sha256(self, data, use_native=True):
        data = bytes(data)
        if use_native and self.available:
            return self._native_sha256(data)
        return hashlib.sha256(data).digest()

    def pcr_extend(self, pcr, measurement, use_native=True):
        """PCR_new = SHA-256(PCR_old || measurement); both 32 bytes."""
        if len(pcr) != 32 or len(measurement) != 32:
            raise ValueError("PCR and measurement must be 32 bytes")
        if use_native and self.available:
            buf = ctypes.create_string_buffer(bytes(pcr), 32)
            self.lib.sbc_pcr_extend(buf, bytes(measurement))
            return buf.raw
        return hashlib.sha256(bytes(pcr) + bytes(measurement)).digest()

    def hmac_sha256(self, key, msg, use_native=True):
        """HMAC-SHA256 with a 32-byte key (assembly) - falls back to the hmac module."""
        key, msg = bytes(key), bytes(msg)
        if use_native and self.available and len(key) == 32 and len(msg) <= 192:
            out = ctypes.create_string_buffer(32)
            self.lib.sbc_hmac_sha256(key, msg, len(msg), out)
            return out.raw
        import hmac as _hmac
        return _hmac.new(key, msg, hashlib.sha256).digest()

    def merkle_root_sha256(self, data, use_native=True):
        """Merkle root of `data` split into 1024-byte blocks (assembly), or None if unavailable."""
        if not (use_native and self.available):
            return None
        data = bytes(data)
        out = ctypes.create_string_buffer(32)
        if self.lib.sbc_merkle_root(data, len(data), out) != 0:
            return None
        return out.raw

    def ct_equal(self, a, b, use_native=True):
        """Constant-time equality (lengths are public)."""
        a, b = bytes(a), bytes(b)
        if len(a) != len(b):
            return False
        if use_native and self.available:
            return self.lib.sbc_ct_compare(a, b, len(a)) == 0
        acc = 0
        for x, y in zip(a, b):
            acc |= x ^ y
        return acc == 0

    def naive_match_len(self, a, b, use_native=True):
        """Number of leading equal bytes (early-exit comparison; leaks position)."""
        a, b = bytes(a), bytes(b)
        n = min(len(a), len(b))
        if use_native and self.available:
            return int(self.lib.sbc_naive_compare(a, b, n))
        i = 0
        while i < n and a[i] == b[i]:
            i += 1
        return i

    def fletcher16(self, data, use_native=True):
        data = bytes(data)
        if use_native and self.available:
            return int(self.lib.sbc_fletcher16(data, len(data)))
        return _py_fletcher16(data)

    def cpu_features(self):
        """Dict of CPU feature flags (all False when the library is unavailable)."""
        mask = int(self.lib.sbc_cpuid_features()) if self.available else 0
        return {name: bool(mask & bit) for bit, name in FEATURE_NAMES.items()}

    def describe(self):
        if self.available:
            return (f"native backend ON ({os.path.basename(self.path)}, v{self.lib.sbc_version()}, "
                    f"SHA-256: {self.sha_impl()})")
        return f"native backend OFF - Python fallback ({self.reason})"


NATIVE = NativeBackend().load()


def rebuild():
    """Compile the assembly library with GCC and reload it. Returns (ok, message)."""
    import importlib.util
    path = os.path.join(config.ROOT, "native", "build.py")
    try:
        spec = importlib.util.spec_from_file_location("sbc_native_build", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        out = mod.build(verbose=False)
    except Exception as exc:  # noqa: BLE001 - report any build problem to the user
        return False, f"build failed: {exc}"
    NATIVE.load(out)
    return NATIVE.available, NATIVE.describe()
