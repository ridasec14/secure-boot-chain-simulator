"""Hash dispatch. SHA-256 goes through the assembly backend when enabled."""
import hashlib

from .native import NATIVE

_ALGOS = {
    "SHA-256": None,  # handled separately (native)
    "SHA-512": hashlib.sha512,
    "SHA3-256": hashlib.sha3_256,
    "SHA3-512": hashlib.sha3_512,
    "BLAKE2b": hashlib.blake2b,
}


def digest(data, algo="SHA-256", use_native=True):
    data = bytes(data)
    if algo == "SHA-256":
        return NATIVE.sha256(data, use_native)
    try:
        return _ALGOS[algo](data).digest()
    except KeyError:
        raise ValueError(f"unknown hash algorithm: {algo}") from None


def hexdigest(data, algo="SHA-256", use_native=True):
    return digest(data, algo, use_native).hex()


def equal(a, b, constant_time=True, use_native=True):
    """Compare two digests. constant_time=False uses the leaky early-exit comparison."""
    a, b = bytes(a), bytes(b)
    if constant_time:
        return NATIVE.ct_equal(a, b, use_native)
    return len(a) == len(b) and NATIVE.naive_match_len(a, b, use_native) == len(a)
