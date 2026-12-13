"""Behavioural probes used by attacks that are not simple byte changes."""
import random

from ..crypto import hashing
from ..crypto.native import NATIVE


def timing_probe(cfg, seed=7, length=8):
    """Try to recover a secret byte by byte using only the comparison oracle.

    With the early-exit comparison the oracle returns the number of matching
    leading bytes, which lets the attacker recover the secret. With the
    constant-time comparison it only says equal / not equal, so nothing leaks.
    Returns (leaked, bytes_recovered, length).
    """
    rng = random.Random(seed)
    secret = bytes(rng.randrange(1, 256) for _ in range(length))
    nat = cfg["use_native"]

    def oracle(guess):
        if cfg["constant_time_compare"]:
            return 1 if hashing.equal(secret, guess, True, nat) else 0
        return NATIVE.naive_match_len(secret, guess, nat)

    recovered = bytearray()
    for pos in range(length):
        best, best_score = 0, -1
        for v in range(256):
            guess = bytes(recovered) + bytes([v]) + bytes(length - pos - 1)
            score = oracle(guess)
            if score > best_score:
                best, best_score = v, score
        recovered.append(best)
    good = sum(1 for a, b in zip(recovered, secret) if a == b)
    return bytes(recovered) == secret, good, length
