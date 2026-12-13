"""Default configuration and paths."""
import copy
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NATIVE_DIR = os.path.join(ROOT, "native", "build")
TARGETS_DIR = os.path.join(ROOT, "sbc", "reversing", "targets")

SIG_ALGOS = ["Ed25519", "ECDSA-P256", "ECDSA-P384", "RSA-2048", "RSA-3072", "RSA-4096"]
ENGINES = ["assembly", "python"]
HASH_ALGOS = ["SHA-256", "SHA-512", "SHA3-256", "SHA3-512", "BLAKE2b"]

DEFAULT_CONFIG = {
    "sig_algo": "Ed25519",
    "hash_algo": "SHA-256",
    "dm_verity": True,
    "enforce_rollback": True,
    "iommu_enabled": True,
    "strict_tpm": True,
    "dbx_enabled": True,
    "constant_time_compare": True,
    "fail_on_warn": False,
    "use_native": True,
    "engine": "assembly",          # verification engine: "assembly" (sbc_verify.S) or "python" (reference)
    "realistic_delay": True,
    "seed": 1337,
}


def new_config(**overrides):
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    for k, v in overrides.items():
        if k not in cfg:
            raise KeyError(f"unknown config option: {k}")
        cfg[k] = v
    return cfg
