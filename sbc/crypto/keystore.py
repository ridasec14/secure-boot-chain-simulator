"""Key hierarchy (private keys held by the signing authority) and trust store."""
import os

from . import signing

# key id -> description
KEY_DEFS = [
    ("master", "Master Signing Key"),
    ("bootloader", "Bootloader Signing Key"),
    ("kernel", "Kernel Image Signing Key"),
    ("verity", "dm-verity Hash Key"),
    ("config_key", "Config File Signing Key"),
    ("attest", "Attestation Key"),
    ("initrd_key", "initrd Signing Key"),
    ("firmware_key", "Firmware / Shim Signing Key"),
    ("tpm_key", "TPM Attestation Key (AK)"),
    ("firmware_key_old", "Legacy Firmware Key (leaked)"),
]


class KeyStore:
    """Private keys used at build time to sign artefacts."""

    def __init__(self, algo="Ed25519"):
        self.algo = algo
        self.keys = {kid: signing.KeyPair.generate(kid, algo) for kid, _ in KEY_DEFS}
        self.mac_keys = {kid: os.urandom(32) for kid, _ in KEY_DEFS}   # secrets for the assembly verifier
        self.descriptions = dict(KEY_DEFS)

    def regenerate(self, kid):
        self.keys[kid] = signing.KeyPair.generate(kid, self.algo)
        return self.keys[kid]

    def export_trust(self, dbx_enabled=True):
        """Public side: what the platform and bootloader would hold (db / dbx)."""
        trust = TrustStore()
        trust.mac_keys = dict(self.mac_keys)
        for kid, kp in self.keys.items():
            trust.db[kid] = (kp.algo, kp.public)
        if dbx_enabled:
            trust.dbx.add(self.keys["firmware_key_old"].fingerprint)
        return trust


class TrustStore:
    """Public keys (db), revoked key fingerprints (dbx), anti-replay and version state."""

    def __init__(self):
        self.db = {}                    # key id -> (algo, public DER)
        self.dbx = set()                # revoked fingerprints
        self.superseded_nonces = set()  # nonces of replaced configurations
        self.version_counter = 0        # monotonic minimum accepted version
        self.golden = {}                # artefact name -> expected digest (hex)
        self.merkle_root = b""          # sealed dm-verity root
        self.sealed_pcr = b""           # sealed PCR value
        self.mac_keys = {}              # key id -> 32-byte MAC secret (assembly verifier)

    def has_key(self, kid):
        return kid in self.db

    def public(self, kid):
        return self.db.get(kid)

    def fingerprint(self, kid):
        import hashlib
        entry = self.db.get(kid)
        return hashlib.sha256(entry[1]).hexdigest() if entry else None

    def is_revoked(self, kid):
        fp = self.fingerprint(kid)
        return fp is not None and fp in self.dbx
