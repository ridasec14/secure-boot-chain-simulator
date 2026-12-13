"""Digital signatures.

Real mode uses the `cryptography` package (Ed25519, ECDSA, RSA-PSS).
If it is not installed, a clearly labelled SIMULATED mode (HMAC based) is used
so the program still runs; `REAL` tells which one is active.
"""
import hashlib
import hmac
import os
import struct

try:  # pragma: no cover - exercised implicitly
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
    REAL = True
except ImportError:  # pragma: no cover
    REAL = False

ALGOS = ["Ed25519", "ECDSA-P256", "ECDSA-P384", "RSA-2048", "RSA-3072", "RSA-4096"]
_SIM_SECRETS = {}  # public bytes -> secret (simulated mode only)


def mode_name():
    return "REAL (cryptography)" if REAL else "SIMULATED (HMAC)"


class KeyPair:
    def __init__(self, name, algo, private, public_der):
        self.name, self.algo = name, algo
        self._private = private
        self.public = public_der
        self.fingerprint = hashlib.sha256(public_der).hexdigest()
        self.uses = 0

    @classmethod
    def generate(cls, name, algo):
        if algo not in ALGOS:
            raise ValueError(f"unknown signature algorithm: {algo}")
        if not REAL:
            secret = os.urandom(32)
            pub = hashlib.sha256(b"SIMPUB" + secret).digest()
            _SIM_SECRETS[pub] = secret
            return cls(name, algo, secret, pub)
        if algo == "Ed25519":
            priv = ed25519.Ed25519PrivateKey.generate()
        elif algo == "ECDSA-P256":
            priv = ec.generate_private_key(ec.SECP256R1())
        elif algo == "ECDSA-P384":
            priv = ec.generate_private_key(ec.SECP384R1())
        else:
            priv = rsa.generate_private_key(public_exponent=65537, key_size=int(algo.split("-")[1]))
        pub = priv.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        return cls(name, algo, priv, pub)

    def sign(self, message):
        self.uses += 1
        if not REAL:
            return hmac.new(self._private, message, hashlib.sha256).digest()
        if self.algo == "Ed25519":
            return self._private.sign(message)
        if self.algo.startswith("ECDSA"):
            return self._private.sign(message, ec.ECDSA(_ec_hash(self.algo)))
        return self._private.sign(message, _pss(), hashes.SHA256())


def _ec_hash(algo):
    return hashes.SHA256() if algo == "ECDSA-P256" else hashes.SHA384()


def _pss():
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)


def verify(algo, public_der, message, signature):
    """True only if `signature` is valid for `message` under `public_der`."""
    if not signature or not public_der:
        return False
    if not REAL:
        secret = _SIM_SECRETS.get(bytes(public_der))
        if secret is None:
            return False
        return hmac.compare_digest(hmac.new(secret, message, hashlib.sha256).digest(), signature)
    try:
        pub = serialization.load_der_public_key(bytes(public_der))
        if algo == "Ed25519":
            pub.verify(signature, message)
        elif algo.startswith("ECDSA"):
            pub.verify(signature, message, ec.ECDSA(_ec_hash(algo)))
        else:
            pub.verify(signature, message, _pss(), hashes.SHA256())
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


# ---- detached signature records stored on the virtual disk ----------------
_MAGIC = b"SIG1"


def signed_message(name, content_digest, nonce, version):
    """Bytes that are actually signed: binds name, content digest, nonce and version."""
    return b"SBC-SIG1\x00" + name.encode() + b"\x00" + nonce + struct.pack("<I", version) + content_digest


def pack_record(key_name, nonce, version, signature):
    kn = key_name.encode()
    return _MAGIC + bytes([len(kn)]) + kn + nonce + struct.pack("<IH", version, len(signature)) + signature


def unpack_record(blob):
    """Returns dict(key, nonce, version, signature) or None if malformed."""
    try:
        if blob[:4] != _MAGIC:
            return None
        n = blob[4]
        key = blob[5:5 + n].decode()
        pos = 5 + n
        nonce = blob[pos:pos + 8]
        version, slen = struct.unpack("<IH", blob[pos + 8:pos + 14])
        sig = blob[pos + 14:pos + 14 + slen]
        if len(nonce) != 8 or len(sig) != slen:
            return None
        return dict(key=key, nonce=nonce, version=version, signature=sig)
    except (IndexError, UnicodeDecodeError, struct.error):
        return None
