"""Detached authentication records used by the assembly verifier ("<file>.mac").

    "MAC1", u8 key-name length, key name, nonce[8], u32 version, tag[32]
    tag = HMAC-SHA256(key, "SBC-MAC1\\0" + file name + "\\0" + nonce + version + SHA-256(file))
"""
import struct

from .native import NATIVE

PREFIX = b"SBC-MAC1\x00"


def mac_message(name, content_digest, nonce, version):
    return PREFIX + name.encode() + b"\x00" + nonce + struct.pack("<I", version) + content_digest


def make_record(mac_key, key_name, name, content, nonce, version, use_native=True):
    digest = NATIVE.sha256(content, use_native)
    tag = NATIVE.hmac_sha256(mac_key, mac_message(name, digest, nonce, version), use_native)
    kn = key_name.encode()
    return b"MAC1" + bytes([len(kn)]) + kn + nonce + struct.pack("<I", version) + tag
