"""Build the default clean virtual boot disk, signatures, trust store and attacker archive."""
import os
import random
import struct
from dataclasses import dataclass, field

from .. import config as cfgmod
from ..crypto import hashing, macrec, merkle, signing, tpm
from ..crypto.keystore import KeyStore, TrustStore
from .image import DiskImage

ROOTFS_DIRS = ["bin", "etc", "lib", "lib64", "usr", "var", "sbin", "opt", "srv"]
ROOTFS_BLOCK = 1024
KERNEL_MAGIC = b"SBKERNEL"
CURRENT_VERSION = 4
MEASURED = ["firmware.bin", "stage1.bin", "shim.efi", "grub.efi", "grub.cfg", "vmlinuz"]

GRUB_CFG = (b"# grub.cfg - Secure Boot Chain demo configuration (release 4)\n"
            b"set timeout=5\nset default=0\n"
            b"menuentry 'Secure Linux 6.8.4' {\n"
            b"    linux /vmlinuz root=/dev/sda2 ro quiet lockdown=integrity module.sig_enforce=1\n"
            b"    initrd /initrd.img\n}\n")
GRUB_CFG_OLD = GRUB_CFG.replace(b"release 4", b"release 3")
GRUB_CFG_REPLAYED = GRUB_CFG.replace(b"set timeout=5", b"set timeout=6")


def read_target(name):
    with open(os.path.join(cfgmod.TARGETS_DIR, name), "rb") as fh:
        return fh.read()


def structured(label, size, seed, entropy="low"):
    """Deterministic pseudo-binary content. 'low' repeats short patterns (like padded
    firmware); 'mid' mixes patterns with random-looking words (like code)."""
    rng = random.Random(f"{label}:{seed}")
    head = (f"SBC::{label}::".encode() + b"\x00" * 16)[:32]
    out = bytearray(head)
    patterns = [bytes(rng.randrange(256) for _ in range(16)) for _ in range(6)]
    while len(out) < size:
        if entropy == "mid" and rng.random() < 0.45:
            out += bytes(rng.randrange(256) for _ in range(rng.choice((8, 16, 24))))
        else:
            out += rng.choice(patterns) * rng.choice((1, 2, 4, 8))
    return bytes(out[:size])


def make_kernel(seed, version=4):
    payload = structured("vmlinuz-6.8.4-secure", 16384 - 16, seed, "mid")
    return KERNEL_MAGIC + struct.pack("<II", version, len(payload)) + payload


def parse_kernel_header(blob):
    """Returns (magic_ok, version, declared_size, actual_payload_size)."""
    if len(blob) < 16:
        return False, 0, 0, 0
    ver, size = struct.unpack("<II", blob[8:16])
    return blob[:8] == KERNEL_MAGIC, ver, size, len(blob) - 16


def make_rootfs_blocks(seed):
    return [(f"/{d}/".encode() + structured(f"rootfs-{d}", ROOTFS_BLOCK, seed, "mid"))[:ROOTFS_BLOCK]
            for d in ROOTFS_DIRS]


def make_syscall_table(seed):
    rng = random.Random(f"ksyms:{seed}")
    base = 0xFFFFFFFF81000000
    return b"".join(struct.pack("<Q", base + i * 0x40 + rng.randrange(0, 0x20)) for i in range(128))


@dataclass
class BuildResult:
    image: DiskImage
    keystore: KeyStore
    trust: TrustStore
    config: dict
    archive: dict = field(default_factory=dict)   # attacker's captured old signed material
    flags: set = field(default_factory=set)        # behavioural attack flags
    rootfs_blocks: list = field(default_factory=list)


def _sign(ks, key_name, name, content, nonce, version, algo, use_native):
    """Returns (signature record for the Python verifier, MAC record for the assembly verifier)."""
    msg = signing.signed_message(name, hashing.digest(content, algo, use_native), nonce, version)
    sig = signing.pack_record(key_name, nonce, version, ks.keys[key_name].sign(msg))
    mac = macrec.make_record(ks.mac_keys[key_name], key_name, name, content, nonce, version, use_native)
    return sig, mac


def build_clean(cfg=None, keystore=None):
    """Create a clean disk plus everything needed to verify it."""
    cfg = cfg or cfgmod.new_config()
    seed, algo, nat = cfg["seed"], cfg["hash_algo"], cfg["use_native"]
    ks = keystore if keystore is not None and keystore.algo == cfg["sig_algo"] else KeyStore(cfg["sig_algo"])
    rng = random.Random(f"nonce:{seed}")
    nonce = lambda: bytes(rng.randrange(256) for _ in range(8))  # noqa: E731

    s1, s2 = read_target("stage1.bin"), read_target("stage2.bin")
    img = DiskImage(s1, s2)

    kernel = make_kernel(seed)
    blocks = make_rootfs_blocks(seed)
    files = {
        "firmware.bin": structured("bios_firmware_v2.8_oem", 8192, seed, "low"),
        "microcode.bin": structured("cpu_microcode", 2048, seed, "mid"),
        "acpi.aml": structured("acpi_tables_OEM", 2048, seed, "low"),
        "shim.efi": structured("shimx64.efi_signed", 6144, seed, "mid"),
        "grub.efi": structured("grub2_binary_v4", 12288, seed, "mid"),
        "grub.cfg": GRUB_CFG,
        "grubenv": (b"# GRUB Environment Block\nsaved_entry=secure\nboot_success=1\n" + b"#" * 1024)[:1024],
        "vmlinuz": kernel,
        "initrd.img": structured("initrd.img-6.8.4", 8192, seed, "mid"),
        "modules/aesni.ko": structured("module_aesni", 2048, seed, "mid"),
        "modules/dm_verity.ko": structured("module_dm_verity", 2048, seed, "mid"),
        "ksyms.bin": make_syscall_table(seed),
        "rootfs.img": b"".join(blocks),
    }
    for k, v in files.items():
        img.write(k, v)

    signers = {"firmware.bin": "firmware_key", "shim.efi": "firmware_key", "grub.efi": "bootloader",
               "grub.cfg": "config_key", "grubenv": "config_key", "vmlinuz": "kernel",
               "initrd.img": "initrd_key", "modules/aesni.ko": "kernel", "modules/dm_verity.ko": "kernel"}
    for fname, key in signers.items():
        ver = CURRENT_VERSION if fname == "grub.cfg" else 1
        sig, mac = _sign(ks, key, fname, files[fname], nonce(), ver, algo, nat)
        img.write(fname + ".sig", sig)
        img.write(fname + ".mac", mac)

    trust = ks.export_trust(cfg["dbx_enabled"])
    trust.version_counter = CURRENT_VERSION
    for fname in ("stage1.bin", "stage2.bin", "microcode.bin", "acpi.aml", "vmlinuz", "ksyms.bin"):
        trust.golden[fname] = hashing.hexdigest(img.read(fname), algo, nat)
    trust.merkle_root = merkle.merkle_root(blocks, algo, nat)

    entries = [(n, hashing.digest(img.read(n), "SHA-256", nat)) for n in MEASURED]
    img.write("tpm.eventlog", tpm.encode_eventlog(entries))
    trust.sealed_pcr = tpm.final_pcr([d for _, d in entries], nat)

    # Material an attacker could have captured earlier (not on the disk, not trusted).
    replay_nonce, old_nonce = nonce(), nonce()
    trust.superseded_nonces.add(replay_nonce)
    archive = {
        "cfg_replayed": (GRUB_CFG_REPLAYED,
                         *_sign(ks, "config_key", "grub.cfg", GRUB_CFG_REPLAYED, replay_nonce, CURRENT_VERSION, algo, nat)),
        "cfg_old_release": (GRUB_CFG_OLD,
                            *_sign(ks, "config_key", "grub.cfg", GRUB_CFG_OLD, old_nonce, CURRENT_VERSION - 1, algo, nat)),
    }
    return BuildResult(image=img, keystore=ks, trust=trust, config=cfg, archive=archive, rootfs_blocks=blocks)
