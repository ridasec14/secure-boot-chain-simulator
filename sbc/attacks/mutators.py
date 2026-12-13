"""Each attack changes the virtual disk / trust store. `ctx` is a BuildResult.

Phase "disk" attacks are applied before the boot starts; phase "runtime" attacks
(rootkit) are applied when the simulation reaches the runtime stage.
"""
import os
import random

from ..crypto import hashing, macrec, signing
from ..disk.builder import structured


def _implant_bytes(n, seed):
    """High-entropy block, as an encrypted implant would look."""
    return os.urandom(n) if seed is None else random.Random(seed).randbytes(n)


def _bootloader_replace(ctx):
    ctx.image.write("grub.efi", structured("grub2_MALICIOUS", len(ctx.image.read("grub.efi")), 99, "mid"))


def _config_tamper(ctx):
    cfg = ctx.image.read("grub.cfg")
    cfg = cfg.replace(b"module.sig_enforce=1", b"module.sig_enforce=0 init=/bin/sh")
    ctx.image.write("grub.cfg", cfg)


def _kernel_replace(ctx):
    ctx.image.write("vmlinuz", structured("vmlinuz-BACKDOORED", 16384, 99, "mid"))


def _kernel_tamper(ctx):
    k = ctx.image.read("vmlinuz")
    for off in (2000, 2001, 2002, 9000):
        ctx.image.patch("vmlinuz", off, bytes([k[off] ^ 0xFF]))


def _sig_remove(ctx):
    ctx.image.remove("vmlinuz.sig")
    ctx.image.remove("vmlinuz.mac")


def _fs_tamper(ctx):
    ctx.image.patch("rootfs.img", 1024 + 100, b"/etc/passwd: backdoor::0:0::/root:/bin/sh\n")
    ctx.image.patch("rootfs.img", 5 * 1024 + 50, b"MODIFIED")


def _rollback(ctx):
    cfg, rec, mac = ctx.archive["cfg_old_release"]
    ctx.image.write("grub.cfg", cfg)
    ctx.image.write("grub.cfg.sig", rec)
    ctx.image.write("grub.cfg.mac", mac)


def _key_remove(ctx):
    ctx.trust.db.pop("bootloader", None)
    ctx.trust.mac_keys.pop("bootloader", None)


def _rootkit(ctx):
    tbl = bytearray(ctx.image.read("ksyms.bin"))
    tbl[59 * 8:59 * 8 + 8] = (0xFFFFFFFFC0DEAD00).to_bytes(8, "little")  # hook syscall 59
    ctx.image.write("ksyms.bin", bytes(tbl))


def _module_inject(ctx):
    ctx.image.write("modules/evil.ko", structured("module_evil_keylogger", 2048, 99, "mid"))


def _replay(ctx):
    cfg, rec, mac = ctx.archive["cfg_replayed"]
    ctx.image.write("grub.cfg", cfg)
    ctx.image.write("grub.cfg.sig", rec)
    ctx.image.write("grub.cfg.mac", mac)


def _supply_chain(ctx):
    ctx.image.patch("microcode.bin", 512, b"\xE8\x00\x00\x00\x00\x58\xFF\xE0BACKDOOR")


def _bios_implant(ctx):
    ctx.image.patch("firmware.bin", 4096, _implant_bytes(512, 4242))


def _tpm_bypass(ctx):
    lines = ctx.image.read("tpm.eventlog").decode().splitlines()
    name = lines[0].split()[0]
    lines[0] = f"{name} " + "ab" * 32
    ctx.image.write("tpm.eventlog", ("\n".join(lines) + "\n").encode())


def _shim_tamper(ctx):
    ctx.image.patch("shim.efi", 3000, b"\x90\x90\x90\x90\xEB\xFE")


def _grub_env(ctx):
    env = ctx.image.read("grubenv").replace(b"saved_entry=secure", b"saved_entry=attacker_shell")
    ctx.image.write("grubenv", env)


def _initrd_tamper(ctx):
    ctx.image.patch("initrd.img", 4000, b"#!/bin/sh\nnc -l 4444 -e /bin/sh &\n")


def _acpi_tamper(ctx):
    ctx.image.patch("acpi.aml", 300, b"Method(_INI){ MALICIOUS_AML }")


def _key_compromise(ctx):
    """Malicious Shim, validly signed with the leaked legacy key."""
    cfg = ctx.config
    mal = structured("shimx64.efi_MALICIOUS", len(ctx.image.read("shim.efi")), 99, "mid")
    nonce = b"LEAKED01"
    msg = signing.signed_message("shim.efi", hashing.digest(mal, cfg["hash_algo"], cfg["use_native"]), nonce, 1)
    sig = ctx.keystore.keys["firmware_key_old"].sign(msg)
    ctx.image.write("shim.efi", mal)
    ctx.image.write("shim.efi.sig", signing.pack_record("firmware_key_old", nonce, 1, sig))
    ctx.image.write("shim.efi.mac", macrec.make_record(ctx.keystore.mac_keys["firmware_key_old"], "firmware_key_old",
                                                       "shim.efi", mal, nonce, 1, cfg["use_native"]))


def _flag(name):
    def f(ctx):
        ctx.flags.add(name)
    return f


MUTATORS = {
    "none": ("disk", lambda ctx: None),
    "bootloader_replace": ("disk", _bootloader_replace),
    "config_tamper": ("disk", _config_tamper),
    "kernel_replace": ("disk", _kernel_replace),
    "kernel_tamper": ("disk", _kernel_tamper),
    "sig_remove": ("disk", _sig_remove),
    "fs_tamper": ("disk", _fs_tamper),
    "rollback": ("disk", _rollback),
    "key_remove": ("disk", _key_remove),
    "rootkit": ("runtime", _rootkit),
    "module_inject": ("disk", _module_inject),
    "replay": ("disk", _replay),
    "timing": ("disk", _flag("timing")),
    "cold_boot": ("disk", _flag("cold_boot")),
    "supply_chain": ("disk", _supply_chain),
    "bios_implant": ("disk", _bios_implant),
    "tpm_bypass": ("disk", _tpm_bypass),
    "shim_tamper": ("disk", _shim_tamper),
    "grub_env_attack": ("disk", _grub_env),
    "initrd_tamper": ("disk", _initrd_tamper),
    "dma_attack": ("disk", _flag("dma")),
    "key_compromise": ("disk", _key_compromise),
    "acpi_tamper": ("disk", _acpi_tamper),
}


def apply(attack_id, ctx, phase="disk"):
    """Apply the attack if it belongs to `phase`. Returns True when something was applied."""
    if attack_id not in MUTATORS:
        raise KeyError(f"unknown attack: {attack_id}")
    mphase, fn = MUTATORS[attack_id]
    if mphase != phase:
        return False
    fn(ctx)
    return True
