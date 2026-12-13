"""Regenerate stage1.bin / stage2.bin: python native/boot/build_boot.py
Needs GNU binutils (as, ld).  The finished binaries are already shipped in
sbc/reversing/targets/, so this is only needed to change the boot code."""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "..", "sbc", "reversing", "targets")


def asm(src, org, out, defs=()):
    obj = out + ".o"
    cmd = ["as", "--32"] + [f"--defsym={d}" for d in defs] + ["-o", obj, os.path.join(HERE, src)]
    subprocess.run(cmd, check=True)
    subprocess.run(["ld", "-m", "elf_i386", f"-Ttext={org}", "--oformat", "binary",
                    "-e", "_start", "-o", out, obj], check=True)
    os.remove(obj)


def main():
    os.makedirs(OUT, exist_ok=True)
    s2 = os.path.join(OUT, "stage2.bin")
    asm("stage2.S", "0x7e00", s2)
    data = open(s2, "rb").read()
    assert len(data) == 512, len(data)
    total = sum(data) & 0xFFFF
    s1 = os.path.join(OUT, "stage1.bin")
    asm("stage1.S", "0x7c00", s1, [f"EXPECTED={total}"])
    d1 = open(s1, "rb").read()
    assert len(d1) == 512 and d1[510:] == b"\x55\xaa", len(d1)
    print("stage1.bin, stage2.bin written; expected checksum =", hex(total))


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # noqa: BLE001
        print("BOOT BUILD FAILED:", exc)
        sys.exit(1)
