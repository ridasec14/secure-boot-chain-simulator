"""Build the native assembly backend:  python native/build.py

Needs GCC (on Windows: MinGW-w64 gcc, for example from MSYS2 or winlibs).
The result is written to native/build/ and is found automatically by the app.
"""
import os
import platform
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT_DIR = os.path.join(HERE, "build")


def lib_name():
    return "sbc_native.dll" if os.name == "nt" else "sbc_native.so"


def build(verbose=True):
    cc = shutil.which("gcc") or shutil.which("cc") or shutil.which("clang")
    if not cc:
        raise RuntimeError("no C compiler found (install MinGW-w64 gcc on Windows, gcc on Linux)")
    if platform.machine().lower() not in ("amd64", "x86_64"):
        raise RuntimeError("the assembly backend targets x86-64 only")
    os.makedirs(OUT_DIR, exist_ok=True)
    out = os.path.join(OUT_DIR, lib_name())
    srcs = [os.path.join(HERE, "asm", n) for n in ("sbc_asm.S", "sbc_crypto.S", "sbc_verify.S")]
    cmd = [cc, "-O2", "-shared", "-o", out] + srcs
    if os.name != "nt":
        cmd[1:1] = ["-fPIC", "-Wl,-z,noexecstack"]
    else:
        cmd += ["-Wl,--export-all-symbols"]
    if verbose:
        print(" ".join(cmd))
    subprocess.run(cmd, check=True)
    return out


def build_standalone(verbose=True):
    """Linux only: the pure-assembly command line verifier (no libc, raw system calls)."""
    if not sys.platform.startswith("linux"):
        raise RuntimeError("the standalone verifier uses Linux system calls")
    cc = shutil.which("gcc") or shutil.which("cc")
    if not cc:
        raise RuntimeError("no C compiler (needed only as the assembler driver)")
    os.makedirs(OUT_DIR, exist_ok=True)
    out = os.path.join(OUT_DIR, "sbc_verify")
    srcs = [os.path.join(HERE, "asm", n) for n in ("sbc_main.S", "sbc_asm.S", "sbc_crypto.S", "sbc_verify.S")]
    cmd = [cc, "-nostdlib", "-static", "-Wl,-z,noexecstack", "-o", out] + srcs
    if verbose:
        print(" ".join(cmd))
    subprocess.run(cmd, check=True)
    return out


if __name__ == "__main__":
    try:
        print("built:", build())
        if sys.platform.startswith("linux"):
            print("built:", build_standalone())
    except Exception as exc:  # noqa: BLE001
        print("BUILD FAILED:", exc)
        sys.exit(1)
