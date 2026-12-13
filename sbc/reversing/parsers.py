"""Header parsers: boot sector, SBIMG container, PE and ELF."""
import struct

from ..disk.image import DiskImage


def parse_boot_sector(data):
    if len(data) < 512:
        raise ValueError("boot sector must be 512 bytes")
    parts = []
    for i in range(4):
        e = data[446 + 16 * i:462 + 16 * i]
        if any(e):
            parts.append({"boot": e[0] == 0x80, "type": e[4], "lba": struct.unpack("<I", e[8:12])[0],
                          "sectors": struct.unpack("<I", e[12:16])[0]})
    return {"signature_ok": data[510:512] == b"\x55\xaa", "first_bytes": data[:3].hex(" "),
            "partitions": parts, "fletcher16": None}


def parse_sbimg(raw):
    img = DiskImage.from_bytes(raw)
    return {"entries": img.directory(), "size": len(raw)}


def parse_pe(data):
    if data[:2] != b"MZ" or len(data) < 0x40:
        raise ValueError("not a PE file")
    pe = struct.unpack("<I", data[0x3C:0x40])[0]
    if data[pe:pe + 4] != b"PE\x00\x00":
        raise ValueError("missing PE signature")
    machine, nsec, _ts, _sym, _nsym, opt_size, chars = struct.unpack("<HHIIIHH", data[pe + 4:pe + 24])
    sec_off = pe + 24 + opt_size
    sections = []
    for i in range(nsec):
        s = data[sec_off + 40 * i:sec_off + 40 * (i + 1)]
        name = s[:8].rstrip(b"\x00").decode("ascii", "replace")
        vsize, vaddr, rsize, raddr = struct.unpack("<IIII", s[8:24])
        sections.append({"name": name, "vaddr": vaddr, "vsize": vsize, "raw_offset": raddr, "raw_size": rsize})
    entry = struct.unpack("<I", data[pe + 24 + 16:pe + 24 + 20])[0] if opt_size >= 20 else 0
    return {"machine": hex(machine), "sections": sections, "entry_rva": entry, "characteristics": hex(chars)}


def parse_elf(data):
    if data[:4] != b"\x7fELF" or len(data) < 24:
        raise ValueError("not an ELF file")
    bits = {1: 32, 2: 64}.get(data[4])
    endian = "<" if data[5] == 1 else ">"
    etype, machine = struct.unpack(endian + "HH", data[16:20])
    entry = struct.unpack(endian + ("I" if bits == 32 else "Q"), data[24:24 + (4 if bits == 32 else 8)])[0]
    return {"bits": bits, "endian": "little" if endian == "<" else "big", "type": etype,
            "machine": machine, "entry": entry}


def identify(data):
    """Best-effort file type guess."""
    if data[:4] == b"\x7fELF":
        return "ELF"
    if data[:2] == b"MZ":
        return "PE"
    if len(data) >= 0x408 and data[0x400:0x408] == b"SBIMG1\x00\x00":
        return "SBIMG disk image"
    if len(data) == 512 and data[510:] == b"\x55\xaa":
        return "boot sector"
    return "unknown"
