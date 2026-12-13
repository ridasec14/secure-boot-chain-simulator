"""Virtual boot disk image (boot.img).

Layout:
    0x000  stage1.bin  (512 bytes, real-mode boot sector, ends with 55 AA)
    0x200  stage2.bin  (512 bytes)
    0x400  header: "SBIMG1\\0\\0", u32 entry count, u32 data offset
    0x410  directory: entries of 64 bytes (name[32], u32 offset, u32 size, 24 reserved)
    ...    file data, 16-byte aligned
The two boot stages are real x86 real-mode code and are listed in the directory too.
"""
import struct

MAGIC = b"SBIMG1\x00\x00"
HDR_OFF = 0x400
ENTRY_FMT = "<32sII24x"
ENTRY_SIZE = struct.calcsize(ENTRY_FMT)
SECTOR = 512


class ImageError(ValueError):
    pass


class DiskImage:
    def __init__(self, stage1, stage2, files=None):
        if len(stage1) != SECTOR or len(stage2) != SECTOR:
            raise ImageError("stage1 and stage2 must be exactly 512 bytes")
        self.files = {"stage1.bin": bytes(stage1), "stage2.bin": bytes(stage2)}
        for k, v in (files or {}).items():
            self.files[k] = bytes(v)

    # ---- file operations ------------------------------------------------
    def read(self, name):
        return self.files.get(name)

    def write(self, name, data):
        if name in ("stage1.bin", "stage2.bin") and len(data) != SECTOR:
            raise ImageError("boot stages must stay 512 bytes")
        self.files[name] = bytes(data)

    def remove(self, name):
        self.files.pop(name, None)

    def patch(self, name, offset, new_bytes):
        data = bytearray(self.files[name])
        if offset < 0 or offset + len(new_bytes) > len(data):
            raise ImageError("patch outside file")
        data[offset:offset + len(new_bytes)] = new_bytes
        self.files[name] = bytes(data)

    def names(self):
        return list(self.files)

    def copy(self):
        img = DiskImage(self.files["stage1.bin"], self.files["stage2.bin"])
        img.files = dict(self.files)
        return img

    # ---- (de)serialisation ----------------------------------------------
    def to_bytes(self):
        others = [(n, d) for n, d in self.files.items() if n not in ("stage1.bin", "stage2.bin")]
        count = len(others) + 2
        data_off = HDR_OFF + 16 + count * ENTRY_SIZE
        data_off = (data_off + 15) & ~15
        entries = [("stage1.bin", 0, SECTOR), ("stage2.bin", SECTOR, SECTOR)]
        blob = bytearray()
        for name, d in others:
            if len(name.encode()) > 32:
                raise ImageError(f"name too long: {name}")
            off = data_off + len(blob)
            entries.append((name, off, len(d)))
            blob += d
            blob += b"\x00" * ((-len(blob)) % 16)
        out = bytearray(self.files["stage1.bin"] + self.files["stage2.bin"])
        out += MAGIC + struct.pack("<II", count, data_off)
        for name, off, size in entries:
            out += struct.pack(ENTRY_FMT, name.encode(), off, size)
        out += b"\x00" * (data_off - len(out))
        out += blob
        return bytes(out)

    @classmethod
    def from_bytes(cls, raw):
        raw = bytes(raw)
        if len(raw) < HDR_OFF + 16 or raw[HDR_OFF:HDR_OFF + 8] != MAGIC:
            raise ImageError("not a SBIMG1 image")
        count, data_off = struct.unpack("<II", raw[HDR_OFF + 8:HDR_OFF + 16])
        if count > 4096 or data_off > len(raw):
            raise ImageError("corrupt header")
        img = cls(raw[:SECTOR], raw[SECTOR:2 * SECTOR])
        pos = HDR_OFF + 16
        for _ in range(count):
            name_b, off, size = struct.unpack(ENTRY_FMT, raw[pos:pos + ENTRY_SIZE])
            pos += ENTRY_SIZE
            name = name_b.rstrip(b"\x00").decode("ascii", "replace")
            if off + size > len(raw):
                raise ImageError(f"entry {name} outside image")
            if name not in ("stage1.bin", "stage2.bin"):
                img.files[name] = raw[off:off + size]
        return img

    def directory(self):
        """List of (name, absolute offset, size) as laid out in to_bytes()."""
        raw = self.to_bytes()
        count, _ = struct.unpack("<II", raw[HDR_OFF + 8:HDR_OFF + 16])
        pos, out = HDR_OFF + 16, []
        for _ in range(count):
            n, off, size = struct.unpack(ENTRY_FMT, raw[pos:pos + ENTRY_SIZE])
            out.append((n.rstrip(b"\x00").decode(), off, size))
            pos += ENTRY_SIZE
        return out
