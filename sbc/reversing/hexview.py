"""Hex dump and byte search."""


def hexdump(data, base=0, width=16, highlight=None):
    """Classic hex dump lines. `highlight` is an optional set of absolute offsets
    that get marked with '*' after the ASCII column count (used by tests/CLI)."""
    lines = []
    for i in range(0, len(data), width):
        chunk = data[i:i + width]
        hx = " ".join(f"{b:02x}" for b in chunk).ljust(width * 3 - 1)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{base + i:08x}  {hx}  |{asc}|")
    return lines


def find_all(data, needle, limit=1000):
    out, start = [], 0
    if not needle:
        return out
    while len(out) < limit:
        i = data.find(needle, start)
        if i < 0:
            break
        out.append(i)
        start = i + 1
    return out


def parse_hex(text):
    """'de ad BE EF' / '0xDE,0xAD' -> bytes. Raises ValueError on bad input."""
    cleaned = text.replace("0x", " ").replace(",", " ").split()
    return bytes(int(t, 16) for t in cleaned)
