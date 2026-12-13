"""Printable string extraction (ASCII and UTF-16LE)."""


def ascii_strings(data, min_len=4):
    out, start = [], None
    for i, b in enumerate(data):
        if 32 <= b < 127:
            if start is None:
                start = i
        else:
            if start is not None and i - start >= min_len:
                out.append((start, data[start:i].decode("ascii")))
            start = None
    if start is not None and len(data) - start >= min_len:
        out.append((start, data[start:].decode("ascii")))
    return out


def utf16_strings(data, min_len=4):
    out, i, n = [], 0, len(data)
    while i + 1 < n:
        j, chars = i, []
        while j + 1 < n and 32 <= data[j] < 127 and data[j + 1] == 0:
            chars.append(chr(data[j]))
            j += 2
        if len(chars) >= min_len:
            out.append((i, "".join(chars)))
            i = j
        else:
            i += 1
    return out
