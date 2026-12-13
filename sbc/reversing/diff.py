"""Binary diff between two byte strings or two disk images."""
from dataclasses import dataclass


@dataclass
class Region:
    offset: int
    length: int
    before: bytes
    after: bytes


def diff_bytes(a, b, merge_gap=8):
    """Regions where `a` and `b` differ (compared up to the shorter length; a length
    difference is reported as one extra region at the end)."""
    n = min(len(a), len(b))
    regions, i = [], 0
    while i < n:
        if a[i] != b[i]:
            start, last = i, i
            j = i + 1
            while j < n and j - last <= merge_gap:
                if a[j] != b[j]:
                    last = j
                j += 1
            end = last + 1
            regions.append(Region(start, end - start, a[start:end], b[start:end]))
            i = end
        else:
            i += 1
    if len(a) != len(b):
        regions.append(Region(n, abs(len(a) - len(b)), a[n:], b[n:]))
    return regions


def diff_images(img_a, img_b):
    """dict name -> ('added'|'removed'|'changed', [Region]) for every differing file."""
    out = {}
    names = list(img_a.files) + [n for n in img_b.files if n not in img_a.files]
    for n in names:
        a, b = img_a.read(n), img_b.read(n)
        if a is None:
            out[n] = ("added", [])
        elif b is None:
            out[n] = ("removed", [])
        elif a != b:
            out[n] = ("changed", diff_bytes(a, b))
    return out
