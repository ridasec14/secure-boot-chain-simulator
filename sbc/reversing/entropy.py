"""Shannon entropy tools: encrypted or packed implants stand out as high-entropy blocks."""
import math
from collections import Counter


def shannon(data):
    """Entropy in bits per byte (0..8)."""
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def profile(data, window=512, step=256):
    """List of (offset, entropy) over a sliding window."""
    if window <= 0 or step <= 0:
        raise ValueError("window and step must be positive")
    out = []
    for off in range(0, max(len(data) - window, 0) + 1, step):
        out.append((off, shannon(data[off:off + window])))
    return out


def high_entropy_regions(data, window=512, step=256, threshold=7.4):
    """Merge consecutive windows above `threshold` into (start, end, peak) tuples."""
    regions, cur = [], None
    for off, e in profile(data, window, step):
        if e >= threshold:
            if cur and off <= cur[1]:
                cur[1], cur[2] = off + window, max(cur[2], e)
            else:
                if cur:
                    regions.append(tuple(cur))
                cur = [off, off + window, e]
    if cur:
        regions.append(tuple(cur))
    return regions
