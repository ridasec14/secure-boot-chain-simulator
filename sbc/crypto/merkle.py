"""dm-verity style Merkle tree with domain separation (0x00 leaf, 0x01 node)."""
from .hashing import digest


def merkle_root(blocks, algo="SHA-256", use_native=True):
    if not blocks:
        return digest(b"empty", algo, use_native)
    level = [digest(b"\x00" + bytes(b), algo, use_native) for b in blocks]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [digest(b"\x01" + level[i] + level[i + 1], algo, use_native)
                 for i in range(0, len(level), 2)]
    return level[0]


def merkle_levels(blocks, algo="SHA-256", use_native=True):
    """All levels of the tree, leaves first (used by the UI)."""
    if not blocks:
        return [[digest(b"empty", algo, use_native)]]
    level = [digest(b"\x00" + bytes(b), algo, use_native) for b in blocks]
    levels = [level]
    while len(level) > 1:
        if len(level) % 2:
            level = level + [level[-1]]
        level = [digest(b"\x01" + level[i] + level[i + 1], algo, use_native)
                 for i in range(0, len(level), 2)]
        levels.append(level)
    return levels
