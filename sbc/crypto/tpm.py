"""TPM-style PCR measurement chain (always SHA-256, as in a SHA-256 PCR bank)."""
from .native import NATIVE

ZERO_PCR = b"\x00" * 32


def pcr_chain(measurements, use_native=True):
    """Successive PCR values for a list of 32-byte measurements (initial value excluded)."""
    pcr, out = ZERO_PCR, []
    for m in measurements:
        pcr = NATIVE.pcr_extend(pcr, m, use_native)
        out.append(pcr)
    return out


def final_pcr(measurements, use_native=True):
    chain = pcr_chain(measurements, use_native)
    return chain[-1] if chain else ZERO_PCR


def encode_eventlog(entries):
    """entries: list of (name, 32-byte digest) -> bytes (one 'name hex' line each)."""
    return "".join(f"{n} {d.hex()}\n" for n, d in entries).encode()


def decode_eventlog(data):
    entries = []
    for line in data.decode("ascii", "replace").splitlines():
        parts = line.split()
        if len(parts) != 2:
            raise ValueError("malformed event log line")
        entries.append((parts[0], bytes.fromhex(parts[1])))
    return entries
