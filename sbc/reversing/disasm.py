"""Small 16-bit x86 disassembler (enough for the lab boot sectors).

If the optional `capstone` package is installed it is used instead. Bytes the
built-in decoder does not understand are shown as `db 0xNN`.
"""
from dataclasses import dataclass

R16 = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"]
R8 = ["al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"]
SREG = ["es", "cs", "ss", "ds", "fs", "gs"]
CC = ["jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja", "js", "jns", "jp", "jnp", "jl", "jge", "jle", "jg"]
ALU = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"]
EA16 = ["bx+si", "bx+di", "bp+si", "bp+di", "si", "di", "bp", "bx"]
SIMPLE = {0xFA: "cli", 0xFB: "sti", 0xF4: "hlt", 0xC3: "ret", 0x90: "nop", 0xAC: "lodsb",
          0xAA: "stosb", 0xCC: "int3", 0xFC: "cld", 0xF8: "clc", 0xF9: "stc", 0x9C: "pushf", 0x9D: "popf"}


@dataclass
class Insn:
    offset: int      # offset within the data
    address: int     # base + offset
    raw: bytes
    mnemonic: str
    operands: str = ""

    @property
    def text(self):
        return (self.mnemonic + " " + self.operands).strip()


def _hex(v):
    return f"0x{v:x}"


def _s8(b):
    return b - 256 if b >= 128 else b


def _modrm(data, i, word):
    """Decode modrm at data[i]. Returns (reg_field, rm_text, length) or None."""
    if i >= len(data):
        return None
    m = data[i]
    mod, reg, rm = m >> 6, (m >> 3) & 7, m & 7
    size = "word" if word else "byte"
    if mod == 3:
        return reg, (R16 if word else R8)[rm], 1
    if mod == 0 and rm == 6:
        if i + 2 >= len(data):
            return None
        return reg, f"{size} ptr [{_hex(data[i + 1] | data[i + 2] << 8)}]", 3
    if mod == 0:
        return reg, f"{size} ptr [{EA16[rm]}]", 1
    if mod == 1:
        if i + 1 >= len(data):
            return None
        d = _s8(data[i + 1])
        return reg, f"{size} ptr [{EA16[rm]}{'+' if d >= 0 else '-'}{_hex(abs(d))}]", 2
    if i + 2 >= len(data):
        return None
    d = data[i + 1] | data[i + 2] << 8
    return reg, f"{size} ptr [{EA16[rm]}+{_hex(d)}]", 3


def _decode(data, i, base):
    op = data[i]

    def mk(n, mn, ops=""):
        return Insn(i, base + i, bytes(data[i:i + n]), mn, ops)

    def db():
        return mk(1, "db", _hex(op))

    if op in SIMPLE:
        return mk(1, SIMPLE[op])
    if op == 0xCD and i + 1 < len(data):
        return mk(2, "int", _hex(data[i + 1]))
    if 0xB0 <= op <= 0xB7 and i + 1 < len(data):
        return mk(2, "mov", f"{R8[op - 0xB0]}, {_hex(data[i + 1])}")
    if 0xB8 <= op <= 0xBF and i + 2 < len(data):
        return mk(3, "mov", f"{R16[op - 0xB8]}, {_hex(data[i + 1] | data[i + 2] << 8)}")
    if 0x70 <= op <= 0x7F and i + 1 < len(data):
        return mk(2, CC[op - 0x70], _hex(base + i + 2 + _s8(data[i + 1])))
    if op in (0xEB, 0xE2) and i + 1 < len(data):
        return mk(2, "jmp" if op == 0xEB else "loop", _hex(base + i + 2 + _s8(data[i + 1])))
    if op in (0xE8, 0xE9) and i + 2 < len(data):
        rel = data[i + 1] | data[i + 2] << 8
        rel = rel - 65536 if rel >= 32768 else rel
        return mk(3, "call" if op == 0xE8 else "jmp", _hex((base + i + 3 + rel) & 0xFFFF))
    if op == 0xEA and i + 4 < len(data):
        off = data[i + 1] | data[i + 2] << 8
        seg = data[i + 3] | data[i + 4] << 8
        return mk(5, "jmp", f"{_hex(seg)}:{_hex(off)}")
    if 0x40 <= op <= 0x47:
        return mk(1, "inc", R16[op - 0x40])
    if 0x48 <= op <= 0x4F:
        return mk(1, "dec", R16[op - 0x48])
    if 0x50 <= op <= 0x57:
        return mk(1, "push", R16[op - 0x50])
    if 0x58 <= op <= 0x5F:
        return mk(1, "pop", R16[op - 0x58])
    if op < 0x40 and (op & 7) <= 5:
        name, form = ALU[op >> 3], op & 7
        if form == 4 and i + 1 < len(data):
            return mk(2, name, f"al, {_hex(data[i + 1])}")
        if form == 5 and i + 2 < len(data):
            return mk(3, name, f"ax, {_hex(data[i + 1] | data[i + 2] << 8)}")
        if form < 4:
            word = bool(form & 1)
            m = _modrm(data, i + 1, word)
            if m:
                reg, rm, ln = m
                r = (R16 if word else R8)[reg]
                return mk(1 + ln, name, f"{r}, {rm}" if form & 2 else f"{rm}, {r}")
        return db()
    if op in (0x84, 0x85, 0x88, 0x89, 0x8A, 0x8B):
        word = bool(op & 1)
        m = _modrm(data, i + 1, word)
        if m:
            reg, rm, ln = m
            r = (R16 if word else R8)[reg]
            name = "test" if op in (0x84, 0x85) else "mov"
            return mk(1 + ln, name, f"{r}, {rm}" if (op & 2 and name == "mov") else f"{rm}, {r}")
        return db()
    if op in (0x8E, 0x8C):
        m = _modrm(data, i + 1, True)
        if m and m[0] < len(SREG):
            reg, rm, ln = m
            return mk(1 + ln, "mov", f"{SREG[reg]}, {rm}" if op == 0x8E else f"{rm}, {SREG[reg]}")
        return db()
    return db()


def disassemble(data, base=0, start=0, end=None, prefer_capstone=True):
    data = bytes(data)
    end = len(data) if end is None else min(end, len(data))
    if prefer_capstone:
        try:  # optional dependency
            import capstone
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_16)
            out = []
            for ins in md.disasm(data[start:end], base + start):
                out.append(Insn(ins.address - base, ins.address, bytes(ins.bytes), ins.mnemonic, ins.op_str))
            if out:
                return out
        except Exception:  # noqa: BLE001 - fall back to the built-in decoder
            pass
    out, i = [], start
    while i < end:
        ins = _decode(data, i, base)
        out.append(ins)
        i += len(ins.raw)
    return out


def format_listing(insns):
    return [f"{i.address:04x}:  {i.raw.hex(' '):<16}  {i.text}" for i in insns]
