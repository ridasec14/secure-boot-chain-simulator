"""A small 16-bit x86 real-mode emulator with BIOS int 10h / int 13h, for dynamic analysis.

It runs the lab boot sectors (stage1/stage2): the instruction subset is the one the
disassembler understands. Unsupported opcodes stop the machine with a fault, they are
never guessed. This makes the reverse engineering lab dynamic without QEMU.
"""
from dataclasses import dataclass, field

from . import disasm

AX, CX, DX, BX, SP, BP, SI, DI = range(8)
ES, CS, SS, DS = range(4)
REG16 = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"]
SEGS = ["es", "cs", "ss", "ds"]
SECTOR = 512
HEADS, SPT = 16, 63


class EmuError(Exception):
    pass


@dataclass
class StepInfo:
    address: int
    raw: bytes
    text: str


@dataclass
class EmuResult:
    output: str
    halted: bool
    reason: str
    steps: int
    regs: dict
    trace: list = field(default_factory=list)


class CPU16:
    def __init__(self, disk=b"", drive=0x80):
        self.mem = bytearray(1 << 20)
        self.r = [0] * 8
        self.s = [0] * 4
        self.ip = 0
        self.zf = self.cf = self.sf = self.of = self.pf = self.if_ = self.df = False
        self.disk = bytes(disk)
        self.drive = drive
        self.out = bytearray()
        self.steps = 0
        self.halted = False
        self.reason = ""
        self.breakpoints = set()
        self.trace = []
        if disk:
            self.load_boot(disk)

    # ---- machine setup -------------------------------------------------------
    def load_boot(self, disk):
        self.disk = bytes(disk)
        self.mem[0x7C00:0x7C00 + SECTOR] = self.disk[:SECTOR]
        self.s = [0, 0, 0, 0]
        self.ip = 0x7C00
        self.r = [0] * 8
        self.r[DX] = self.drive
        self.r[SP] = 0x7C00

    def linear(self, seg, off):
        return ((self.s[seg] << 4) + (off & 0xFFFF)) & 0xFFFFF

    @property
    def pc(self):
        return self.linear(CS, self.ip)

    # ---- memory / registers ----------------------------------------------------
    def rb(self, seg, off):
        return self.mem[self.linear(seg, off)]

    def wb(self, seg, off, v):
        self.mem[self.linear(seg, off)] = v & 0xFF

    def rw(self, seg, off):
        return self.rb(seg, off) | self.rb(seg, off + 1) << 8

    def ww(self, seg, off, v):
        self.wb(seg, off, v)
        self.wb(seg, off + 1, v >> 8)

    def fetch8(self):
        b = self.mem[self.pc]
        self.ip = (self.ip + 1) & 0xFFFF
        return b

    def fetch16(self):
        lo = self.fetch8()
        return lo | self.fetch8() << 8

    def reg8(self, i):
        return (self.r[i] & 0xFF) if i < 4 else (self.r[i - 4] >> 8) & 0xFF

    def set_reg8(self, i, v):
        v &= 0xFF
        if i < 4:
            self.r[i] = (self.r[i] & 0xFF00) | v
        else:
            self.r[i - 4] = (self.r[i - 4] & 0x00FF) | (v << 8)

    def push(self, v):
        self.r[SP] = (self.r[SP] - 2) & 0xFFFF
        self.ww(SS, self.r[SP], v)

    def pop(self):
        v = self.rw(SS, self.r[SP])
        self.r[SP] = (self.r[SP] + 2) & 0xFFFF
        return v

    # ---- modrm --------------------------------------------------------------------
    def modrm(self):
        m = self.fetch8()
        mod, reg, rm = m >> 6, (m >> 3) & 7, m & 7
        if mod == 3:
            return reg, ("reg", rm)
        if mod == 0 and rm == 6:
            return reg, ("mem", DS, self.fetch16())
        base = [self.r[BX] + self.r[SI], self.r[BX] + self.r[DI], self.r[BP] + self.r[SI],
                self.r[BP] + self.r[DI], self.r[SI], self.r[DI], self.r[BP], self.r[BX]][rm]
        seg = SS if rm in (2, 3, 6) else DS
        if mod == 1:
            d = self.fetch8()
            base += d - 256 if d >= 128 else d
        elif mod == 2:
            base += self.fetch16()
        return reg, ("mem", seg, base & 0xFFFF)

    def read_rm(self, loc, word):
        if loc[0] == "reg":
            return self.r[loc[1]] if word else self.reg8(loc[1])
        return self.rw(loc[1], loc[2]) if word else self.rb(loc[1], loc[2])

    def write_rm(self, loc, word, v):
        if loc[0] == "reg":
            if word:
                self.r[loc[1]] = v & 0xFFFF
            else:
                self.set_reg8(loc[1], v)
        elif word:
            self.ww(loc[1], loc[2], v)
        else:
            self.wb(loc[1], loc[2], v)

    # ---- flags / alu ----------------------------------------------------------------
    def _szp(self, res, bits):
        res &= (1 << bits) - 1
        self.zf = res == 0
        self.sf = bool(res >> (bits - 1))
        self.pf = bin(res & 0xFF).count("1") % 2 == 0

    def alu(self, op, a, b, bits):
        mask, msb = (1 << bits) - 1, 1 << (bits - 1)
        if op in (0, 2):
            full = a + b + (int(self.cf) if op == 2 else 0)
            res = full & mask
            self.cf = full > mask
            self.of = bool(((a ^ res) & (b ^ res)) & msb)
        elif op in (3, 5, 7):
            full = a - b - (int(self.cf) if op == 3 else 0)
            res = full & mask
            self.cf = full < 0
            self.of = bool(((a ^ b) & (a ^ res)) & msb)
        else:
            res = {1: a | b, 4: a & b, 6: a ^ b}[op] & mask
            self.cf = self.of = False
        self._szp(res, bits)
        return res

    def cond(self, n):
        c = [self.of, self.cf, self.zf, self.cf or self.zf, self.sf, self.pf,
             self.sf != self.of, self.zf or self.sf != self.of][n >> 1]
        return (not c) if n & 1 else c

    # ---- BIOS ----------------------------------------------------------------------------
    def bios(self, n):
        ah = (self.r[AX] >> 8) & 0xFF
        if n == 0x10:
            if ah == 0x0E:
                self.out.append(self.r[AX] & 0xFF)
            return
        if n == 0x13:
            if ah == 0x00:
                self.cf = False
                self.set_reg8(4, 0)
            elif ah == 0x02:
                count = self.r[AX] & 0xFF
                cyl = self.reg8(5) | ((self.r[CX] & 0xC0) << 2)
                sec = self.r[CX] & 0x3F
                head = self.reg8(6)
                lba = (cyl * HEADS + head) * SPT + sec - 1
                start, end = lba * SECTOR, (lba + count) * SECTOR
                if sec == 0 or end > len(self.disk) or count == 0:
                    self.cf = True
                    self.set_reg8(4, 1)
                else:
                    dst = self.linear(ES, self.r[BX])
                    self.mem[dst:dst + count * SECTOR] = self.disk[start:end]
                    self.cf = False
                    self.set_reg8(4, 0)
            else:
                self.cf = True
                self.set_reg8(4, 1)
            return
        self.trace.append(f"int {n:#x} ignored")

    # ---- execution -----------------------------------------------------------------------
    def peek(self):
        """Disassemble the instruction at CS:IP without executing it."""
        lin = self.pc
        raw = bytes(self.mem[lin:lin + 8])
        ins = disasm._decode(raw, 0, self.ip)
        return StepInfo(lin, ins.raw, ins.text)

    def _fault(self, why):
        self.halted = True
        self.reason = "fault: " + why

    def step(self):
        if self.halted:
            return None
        info = self.peek()
        start_cs, start_ip = self.s[CS], self.ip
        op = self.fetch8()
        self.steps += 1
        try:
            self._exec(op)
        except EmuError as exc:
            self._fault(f"{exc} at {start_cs:04x}:{start_ip:04x}")
        return info

    def _exec(self, op):
        if op == 0xFA:
            self.if_ = False
        elif op == 0xFB:
            self.if_ = True
        elif op == 0xFC:
            self.df = False
        elif op == 0xF8:
            self.cf = False
        elif op == 0xF9:
            self.cf = True
        elif op == 0x90:
            pass
        elif op == 0xF4:
            self.halted, self.reason = True, "hlt"
        elif op == 0xCC:
            self.halted, self.reason = True, "int3"
        elif op == 0xC3:
            self.ip = self.pop()
        elif op == 0xAC:
            self.set_reg8(0, self.rb(DS, self.r[SI]))
            self.r[SI] = (self.r[SI] + 1) & 0xFFFF
        elif op == 0xAA:
            self.wb(ES, self.r[DI], self.r[AX] & 0xFF)
            self.r[DI] = (self.r[DI] + 1) & 0xFFFF
        elif op == 0xCD:
            self.bios(self.fetch8())
        elif 0xB0 <= op <= 0xB7:
            self.set_reg8(op - 0xB0, self.fetch8())
        elif 0xB8 <= op <= 0xBF:
            self.r[op - 0xB8] = self.fetch16()
        elif 0x70 <= op <= 0x7F:
            d = self.fetch8()
            if self.cond(op - 0x70):
                self.ip = (self.ip + (d - 256 if d >= 128 else d)) & 0xFFFF
        elif op == 0xEB:
            d = self.fetch8()
            self.ip = (self.ip + (d - 256 if d >= 128 else d)) & 0xFFFF
        elif op == 0xE2:
            d = self.fetch8()
            self.r[CX] = (self.r[CX] - 1) & 0xFFFF
            if self.r[CX]:
                self.ip = (self.ip + (d - 256 if d >= 128 else d)) & 0xFFFF
        elif op in (0xE8, 0xE9):
            rel = self.fetch16()
            rel = rel - 65536 if rel >= 32768 else rel
            if op == 0xE8:
                self.push(self.ip)
            self.ip = (self.ip + rel) & 0xFFFF
        elif op == 0xEA:
            off, seg = self.fetch16(), self.fetch16()
            self.ip, self.s[CS] = off, seg
        elif 0x40 <= op <= 0x4F:
            i = op & 7
            old = self.r[i]
            res = (old + (1 if op < 0x48 else -1)) & 0xFFFF
            cf = self.cf
            self.alu(0 if op < 0x48 else 5, old, 1, 16)
            self.cf = cf
            self.r[i] = res
        elif 0x50 <= op <= 0x57:
            self.push(self.r[op - 0x50])
        elif 0x58 <= op <= 0x5F:
            self.r[op - 0x58] = self.pop()
        elif op < 0x40 and (op & 7) <= 5:
            name, form = op >> 3, op & 7
            if form == 4:
                res = self.alu(name, self.reg8(0), self.fetch8(), 8)
                if name != 7:
                    self.set_reg8(0, res)
            elif form == 5:
                res = self.alu(name, self.r[AX], self.fetch16(), 16)
                if name != 7:
                    self.r[AX] = res
            else:
                word = bool(form & 1)
                reg, loc = self.modrm()
                rv = self.r[reg] if word else self.reg8(reg)
                mv = self.read_rm(loc, word)
                bits = 16 if word else 8
                if form & 2:
                    res = self.alu(name, rv, mv, bits)
                    if name != 7:
                        if word:
                            self.r[reg] = res
                        else:
                            self.set_reg8(reg, res)
                else:
                    res = self.alu(name, mv, rv, bits)
                    if name != 7:
                        self.write_rm(loc, word, res)
        elif op in (0x84, 0x85):
            word = bool(op & 1)
            reg, loc = self.modrm()
            self.alu(4, self.read_rm(loc, word), self.r[reg] if word else self.reg8(reg), 16 if word else 8)
        elif op in (0x88, 0x89, 0x8A, 0x8B):
            word = bool(op & 1)
            reg, loc = self.modrm()
            if op & 2:
                v = self.read_rm(loc, word)
                if word:
                    self.r[reg] = v
                else:
                    self.set_reg8(reg, v)
            else:
                self.write_rm(loc, word, self.r[reg] if word else self.reg8(reg))
        elif op in (0x8E, 0x8C):
            reg, loc = self.modrm()
            if reg >= 4:
                raise EmuError("segment register not supported")
            if op == 0x8E:
                self.s[(ES, CS, SS, DS)[reg]] = self.read_rm(loc, True)
            else:
                self.write_rm(loc, True, self.s[(ES, CS, SS, DS)[reg]])
        else:
            raise EmuError(f"unsupported opcode {op:#04x}")

    def run(self, max_steps=200000, trace=False):
        """Run until hlt, a fault, a breakpoint or the step limit."""
        first = True
        while not self.halted and self.steps < max_steps:
            if not first and self.pc in self.breakpoints:
                self.reason = "breakpoint"
                break
            first = False
            info = self.step()
            if trace and info is not None:
                self.trace.append(f"{info.address:05x}  {info.text}")
        else:
            if not self.halted:
                self.halted, self.reason = True, "step limit"
        return self.result()

    def snapshot(self):
        d = {n: self.r[i] for i, n in enumerate(REG16)}
        d.update({n: self.s[i] for i, n in enumerate(SEGS)})
        d["ip"] = self.ip
        d["flags"] = " ".join(n for n, v in (("CF", self.cf), ("PF", self.pf), ("ZF", self.zf),
                                              ("SF", self.sf), ("IF", self.if_), ("OF", self.of)) if v)
        return d

    def result(self):
        return EmuResult(self.out.decode("latin-1"), self.halted, self.reason, self.steps, self.snapshot(),
                         list(self.trace))


def boot(raw_image, max_steps=200000, trace=False):
    """Boot a raw disk image (first sector is the boot sector) and run to completion."""
    cpu = CPU16(raw_image)
    return cpu.run(max_steps, trace)
