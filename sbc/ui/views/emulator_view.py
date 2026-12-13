"""Emulator: single-step the lab boot sector in a 16-bit real-mode CPU with BIOS services."""
from PySide6.QtWidgets import (QComboBox, QHBoxLayout, QLabel, QLineEdit, QPushButton, QSplitter, QVBoxLayout, QWidget)
from PySide6.QtCore import Qt

from ...reversing import disasm, emu16, hexview, labs
from .. import theme
from .common import make_table, set_cell, text_box, title_label

PRESETS = [
    ("Clean boot (stage1 + stage2)", "clean"),
    ("Tampered stage2, original stage1 (checksum should fail)", "tampered"),
    ("Tampered stage2, stage1 patched (jne -> NOP NOP)", "bypass"),
]


def build_cpu(preset):
    s1, s2 = labs.stage1_bytes(), labs.builder.read_target("stage2.bin")
    if preset == "tampered":
        s2 = labs.malicious_stage2()
    elif preset == "bypass":
        s2 = labs.malicious_stage2()
        patched = bytearray(s1)
        patched[labs.CHECK_OFFSET:labs.CHECK_OFFSET + 2] = b"\x90\x90"
        s1 = bytes(patched)
    return emu16.CPU16(s1 + s2)


class EmulatorView(QWidget):
    def __init__(self, ctrl, parent=None):
        super().__init__(parent)
        self.ctrl = ctrl
        self.cpu = build_cpu("clean")
        root = QVBoxLayout(self)
        root.addWidget(title_label("Emulator & Debugger"))
        note = QLabel("A 16-bit x86 emulator with BIOS int 10h (text) and int 13h (disk). It runs the same stage1/stage2 "
                      "sectors you analyse in the Reverse Lab.")
        note.setObjectName("muted")
        note.setWordWrap(True)
        root.addWidget(note)

        row = QHBoxLayout()
        self.preset = QComboBox()
        for text, key in PRESETS:
            self.preset.addItem(text, key)
        self.preset.currentIndexChanged.connect(self.reset)
        row.addWidget(self.preset, 1)
        for text, slot in (("Reset", self.reset), ("Step", lambda: self.step(1)), ("Step x10", lambda: self.step(10)),
                           ("Run", self.run)):
            b = QPushButton(text)
            if text == "Run":
                b.setObjectName("primary")
            b.clicked.connect(lambda _c=False, f=slot: f())
            row.addWidget(b)
        root.addLayout(row)

        bp = QHBoxLayout()
        bp.addWidget(QLabel("Breakpoint (hex address):"))
        self.bp_edit = QLineEdit("0x7c31")
        bp.addWidget(self.bp_edit)
        add = QPushButton("Add")
        add.clicked.connect(self.add_breakpoint)
        bp.addWidget(add)
        clr = QPushButton("Clear all")
        clr.clicked.connect(self.clear_breakpoints)
        bp.addWidget(clr)
        self.bp_label = QLabel("none")
        self.bp_label.setObjectName("muted")
        bp.addWidget(self.bp_label, 1)
        root.addLayout(bp)

        self.status = QLabel("")
        root.addWidget(self.status)

        split = QSplitter(Qt.Orientation.Horizontal)
        left = QSplitter(Qt.Orientation.Vertical)
        self.regs = make_table(["Register", "Hex", "Decimal"], stretch_col=2)
        left.addWidget(self.regs)
        self.flags = QLabel("")
        left.addWidget(self.flags)
        split.addWidget(left)
        mid = QSplitter(Qt.Orientation.Vertical)
        self.code = text_box()
        mid.addWidget(self.code)
        memrow = QWidget()
        ml = QVBoxLayout(memrow)
        top = QHBoxLayout()
        top.addWidget(QLabel("Memory at (hex):"))
        self.mem_edit = QLineEdit("0x7e00")
        self.mem_edit.returnPressed.connect(self.refresh)
        top.addWidget(self.mem_edit)
        ml.addLayout(top)
        self.mem = text_box()
        ml.addWidget(self.mem)
        mid.addWidget(memrow)
        split.addWidget(mid)
        right = QSplitter(Qt.Orientation.Vertical)
        right.addWidget(title_label("BIOS output", "muted"))
        self.out = text_box()
        right.addWidget(self.out)
        right.addWidget(title_label("Executed instructions", "muted"))
        self.log = text_box()
        right.addWidget(self.log)
        split.addWidget(right)
        split.setSizes([260, 520, 420])
        root.addWidget(split, 1)
        self.refresh()

    # ---- actions ----------------------------------------------------------------
    def reset(self, *_):
        bps = set(self.cpu.breakpoints)
        self.cpu = build_cpu(self.preset.currentData() or "clean")
        self.cpu.breakpoints = bps
        self.log.clear()
        self.refresh()

    def _log_step(self, info):
        if info is not None:
            self.log.appendPlainText(f"{info.address:05x}  {info.text}")

    def step(self, n=1):
        for _ in range(n):
            if self.cpu.halted:
                break
            self._log_step(self.cpu.step())
        self.refresh()

    def run(self):
        """Run until hlt, a breakpoint or a fault. Only the last 2000 instructions are kept in the log."""
        lines, first = [], True
        while not self.cpu.halted and self.cpu.steps < 200000:
            if not first and self.cpu.pc in self.cpu.breakpoints:
                self.cpu.reason = "breakpoint"
                break
            first = False
            info = self.cpu.step()
            if info is not None:
                lines.append(f"{info.address:05x}  {info.text}")
        else:
            if not self.cpu.halted:
                self.cpu.halted, self.cpu.reason = True, "step limit"
        if lines:
            self.log.appendPlainText("\n".join(lines[-2000:]))
        self.refresh()

    def add_breakpoint(self):
        try:
            self.cpu.breakpoints.add(int(self.bp_edit.text().strip(), 16))
        except ValueError:
            self.status.setText("Enter a hex address such as 0x7c31")
            return
        self.refresh()

    def clear_breakpoints(self):
        self.cpu.breakpoints.clear()
        self.refresh()

    # ---- display ----------------------------------------------------------------
    def refresh(self):
        c = self.cpu
        snap = c.snapshot()
        names = [n for n in list(emu16.REG16) + emu16.SEGS] + ["ip"]
        self.regs.setRowCount(len(names))
        for i, n in enumerate(names):
            set_cell(self.regs, i, 0, n)
            set_cell(self.regs, i, 1, f"0x{snap[n]:04x}")
            set_cell(self.regs, i, 2, snap[n])
        self.flags.setText("flags: " + (snap["flags"] or "-"))
        state = f"HALTED ({c.reason})" if c.halted else "ready"
        self.status.setText(f"{state}    steps: {c.steps}    CS:IP = {snap['cs']:04x}:{snap['ip']:04x}")
        self.status.setStyleSheet(f"color: {theme.status_color('fail' if c.reason.startswith('fault') else 'pass' if c.halted else 'run')}; font-weight: 600;")
        lin = c.pc
        lines = []
        for k, ins in enumerate(disasm.disassemble(bytes(c.mem[lin:lin + 48]), c.ip, 0, 48, prefer_capstone=False)[:12]):
            addr = (lin + (ins.address - c.ip)) & 0xFFFFF
            mark = "=>" if k == 0 else "  "
            bp = "*" if addr in c.breakpoints else " "
            lines.append(f"{mark}{bp} {addr:05x}  {ins.raw.hex(' '):<14} {ins.text}")
        self.code.setPlainText("\n".join(lines))
        try:
            base = int(self.mem_edit.text().strip(), 16) & 0xFFFFF
        except ValueError:
            base = 0x7E00
        self.mem.setPlainText("\n".join(hexview.hexdump(bytes(c.mem[base:base + 128]), base=base)))
        self.out.setPlainText(c.out.decode("latin-1"))
        self.bp_label.setText(", ".join(f"0x{b:x}" for b in sorted(c.breakpoints)) or "none")
