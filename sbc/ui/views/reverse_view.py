"""Reverse Lab: hex, diff, entropy, strings, disassembly and the five challenges."""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QCheckBox, QComboBox, QFileDialog, QGridLayout, QHBoxLayout, QLabel, QLineEdit,
                               QListWidget, QPlainTextEdit, QPushButton, QSpinBox, QSplitter, QStackedWidget, QTabWidget,
                               QVBoxLayout, QWidget)

from ... import catalog, config as cfgmod
from ...attacks import mutators
from ...crypto.keystore import KeyStore
from ...disk import builder
from ...reversing import detectors, diff, disasm, entropy, hexview, labs, strings_
from .. import theme
from ..widgets.charts import EntropyPlot
from .common import text_box, title_label


def _parse_int(text):
    return int(text.strip(), 0)


class LabState:
    """Images used by the lab. Always built with fast Ed25519 keys."""

    def __init__(self):
        self.keystore = KeyStore("Ed25519")
        self.cfg = cfgmod.new_config()
        self.clean = builder.build_clean(self.cfg, self.keystore)
        self.l4_clean = None
        self.l4_tampered = None
        self.l4_answer = None
        self.oracle = labs.TimingOracle(seed=None)

    def attacked(self, attack_id):
        ctx = builder.build_clean(self.cfg, self.keystore)
        mutators.apply(attack_id, ctx, "disk")
        mutators.apply(attack_id, ctx, "runtime")
        return ctx.image

    def image(self, source):
        if source == "level4" and self.l4_tampered is not None:
            return self.l4_tampered
        return self.clean.image


class ReverseView(QWidget):
    def __init__(self, ctrl, parent=None):
        super().__init__(parent)
        self.ctrl = ctrl
        self.lab = LabState()
        root = QVBoxLayout(self)
        root.addWidget(title_label("Reverse Lab"))
        note = QLabel("All targets are educational images produced by this project. Nothing leaves your computer.")
        note.setObjectName("muted")
        root.addWidget(note)
        src = QHBoxLayout()
        src.addWidget(QLabel("Image:"))
        self.source = QComboBox()
        self.source.addItem("Clean boot.img", "clean")
        self.source.addItem("Level 4 tampered image (generate it in Challenges)", "level4")
        self.source.currentIndexChanged.connect(self._reload_files)
        src.addWidget(self.source, 1)
        root.addLayout(src)
        self.tabs = QTabWidget()
        root.addWidget(self.tabs, 1)
        self._build_hex()
        self._build_diff()
        self._build_entropy()
        self._build_strings()
        self._build_disasm()
        self._build_challenges()
        self._reload_files()

    # ---- helpers ----------------------------------------------------------------
    def _img(self):
        return self.lab.image(self.source.currentData() or "clean")

    def _fill_files(self, combo):
        combo.blockSignals(True)
        combo.clear()
        for n in self._img().names():
            combo.addItem(n, n)
        combo.blockSignals(False)

    def _data(self, combo):
        name = combo.currentData()
        return (self._img().read(name) or b"") if name else b""

    def _reload_files(self):
        for combo in (self.hex_file, self.ent_file, self.str_file):
            self._fill_files(combo)
        self._show_hex()
        self._show_entropy()
        self._show_strings()

    # ---- hex ----------------------------------------------------------------------
    def _build_hex(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        row = QHBoxLayout()
        self.hex_file = QComboBox()
        self.hex_file.currentIndexChanged.connect(self._show_hex)
        row.addWidget(self.hex_file, 1)
        self.hex_find = QLineEdit()
        self.hex_find.setPlaceholderText("search bytes, e.g. 75 05")
        row.addWidget(self.hex_find)
        btn = QPushButton("Find")
        btn.clicked.connect(self._find_hex)
        row.addWidget(btn)
        lay.addLayout(row)
        self.hex_info = QLabel("")
        self.hex_info.setObjectName("muted")
        lay.addWidget(self.hex_info)
        self.hex_view = text_box()
        lay.addWidget(self.hex_view, 1)
        self.tabs.addTab(w, "Hex")

    def _show_hex(self):
        data = self._data(self.hex_file)
        lines = hexview.hexdump(data[:8192])
        if len(data) > 8192:
            lines.append(f"... {len(data) - 8192} more bytes not shown")
        self.hex_view.setPlainText("\n".join(lines))
        self.hex_info.setText(f"{len(data)} bytes")

    def _find_hex(self):
        try:
            needle = hexview.parse_hex(self.hex_find.text())
        except ValueError:
            self.hex_info.setText("Enter hex bytes such as: 75 05")
            return
        hits = hexview.find_all(self._data(self.hex_file), needle)
        self.hex_info.setText("matches at offsets: " + (", ".join(f"0x{h:x}" for h in hits[:30]) or "none"))

    # ---- diff -----------------------------------------------------------------------
    def _build_diff(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        row = QHBoxLayout()
        row.addWidget(QLabel("Compare clean disk with scenario:"))
        self.diff_combo = QComboBox()
        for aid, info in catalog.ATTACKS.items():
            self.diff_combo.addItem(info["title"], aid)
        row.addWidget(self.diff_combo, 1)
        btn = QPushButton("Diff")
        btn.setObjectName("primary")
        btn.clicked.connect(self._run_diff)
        row.addWidget(btn)
        lay.addLayout(row)
        self.diff_out = text_box()
        lay.addWidget(self.diff_out, 1)
        self.tabs.addTab(w, "Diff")

    def _run_diff(self):
        aid = self.diff_combo.currentData() or "none"
        clean, tampered = self.lab.clean.image, self.lab.attacked(aid)
        res = diff.diff_images(clean, tampered)
        lines = [f"Scenario: {catalog.ATTACKS[aid]['title']}", ""]
        if not res:
            lines.append("No differences on disk (behavioural scenario or clean boot).")
        for name, (kind, regions) in res.items():
            lines.append(f"{kind.upper():8s} {name}")
            for r in regions[:6]:
                lines.append(f"    offset 0x{r.offset:x}, {r.length} bytes")
                lines.append("      before: " + r.before[:16].hex(" "))
                lines.append("      after : " + r.after[:16].hex(" "))
        self.diff_out.setPlainText("\n".join(lines))

    # ---- entropy ----------------------------------------------------------------------
    def _build_entropy(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        self.ent_file = QComboBox()
        self.ent_file.currentIndexChanged.connect(self._show_entropy)
        lay.addWidget(self.ent_file)
        self.ent_plot = EntropyPlot()
        lay.addWidget(self.ent_plot, 1)
        self.ent_text = QLabel("")
        self.ent_text.setWordWrap(True)
        lay.addWidget(self.ent_text)
        self.tabs.addTab(w, "Entropy")

    def _show_entropy(self):
        data = self._data(self.ent_file)
        self.ent_plot.set_profile(entropy.profile(data), 7.4, 512)
        regs = entropy.high_entropy_regions(data)
        if regs:
            self.ent_text.setText("High-entropy regions: " + "; ".join(
                f"0x{s:x}-0x{e:x} (peak {p:.2f})" for s, e, p in regs))
        else:
            self.ent_text.setText(f"Overall entropy {entropy.shannon(data):.2f} bits/byte. No suspicious high-entropy region.")

    # ---- strings -------------------------------------------------------------------------
    def _build_strings(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        row = QHBoxLayout()
        self.str_file = QComboBox()
        self.str_file.currentIndexChanged.connect(self._show_strings)
        row.addWidget(self.str_file, 1)
        row.addWidget(QLabel("Minimum length:"))
        self.str_min = QSpinBox()
        self.str_min.setRange(3, 32)
        self.str_min.setValue(4)
        self.str_min.valueChanged.connect(self._show_strings)
        row.addWidget(self.str_min)
        lay.addLayout(row)
        self.str_out = text_box()
        lay.addWidget(self.str_out, 1)
        self.tabs.addTab(w, "Strings")

    def _show_strings(self):
        data, n = self._data(self.str_file), self.str_min.value()
        lines = [f"0x{o:06x}  {s}" for o, s in strings_.ascii_strings(data, n)[:500]]
        lines += [f"0x{o:06x}  (utf-16) {s}" for o, s in strings_.utf16_strings(data, n)[:100]]
        self.str_out.setPlainText("\n".join(lines) or "no strings found")

    # ---- disassembly -----------------------------------------------------------------------
    def _build_disasm(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        row = QHBoxLayout()
        row.addWidget(QLabel("stage1.bin, 16-bit real mode, loaded at 0x7C00"))
        self.dis_all = QCheckBox("include data after the code")
        self.dis_all.stateChanged.connect(self._show_disasm)
        row.addWidget(self.dis_all)
        row.addStretch(1)
        lay.addLayout(row)
        self.dis_out = text_box()
        lay.addWidget(self.dis_out, 1)
        self.tabs.addTab(w, "Disassembly")
        self._show_disasm()

    def _show_disasm(self):
        data = self.lab.clean.image.read("stage1.bin")
        end = 512 if self.dis_all.isChecked() else 0x55
        ins = disasm.disassemble(data, labs.SECTOR_BASE, 0, end)
        lines = disasm.format_listing(ins)
        lines = [ln + ("      <-- integrity check: cmp, then jne" if ln.startswith(f"{labs.SECTOR_BASE + labs.CHECK_OFFSET:04x}:") else "")
                 for ln in lines]
        self.dis_out.setPlainText("\n".join(lines))

    # ---- challenges --------------------------------------------------------------------------
    def _build_challenges(self):
        w = QWidget()
        split = QSplitter(Qt.Orientation.Horizontal)
        outer = QVBoxLayout(w)
        outer.addWidget(split)
        self.level_list = QListWidget()
        for lv in labs.LEVELS:
            self.level_list.addItem(f"Level {lv.number}: {lv.title}")
        self.level_list.currentRowChanged.connect(self._level_selected)
        split.addWidget(self.level_list)
        right = QWidget()
        rl = QVBoxLayout(right)
        self.level_text = text_box()
        self.level_text.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        rl.addWidget(self.level_text, 2)
        self.stack = QStackedWidget()
        self.stack.addWidget(self._panel1())
        self.stack.addWidget(self._panel2())
        self.stack.addWidget(self._panel3())
        self.stack.addWidget(self._panel4())
        self.stack.addWidget(self._panel5())
        rl.addWidget(self.stack, 3)
        split.addWidget(right)
        split.setSizes([240, 760])
        self.tabs.addTab(w, "Challenges")
        self.level_list.setCurrentRow(0)

    def _level_selected(self, row):
        if row < 0:
            return
        lv = labs.LEVELS[row]
        lines = [f"LEVEL {lv.number}: {lv.title}", f"Skill: {lv.skill}", "", lv.goal, "", "HINTS"]
        lines += [f"  {i + 1}. {h}" for i, h in enumerate(lv.hints)]
        lines += ["", "DEFENCE: " + lv.defence]
        self.level_text.setPlainText("\n".join(lines))
        self.stack.setCurrentIndex(row)

    @staticmethod
    def _result(label, ok, text):
        label.setText(text)
        label.setStyleSheet(f"color: {theme.status_color('pass' if ok else 'fail')}; font-weight: 600;")

    def _panel1(self):
        p = QWidget()
        lay = QVBoxLayout(p)
        row = QHBoxLayout()
        row.addWidget(QLabel("Offset of the conditional jump (hex like 0x35 or decimal):"))
        self.l1_in = QLineEdit()
        row.addWidget(self.l1_in)
        btn = QPushButton("Check")
        btn.clicked.connect(self._check1)
        row.addWidget(btn)
        lay.addLayout(row)
        self.l1_out = QLabel("")
        lay.addWidget(self.l1_out)
        lay.addStretch(1)
        return p

    def _check1(self):
        try:
            ok = labs.check_level1(_parse_int(self.l1_in.text()))
        except ValueError:
            self._result(self.l1_out, False, "Enter a number such as 0x35")
            return
        self._result(self.l1_out, ok, "Correct: this is the jne that guards the jump to stage2." if ok
                     else "Not the integrity check. Look at what runs right before the failure message.")

    def _panel2(self):
        p = QWidget()
        lay = QVBoxLayout(p)
        grid = QGridLayout()
        grid.addWidget(QLabel("Patch offset:"), 0, 0)
        self.l2_off = QLineEdit("0x35")
        grid.addWidget(self.l2_off, 0, 1)
        grid.addWidget(QLabel("New bytes (hex):"), 1, 0)
        self.l2_bytes = QLineEdit("90 90")
        grid.addWidget(self.l2_bytes, 1, 1)
        lay.addLayout(grid)
        row = QHBoxLayout()
        btn = QPushButton("Apply patch and boot it")
        btn.setObjectName("primary")
        btn.clicked.connect(self._run2)
        row.addWidget(btn)
        save = QPushButton("Save patched stage1 ...")
        save.clicked.connect(self._save2)
        row.addWidget(save)
        row.addStretch(1)
        lay.addLayout(row)
        self.l2_out = text_box()
        lay.addWidget(self.l2_out, 1)
        self._patched = None
        return p

    def _patched_sector(self):
        orig = labs.stage1_bytes()
        off = _parse_int(self.l2_off.text())
        new = hexview.parse_hex(self.l2_bytes.text())
        if off < 0 or off + len(new) > len(orig):
            raise ValueError("patch outside the 512-byte sector")
        out = bytearray(orig)
        out[off:off + len(new)] = new
        return bytes(out)

    def _run2(self):
        try:
            patched = self._patched_sector()
        except ValueError as exc:
            self.l2_out.setPlainText("Input error: " + str(exc))
            return
        self._patched = patched
        ok, msg = labs.check_level2(patched)
        lines = ["PATCH CHECK: " + ("ACCEPTED - " if ok else "NOT ACCEPTED - ") + msg, ""]
        for f in detectors.analyze_patch(labs.stage1_bytes(), patched, labs.SECTOR_BASE):
            lines.append(f"detector [{f.kind}]: {f.detail}")
        dyn_orig, dyn_patched = labs.level2_dynamic(patched)
        lines += ["", "RUN IT IN THE EMULATOR WITH A MALICIOUS STAGE2",
                  "original stage1 prints: " + dyn_orig.output.strip().replace("\r\n", " | "),
                  "patched stage1 prints : " + dyn_patched.output.strip().replace("\r\n", " | ")]
        res = labs.level2_defence(patched)
        lines += ["", "NOW BOOT THE PATCHED SECTOR IN THE SIMULATOR",
                  f"result: boot {res.status}" + (f" at {res.halted_stage}" if res.halted_stage else "")]
        for s in res.stages:
            for c in s.checks:
                if c.status == "fail":
                    lines.append(f"  {s.sid} {c.name}: {c.detail}")
        if ok and res.status == "halted":
            lines.append("")
            lines.append("You bypassed the weak checksum in stage1, but the boot sector digest is verified at s2 "
                         "and measured into the PCR, so secure boot still stops the machine.")
        self.l2_out.setPlainText("\n".join(lines))

    def _save2(self):
        if self._patched is None:
            self.l2_out.setPlainText("Apply a patch first.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Save patched stage1", "stage1_patched.bin", "Binary (*.bin)")
        if path:
            with open(path, "wb") as fh:
                fh.write(self._patched)

    def _panel3(self):
        p = QWidget()
        lay = QVBoxLayout(p)
        row = QHBoxLayout()
        row.addWidget(QLabel("Guess (hex, up to 8 bytes):"))
        self.l3_guess = QLineEdit("00 00 00 00 00 00 00 00")
        row.addWidget(self.l3_guess)
        q = QPushButton("Query oracle")
        q.clicked.connect(self._query3)
        row.addWidget(q)
        lay.addLayout(row)
        row2 = QHBoxLayout()
        self.l3_ct = QCheckBox("constant-time oracle (only equal / not equal)")
        self.l3_ct.stateChanged.connect(self._new3)
        row2.addWidget(self.l3_ct)
        new = QPushButton("New secret")
        new.clicked.connect(self._new3)
        row2.addWidget(new)
        solve = QPushButton("Auto-solve (demo)")
        solve.clicked.connect(self._solve3)
        row2.addWidget(solve)
        row2.addStretch(1)
        lay.addLayout(row2)
        row3 = QHBoxLayout()
        row3.addWidget(QLabel("Your answer (hex):"))
        self.l3_ans = QLineEdit()
        row3.addWidget(self.l3_ans)
        chk = QPushButton("Check")
        chk.clicked.connect(self._check3)
        row3.addWidget(chk)
        lay.addLayout(row3)
        self.l3_out = text_box()
        lay.addWidget(self.l3_out, 1)
        self._new3()
        return p

    def _new3(self, *_):
        self.lab.oracle = labs.TimingOracle(seed=None, constant_time=self.l3_ct.isChecked())
        self.l3_out.setPlainText("A new 8-byte secret was chosen. Query the oracle to learn about it.")

    def _query3(self):
        try:
            g = hexview.parse_hex(self.l3_guess.text())
        except ValueError:
            self.l3_out.appendPlainText("Enter hex bytes.")
            return
        r = self.lab.oracle.guess(g)
        self.l3_out.appendPlainText(f"query {self.lab.oracle.queries}: {g.hex(' ')} -> response {r}")

    def _solve3(self):
        o = self.lab.oracle
        rec = labs.solve_timing(o)
        self.l3_out.appendPlainText(f"recovered {rec.hex(' ')} after {o.queries} queries; correct: {o.check(rec)}")
        if o.constant_time:
            self.l3_out.appendPlainText("The constant-time oracle leaks nothing, so the solver cannot succeed.")

    def _check3(self):
        try:
            ok = self.lab.oracle.check(hexview.parse_hex(self.l3_ans.text()))
        except ValueError:
            self.l3_out.appendPlainText("Enter hex bytes.")
            return
        self.l3_out.appendPlainText("Correct!" if ok else "Not the secret.")

    def _panel4(self):
        p = QWidget()
        lay = QVBoxLayout(p)
        row = QHBoxLayout()
        row.addWidget(QLabel("Seed:"))
        self.l4_seed = QSpinBox()
        self.l4_seed.setRange(0, 9999)
        row.addWidget(self.l4_seed)
        gen = QPushButton("Generate images")
        gen.setObjectName("primary")
        gen.clicked.connect(self._gen4)
        row.addWidget(gen)
        row.addStretch(1)
        lay.addLayout(row)
        row2 = QHBoxLayout()
        row2.addWidget(QLabel("File:"))
        self.l4_file = QLineEdit()
        row2.addWidget(self.l4_file)
        row2.addWidget(QLabel("Offset:"))
        self.l4_off = QLineEdit()
        row2.addWidget(self.l4_off)
        chk = QPushButton("Check")
        chk.clicked.connect(self._check4)
        row2.addWidget(chk)
        lay.addLayout(row2)
        self.l4_out = QLabel("Generate images, then use the Image selector at the top with the Hex and Entropy tabs.")
        self.l4_out.setWordWrap(True)
        lay.addWidget(self.l4_out)
        lay.addStretch(1)
        return p

    def _gen4(self):
        clean, tampered, answer = labs.make_level4(self.l4_seed.value())
        self.lab.l4_clean, self.lab.l4_tampered, self.lab.l4_answer = clean, tampered, answer
        self.source.setCurrentIndex(1)
        self._reload_files()
        self._result(self.l4_out, True, "Images ready. Compare the tampered image with the clean one and find the change.")

    def _check4(self):
        if self.lab.l4_answer is None:
            self._result(self.l4_out, False, "Generate the images first.")
            return
        try:
            ok = labs.check_level4(self.lab.l4_answer, self.l4_file.text().strip(), _parse_int(self.l4_off.text()))
        except ValueError:
            self._result(self.l4_out, False, "Offset must be a number such as 0x1000.")
            return
        self._result(self.l4_out, ok, "Correct: that is where the implant was written." if ok else "Not the modified region.")

    def _panel5(self):
        p = QWidget()
        lay = QVBoxLayout(p)
        info = QLabel("Open the Emulator page, add a breakpoint at 0x7c31 and press Run. Read BX, then enter it here (hex).")
        info.setWordWrap(True)
        lay.addWidget(info)
        row = QHBoxLayout()
        row.addWidget(QLabel("Value of BX:"))
        self.l5_in = QLineEdit()
        row.addWidget(self.l5_in)
        btn = QPushButton("Check")
        btn.clicked.connect(self._check5)
        row.addWidget(btn)
        lay.addLayout(row)
        self.l5_out = QLabel("")
        lay.addWidget(self.l5_out)
        lay.addStretch(1)
        return p

    def _check5(self):
        try:
            ok = labs.check_level5(_parse_int(self.l5_in.text()))
        except ValueError:
            self._result(self.l5_out, False, "Enter a number such as 0x1a2b")
            return
        self._result(self.l5_out, ok, "Correct: that is the checksum stage1 computed over stage2." if ok
                     else "Not the value of BX at the compare. Check the breakpoint address.")
