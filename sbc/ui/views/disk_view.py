"""Disk Explorer: browse the virtual boot disk and see what an attack changed."""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QComboBox, QFileDialog, QHBoxLayout, QLabel, QMessageBox, QPushButton, QSplitter,
                               QVBoxLayout, QWidget)

from ... import catalog
from ...attacks import mutators
from ...crypto import hashing
from ...reversing import hexview
from .. import theme
from .common import make_table, set_cell, text_box, title_label


class DiskView(QWidget):
    def __init__(self, ctrl, parent=None):
        super().__init__(parent)
        self.ctrl = ctrl
        self.clean = None
        self.attacked = None
        self.rows = []
        root = QVBoxLayout(self)
        root.addWidget(title_label("Disk Explorer"))
        top = QHBoxLayout()
        top.addWidget(QLabel("Preview scenario:"))
        self.combo = QComboBox()
        for aid, info in catalog.ATTACKS.items():
            self.combo.addItem(info["title"], aid)
        top.addWidget(self.combo, 1)
        self.build_btn = QPushButton("Build / refresh")
        self.build_btn.setObjectName("primary")
        self.build_btn.clicked.connect(self.rebuild)
        top.addWidget(self.build_btn)
        self.save_btn = QPushButton("Save boot.img ...")
        self.save_btn.clicked.connect(self.save_image)
        top.addWidget(self.save_btn)
        root.addLayout(top)
        self.summary = QLabel("Click Build / refresh to create the virtual disk and apply the scenario.")
        self.summary.setObjectName("muted")
        root.addWidget(self.summary)
        split = QSplitter(Qt.Orientation.Vertical)
        self.table = make_table(["File", "Offset", "Size", "SHA-256", "Change"], stretch_col=3)
        self.table.itemSelectionChanged.connect(self._show_hex)
        split.addWidget(self.table)
        self.hex = text_box()
        split.addWidget(self.hex)
        split.setSizes([300, 260])
        root.addWidget(split, 1)

    def rebuild(self):
        if not self.ctrl.keys_ready():
            QMessageBox.information(self, "Keys", "Keys are still being generated. Try again in a moment.")
            return
        aid = self.combo.currentData() or "none"
        self.clean = self.ctrl.sim.new_context("none")
        self.attacked = self.ctrl.sim.new_context(aid)
        mutators.apply(aid, self.attacked, "runtime")
        raw = self.attacked.image.to_bytes()
        offsets = {n: (o, s) for n, o, s in self.attacked.image.directory()}
        names = list(self.attacked.image.names()) + [n for n in self.clean.image.names()
                                                     if n not in self.attacked.image.files]
        self.rows = []
        self.table.setRowCount(len(names))
        changed = 0
        for r, name in enumerate(names):
            new, old = self.attacked.image.read(name), self.clean.image.read(name)
            if new is None:
                status, data, off, size = "removed", old, 0, 0
            else:
                data = new
                off, size = offsets[name]
                status = "added" if old is None else ("changed" if old != new else "same")
            if status != "same":
                changed += 1
            self.rows.append((name, data))
            color = None if status == "same" else theme.status_color("fail" if status != "added" else "warn")
            set_cell(self.table, r, 0, name, color)
            set_cell(self.table, r, 1, f"0x{off:x}", color)
            set_cell(self.table, r, 2, size, color)
            digest = hashing.hexdigest(data or b"", "SHA-256", self.ctrl.config["use_native"])
            set_cell(self.table, r, 3, digest, color)
            set_cell(self.table, r, 4, status, color)
        self.summary.setText(f"{len(raw)} bytes, {len(names)} entries, {changed} changed by "
                             f"'{catalog.ATTACKS[aid]['title']}'.")
        self.hex.clear()

    def _show_hex(self):
        r = self.table.currentRow()
        if 0 <= r < len(self.rows):
            name, data = self.rows[r]
            data = data or b""
            lines = hexview.hexdump(data[:2048])
            if len(data) > 2048:
                lines.append(f"... {len(data) - 2048} more bytes")
            self.hex.setPlainText(name + "\n\n" + "\n".join(lines))

    def save_image(self):
        if self.attacked is None:
            QMessageBox.information(self, "Save", "Build the disk first.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Save disk image", "boot.img", "Disk image (*.img);;All files (*)")
        if path:
            with open(path, "wb") as fh:
                fh.write(self.attacked.image.to_bytes())
            self.summary.setText("Saved " + path)
