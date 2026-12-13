"""Dashboard: key numbers, security posture and shortcuts."""
import platform

from PySide6.QtCore import Signal
from PySide6.QtWidgets import QFrame, QGridLayout, QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget

from ... import catalog
from ...crypto import signing
from ...crypto.native import NATIVE
from .. import theme
from .common import make_table, set_cell, title_label

DEFENCE_KEYS = [("dbx_enabled", "revocation list"), ("enforce_rollback", "rollback protection"),
                ("dm_verity", "dm-verity"), ("strict_tpm", "strict TPM"), ("iommu_enabled", "IOMMU"),
                ("constant_time_compare", "constant-time compare")]


def _card(caption):
    frame = QFrame()
    frame.setObjectName("card")
    lay = QVBoxLayout(frame)
    value = QLabel("-")
    value.setObjectName("kpi")
    cap = QLabel(caption)
    cap.setObjectName("muted")
    lay.addWidget(value)
    lay.addWidget(cap)
    return frame, value


class DashboardView(QWidget):
    goto = Signal(str)
    run_all = Signal()

    def __init__(self, ctrl, parent=None):
        super().__init__(parent)
        self.ctrl = ctrl
        root = QVBoxLayout(self)
        root.addWidget(title_label("Dashboard"))
        sub = QLabel("A software model of a secure boot chain with real hashing, signatures, assembly code and a reverse engineering lab.")
        sub.setObjectName("muted")
        root.addWidget(sub)

        grid = QGridLayout()
        self.cards = {}
        for i, (key, cap) in enumerate([("boots", "boots run"), ("halted", "attacks stopped"), ("mitigated", "mitigated"),
                                        ("compromised", "attacks that got through"), ("sha", "SHA-256 engine"),
                                        ("sig", "signature mode"), ("engine", "verification engine")]):
            frame, value = _card(cap)
            self.cards[key] = value
            grid.addWidget(frame, i // 3, i % 3)
        root.addLayout(grid)

        row = QHBoxLayout()
        for text, slot in (("Run all scenarios", self.run_all.emit), ("What-if analysis", lambda: self.goto.emit("Analysis")),
                           ("Fuzz campaign", lambda: self.goto.emit("Analysis")), ("Open the Emulator", lambda: self.goto.emit("Emulator")),
                           ("Reverse Lab", lambda: self.goto.emit("Reverse Lab"))):
            btn = QPushButton(text)
            if text == "Run all scenarios":
                btn.setObjectName("primary")
            btn.clicked.connect(lambda _c=False, f=slot: f())
            row.addWidget(btn)
        row.addStretch(1)
        root.addLayout(row)

        self.posture = QLabel("")
        self.posture.setWordWrap(True)
        root.addWidget(self.posture)
        self.system = QLabel("")
        self.system.setObjectName("muted")
        self.system.setWordWrap(True)
        root.addWidget(self.system)
        root.addWidget(title_label("Recent boots"))
        self.table = make_table(["Scenario", "Outcome", "Stopped at", "ms"], stretch_col=0)
        root.addWidget(self.table, 1)
        ctrl.history_changed.connect(self.refresh)
        ctrl.config_changed.connect(self.refresh)
        self.refresh()

    def refresh(self):
        h = self.ctrl.history
        count = lambda k: sum(1 for r in h if r.outcome == k)  # noqa: E731
        self.cards["boots"].setText(str(len(h)))
        self.cards["halted"].setText(str(count("halted")))
        self.cards["mitigated"].setText(str(count("mitigated")))
        self.cards["compromised"].setText(str(count("compromised")))
        self.cards["sha"].setText(NATIVE.sha_impl().replace("assembly ", "asm "))
        self.cards["sig"].setText("real" if signing.REAL else "simulated")
        self.cards["engine"].setText("assembly" if self.ctrl.sim.uses_assembly() else "python")
        cfg = self.ctrl.config
        on = [name for key, name in DEFENCE_KEYS if cfg[key]]
        off = [name for key, name in DEFENCE_KEYS if not cfg[key]]
        self.posture.setText(f"Defences active: {len(on)} of {len(DEFENCE_KEYS)}." +
                             (f"  Switched off: {', '.join(off)}." if off else "  Everything is on."))
        self.posture.setStyleSheet(f"color: {theme.status_color('pass' if not off else 'warn')}; font-weight: 600;")
        feats = ", ".join(k for k, v in NATIVE.cpu_features().items() if v) or "none reported"
        self.system.setText(f"{NATIVE.describe()}   |   CPU: {feats}   |   Python {platform.python_version()} on {platform.system()}")
        recent = h[-8:][::-1]
        self.table.setRowCount(len(recent))
        for i, r in enumerate(recent):
            set_cell(self.table, i, 0, catalog.ATTACKS[r.attack]["title"])
            set_cell(self.table, i, 1, r.outcome, theme.status_color(r.outcome))
            set_cell(self.table, i, 2, r.halted_stage or "-")
            set_cell(self.table, i, 3, f"{r.duration_ms:.1f}")
