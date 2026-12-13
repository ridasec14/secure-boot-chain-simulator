"""Boot Monitor: run a scenario and watch the 14 stages and their real checks."""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QComboBox, QHBoxLayout, QLabel, QPushButton, QSplitter, QVBoxLayout, QWidget)

from ... import catalog
from .. import theme
from ..widgets.charts import ChainGraph
from .common import make_table, set_cell, text_box, title_label


class BootView(QWidget):
    def __init__(self, ctrl, parent=None):
        super().__init__(parent)
        self.ctrl = ctrl
        self._stages = {}
        root = QVBoxLayout(self)
        root.addWidget(title_label("Boot Monitor"))

        row = QHBoxLayout()
        row.addWidget(QLabel("Scenario:"))
        self.combo = QComboBox()
        for aid, info in catalog.ATTACKS.items():
            self.combo.addItem(f"{info['title']}  [{info['severity']}]", aid)
        row.addWidget(self.combo, 1)
        self.run_btn = QPushButton("Run boot sequence")
        self.run_btn.setObjectName("primary")
        self.run_btn.clicked.connect(self._run_one)
        row.addWidget(self.run_btn)
        self.all_btn = QPushButton("Run all scenarios")
        self.all_btn.clicked.connect(self._run_all)
        row.addWidget(self.all_btn)
        root.addLayout(row)

        self.verdict = QLabel("Choose a scenario and run the boot sequence.")
        self.verdict.setObjectName("muted")
        root.addWidget(self.verdict)

        self.strip = ChainGraph([s[0] for s in catalog.STAGES])
        root.addWidget(self.strip)

        split = QSplitter(Qt.Orientation.Horizontal)
        self.stage_table = make_table(["ID", "Stage", "Layer", "Status", "ms"], stretch_col=1)
        self.stage_table.itemSelectionChanged.connect(self._show_checks)
        split.addWidget(self.stage_table)

        right = QSplitter(Qt.Orientation.Vertical)
        self.check_table = make_table(["Check", "Result", "Detail"], stretch_col=2)
        right.addWidget(self.check_table)
        self.log = text_box()
        right.addWidget(self.log)
        right.setSizes([260, 220])
        split.addWidget(right)
        split.setSizes([520, 620])
        root.addWidget(split, 1)
        self._reset()
        ctrl.state_changed.connect(self._state)

    # ---- actions --------------------------------------------------------------
    def selected_attack(self):
        return self.combo.currentData() or "none"

    def _run_one(self):
        self.ctrl.start([self.selected_attack()])

    def _run_all(self):
        self.ctrl.start(list(catalog.ATTACKS))

    def _state(self, state):
        busy = self.ctrl.running or state in ("RUNNING", "GENERATING KEYS")
        self.run_btn.setEnabled(not busy)
        self.all_btn.setEnabled(not busy)

    def select_attack(self, attack_id):
        i = self.combo.findData(attack_id)
        if i >= 0:
            self.combo.setCurrentIndex(i)

    # ---- display --------------------------------------------------------------
    def _reset(self):
        self._stages = {}
        self.strip.reset()
        self.check_table.setRowCount(0)
        self.stage_table.setRowCount(len(catalog.STAGES))
        for r, (sid, name, layer, _d) in enumerate(catalog.STAGES):
            set_cell(self.stage_table, r, 0, sid)
            set_cell(self.stage_table, r, 1, name)
            set_cell(self.stage_table, r, 2, layer)
            set_cell(self.stage_table, r, 3, "idle", theme.status_color("idle"))
            set_cell(self.stage_table, r, 4, "")

    def _row_of(self, sid):
        return catalog.STAGE_IDS.index(sid)

    def _log(self, text):
        self.log.appendPlainText(text)

    def on_event(self, e):
        kind = e.get("type")
        if kind == "boot_start":
            self._reset()
            self.log.clear()
            info = catalog.ATTACKS[e["attack"]]
            self.verdict.setText(f"Running: {info['title']} ...")
            self._log(f"=== {info['title']} ({info['severity']}, {info['kind']}) ===")
            self._log(info["description"])
            return
        if kind in ("stage_start", "stage_end", "stage_skip", "check"):
            st = e["stage"]
            r = self._row_of(st.sid)
            if kind == "stage_start":
                self.strip.set_status(st.sid, "run")
                set_cell(self.stage_table, r, 3, "running", theme.status_color("run"))
                self._log(f"[{st.sid}] {st.name}")
            elif kind == "check":
                c = e["check"]
                self._log(f"      {c.status.upper():4s} {c.name} - {c.detail}")
            else:
                self._stages[st.sid] = st
                self.strip.set_status(st.sid, st.status)
                set_cell(self.stage_table, r, 3, st.status, theme.status_color(st.status))
                set_cell(self.stage_table, r, 4, f"{st.duration_ms:.1f}" if st.status != "skip" else "")
            return
        if kind == "boot_end":
            res = e["result"]
            info = catalog.ATTACKS[res.attack]
            if res.status == "trusted":
                msg = "TRUSTED STATE ACHIEVED" if res.outcome == "clean" else f"Trusted state reached ({res.outcome})"
            else:
                msg = f"BOOT HALTED at {res.halted_stage}"
            self.verdict.setText(f"{msg} - outcome: {res.outcome.upper()} ({res.duration_ms:.1f} ms, {res.engine} engine)")
            self.verdict.setStyleSheet(f"color: {theme.status_color(res.outcome)}; font-weight: 600;")
            self._log("")
            self._log(info["mitigation"] if res.outcome in ("halted", "mitigated", "clean") else
                      "WARNING: the attack was not stopped. Review the weakened settings.")

    def _show_checks(self):
        r = self.stage_table.currentRow()
        if r < 0 or r >= len(catalog.STAGES):
            return
        st = self._stages.get(catalog.STAGES[r][0])
        self.check_table.setRowCount(0)
        if st is None:
            return
        self.check_table.setRowCount(len(st.checks))
        for i, c in enumerate(st.checks):
            set_cell(self.check_table, i, 0, c.name)
            set_cell(self.check_table, i, 1, c.status.upper(), theme.status_color(c.status))
            set_cell(self.check_table, i, 2, c.detail)
