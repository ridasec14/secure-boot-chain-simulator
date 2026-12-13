"""Attack catalogue: description, mitigation, expected result and the last run."""
from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QHBoxLayout, QPlainTextEdit, QPushButton, QSplitter, QVBoxLayout, QWidget

from ... import catalog
from .. import theme
from .common import make_table, set_cell, text_box, title_label

SEV = {"CRITICAL": "fail", "HIGH": "warn", "MEDIUM": "run", "CLEAN": "pass"}


class AttacksView(QWidget):
    run_requested = Signal(list)

    def __init__(self, ctrl, parent=None):
        super().__init__(parent)
        self.ctrl = ctrl
        self.ids = list(catalog.ATTACKS)
        root = QVBoxLayout(self)
        root.addWidget(title_label("Attack Simulator"))

        split = QSplitter(Qt.Orientation.Horizontal)
        self.table = make_table(["Scenario", "Severity", "Kind", "Expected stop", "Last result"], stretch_col=0)
        self.table.setRowCount(len(self.ids))
        for r, aid in enumerate(self.ids):
            info = catalog.ATTACKS[aid]
            exp = catalog.EXPECTED_FAIL_STAGE[aid]
            set_cell(self.table, r, 0, info["title"])
            set_cell(self.table, r, 1, info["severity"], theme.status_color(SEV[info["severity"]]))
            set_cell(self.table, r, 2, info["kind"])
            set_cell(self.table, r, 3, exp if exp else "reaches trusted state")
            set_cell(self.table, r, 4, "-")
        self.table.itemSelectionChanged.connect(self._describe)
        split.addWidget(self.table)

        side = QWidget()
        sl = QVBoxLayout(side)
        self.detail = text_box()
        self.detail.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        sl.addWidget(self.detail, 1)
        row = QHBoxLayout()
        self.run_sel = QPushButton("Run selected")
        self.run_sel.setObjectName("primary")
        self.run_sel.clicked.connect(self._run_selected)
        self.run_all = QPushButton("Run all (batch)")
        self.run_all.clicked.connect(lambda: self.run_requested.emit(list(self.ids)))
        row.addWidget(self.run_sel)
        row.addWidget(self.run_all)
        sl.addLayout(row)
        split.addWidget(side)
        split.setSizes([700, 420])
        root.addWidget(split, 1)
        ctrl.history_changed.connect(self.refresh)
        ctrl.state_changed.connect(self._state)
        self.table.selectRow(0)

    def _state(self, state):
        busy = self.ctrl.running or state in ("RUNNING", "GENERATING KEYS")
        self.run_sel.setEnabled(not busy)
        self.run_all.setEnabled(not busy)

    def current_id(self):
        r = self.table.currentRow()
        return self.ids[r] if 0 <= r < len(self.ids) else "none"

    def _describe(self):
        aid = self.current_id()
        info = catalog.ATTACKS[aid]
        exp = catalog.EXPECTED_FAIL_STAGE[aid]
        lines = [info["title"], f"Severity: {info['severity']}    Kind: {info['kind']}", "",
                 "WHAT THE ATTACKER DOES", info["description"], "",
                 "WHAT STOPS IT", info["mitigation"], "",
                 f"Expected on default settings: {'halts at ' + exp if exp else 'reaches the trusted state'}"]
        if info["kind"] == "mutation":
            lines.append("This scenario changes real bytes of the virtual boot disk.")
        else:
            lines.append("This scenario is modelled by a probe or a configuration check, not by byte changes.")
        self.detail.setPlainText("\n".join(lines))

    def _run_selected(self):
        self.run_requested.emit([self.current_id()])

    def refresh(self):
        last = self.ctrl.last_by_attack()
        for r, aid in enumerate(self.ids):
            res = last.get(aid)
            if res is not None:
                txt = res.outcome + (f" ({res.halted_stage})" if res.halted_stage else "")
                set_cell(self.table, r, 4, txt, theme.status_color(res.outcome))
