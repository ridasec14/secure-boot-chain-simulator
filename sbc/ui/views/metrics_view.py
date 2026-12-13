"""Metrics: outcome counts, per-scenario results and report export."""
from PySide6.QtWidgets import (QFileDialog, QHBoxLayout, QLabel, QMessageBox, QPushButton, QVBoxLayout, QWidget)

from ...reports import exporters
from .. import theme
from ..widgets.charts import BarChart
from .common import make_table, set_cell, title_label

FILTERS = {"txt": "Text (*.txt)", "json": "JSON (*.json)", "csv": "CSV (*.csv)", "html": "HTML (*.html)"}


class MetricsView(QWidget):
    def __init__(self, ctrl, parent=None):
        super().__init__(parent)
        self.ctrl = ctrl
        root = QVBoxLayout(self)
        root.addWidget(title_label("Metrics & Reports"))
        self.summary = QLabel("No boots yet.")
        self.summary.setObjectName("muted")
        root.addWidget(self.summary)
        self.chart = BarChart()
        root.addWidget(self.chart)
        self.table = make_table(["Scenario", "Runs", "Last outcome", "Stopped at", "Avg ms"], stretch_col=0)
        root.addWidget(self.table, 1)
        row = QHBoxLayout()
        for fmt in FILTERS:
            btn = QPushButton(f"Export {fmt.upper()}")
            btn.clicked.connect(lambda _checked=False, f=fmt: self._export(f))
            row.addWidget(btn)
        clear = QPushButton("Clear history")
        clear.clicked.connect(self._clear)
        row.addStretch(1)
        row.addWidget(clear)
        root.addLayout(row)
        ctrl.history_changed.connect(self.refresh)

    def refresh(self):
        h = self.ctrl.history
        counts = {k: sum(1 for r in h if r.outcome == k) for k in ("halted", "mitigated", "clean", "compromised")}
        self.chart.set_data([(k, v, k) for k, v in counts.items()], "Boot outcomes")
        self.summary.setText(f"{len(h)} boots: {counts['halted']} halted, {counts['mitigated']} mitigated, "
                             f"{counts['clean']} clean, {counts['compromised']} compromised.")
        groups = {}
        for r in h:
            groups.setdefault(r.attack, []).append(r)
        self.table.setRowCount(len(groups))
        from ... import catalog
        for i, (aid, runs) in enumerate(groups.items()):
            last = runs[-1]
            set_cell(self.table, i, 0, catalog.ATTACKS[aid]["title"])
            set_cell(self.table, i, 1, len(runs))
            set_cell(self.table, i, 2, last.outcome, theme.status_color(last.outcome))
            set_cell(self.table, i, 3, last.halted_stage or "-")
            set_cell(self.table, i, 4, f"{sum(x.duration_ms for x in runs) / len(runs):.1f}")

    def _export(self, fmt):
        if not self.ctrl.history:
            QMessageBox.information(self, "Export", "Run at least one boot first.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export report", f"report.{fmt}", FILTERS[fmt])
        if not path:
            return
        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write(exporters.export(self.ctrl.history, fmt))
        self.summary.setText("Report written to " + path)

    def _clear(self):
        self.ctrl.history.clear()
        self.refresh()
        self.ctrl.history_changed.emit()
