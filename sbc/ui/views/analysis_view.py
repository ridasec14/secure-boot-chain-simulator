"""Analysis: what-if matrix, fuzz campaign and performance measurements (run in worker threads)."""
from PySide6.QtWidgets import (QHBoxLayout, QLabel, QPushButton, QScrollArea, QSpinBox, QTabWidget, QVBoxLayout,
                               QWidget)

from ... import catalog
from ...analysis import fuzz, whatif
from ...crypto.native import NATIVE
from ...reversing import labs
from ..controller import FuncWorker
from ..widgets.charts import BarChart, HeatMap, LineChart, OUTCOME_CELL
from .common import make_table, set_cell, text_box, title_label

SHORT = {"all_on": "all on", "all_off": "all off", "dbx": "no dbx", "rollback": "no rollback",
         "dm_verity": "no dm-verity", "strict_tpm": "no strict TPM", "iommu": "no IOMMU",
         "constant_time": "no constant-time"}


class AnalysisView(QWidget):
    def __init__(self, ctrl, parent=None):
        super().__init__(parent)
        self.ctrl = ctrl
        self.busy = False
        self._workers = []
        root = QVBoxLayout(self)
        root.addWidget(title_label("Security Analysis"))
        self.tabs = QTabWidget()
        root.addWidget(self.tabs, 1)
        self._build_whatif()
        self._build_fuzz()
        self._build_perf()

    # ---- helpers ------------------------------------------------------------------
    def _run_async(self, fn, done, buttons):
        self.busy = True
        for b in buttons:
            b.setEnabled(False)
        w = FuncWorker(fn)

        def finish(result):
            self.busy = False
            for b in buttons:
                b.setEnabled(True)
            done(result)

        def failed(text):
            self.busy = False
            for b in buttons:
                b.setEnabled(True)
            self.ctrl.message.emit("Analysis failed: " + text)

        w.succeeded.connect(finish)
        w.failed.connect(failed)
        self._workers.append(w)
        w.start()

    def _keystore(self):
        ks = self.ctrl.sim.keystore
        return ks if ks is not None and ks.algo == self.ctrl.config["sig_algo"] else None

    # ---- what-if -----------------------------------------------------------------------
    def _build_whatif(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        note = QLabel("Every scenario is run with all defences on, with each single defence switched off, and with all off. "
                      "Green = the boot was stopped (the number is the stage), blue = mitigated, red X = the attack got through.")
        note.setWordWrap(True)
        note.setObjectName("muted")
        lay.addWidget(note)
        row = QHBoxLayout()
        self.wi_btn = QPushButton("Run what-if analysis")
        self.wi_btn.setObjectName("primary")
        self.wi_btn.clicked.connect(self.run_whatif)
        row.addWidget(self.wi_btn)
        self.wi_status = QLabel("")
        row.addWidget(self.wi_status, 1)
        lay.addLayout(row)
        self.heat = HeatMap()
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(self.heat)
        lay.addWidget(scroll, 3)
        self.wi_text = text_box()
        lay.addWidget(self.wi_text, 1)
        self.tabs.addTab(w, "What-if matrix")

    def run_whatif(self):
        if self.busy:
            return
        self.wi_status.setText("Running 23 scenarios x 8 settings ...")
        self._run_async(lambda: whatif.whatif_matrix(keystore=self._keystore(), base=dict(self.ctrl.config)),
                        self._show_whatif, [self.wi_btn])

    def _show_whatif(self, m):
        cells = {}
        for (a, c), (outcome, stage) in m["cells"].items():
            text, status = OUTCOME_CELL.get(outcome, ("", "idle"))
            cells[(a, c)] = (stage if outcome == "halted" else text, status)
        self.heat.set_data(m["attacks"], m["columns"], cells,
                           {a: catalog.ATTACKS[a]["title"] for a in m["attacks"]})
        radius = whatif.blast_radius(m)
        spof = whatif.single_points_of_failure(m)
        lines = ["Attacks that get through when this setting is off:"]
        lines += [f"  {SHORT[c]:18s} {radius[c]}" for c in m["columns"]]
        lines += ["", "Single points of failure (only one defence stops the attack):"]
        lines += [f"  {catalog.ATTACKS[a]['title']}: needs {', '.join(SHORT[c] for c in cols)}" for a, cols in spof.items()] or ["  none"]
        lines += ["", "Cells that show a stage number although a defence is off are defence in depth: another layer still stopped it."]
        self.wi_text.setPlainText("\n".join(lines))
        self.wi_status.setText("Done.")

    # ---- fuzzing ------------------------------------------------------------------------
    def _build_fuzz(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        note = QLabel("Flips one random bit anywhere on the virtual disk and boots the result. A secure chain should halt every time. "
                      "Event-log descriptions are not covered by the PCR, so changes that leave the digests unchanged are counted as neutral.")
        note.setWordWrap(True)
        note.setObjectName("muted")
        lay.addWidget(note)
        row = QHBoxLayout()
        row.addWidget(QLabel("Iterations:"))
        self.fz_n = QSpinBox()
        self.fz_n.setRange(20, 5000)
        self.fz_n.setValue(400)
        row.addWidget(self.fz_n)
        row.addWidget(QLabel("Seed:"))
        self.fz_seed = QSpinBox()
        self.fz_seed.setRange(0, 99999)
        self.fz_seed.setValue(1)
        row.addWidget(self.fz_seed)
        self.fz_btn = QPushButton("Run fuzz campaign")
        self.fz_btn.setObjectName("primary")
        self.fz_btn.clicked.connect(self.run_fuzz)
        row.addWidget(self.fz_btn)
        row.addStretch(1)
        lay.addLayout(row)
        self.fz_status = QLabel("")
        lay.addWidget(self.fz_status)
        self.fz_table = make_table(["File", "Tested", "Detected", "Rate"], stretch_col=0)
        lay.addWidget(self.fz_table, 2)
        self.fz_chart = BarChart()
        lay.addWidget(self.fz_chart, 1)
        self.tabs.addTab(w, "Fuzzing")

    def run_fuzz(self):
        if self.busy:
            return
        n, seed = self.fz_n.value() or 100, self.fz_seed.value()
        self.fz_status.setText(f"Running {n} mutations ...")
        self._run_async(lambda: fuzz.fuzz(n, seed, dict(self.ctrl.config), self._keystore()), self._show_fuzz, [self.fz_btn])

    def _show_fuzz(self, rep):
        self.fz_status.setText(f"{rep.total} mutations: {rep.detected} detected, {rep.neutral} neutral, "
                               f"{len(rep.undetected)} NOT detected - detection rate {rep.detection_rate * 100:.2f}%")
        rows = sorted(rep.per_file.items())
        self.fz_table.setRowCount(len(rows))
        for i, (name, (tested, det)) in enumerate(rows):
            set_cell(self.fz_table, i, 0, name)
            set_cell(self.fz_table, i, 1, tested)
            set_cell(self.fz_table, i, 2, det)
            set_cell(self.fz_table, i, 3, f"{(det / tested * 100) if tested else 100:.0f}%")
        order = [s for s in catalog.STAGE_IDS if s in rep.by_stage]
        self.fz_chart.set_data([(s, rep.by_stage[s], "halted") for s in order], "Stage that caught the mutation")

    # ---- performance ------------------------------------------------------------------------
    def _build_perf(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        row = QHBoxLayout()
        self.pf_btn = QPushButton("Run benchmarks")
        self.pf_btn.setObjectName("primary")
        self.pf_btn.clicked.connect(self.run_perf)
        row.addWidget(self.pf_btn)
        self.pf_status = QLabel("SHA-256 throughput of each implementation, and a measured timing side channel (CPU cycle counter).")
        self.pf_status.setObjectName("muted")
        row.addWidget(self.pf_status, 1)
        lay.addLayout(row)
        self.pf_bar = BarChart()
        lay.addWidget(self.pf_bar, 1)
        self.pf_line = LineChart()
        lay.addWidget(self.pf_line, 1)
        self.pf_text = QLabel("")
        self.pf_text.setWordWrap(True)
        lay.addWidget(self.pf_text)
        self.tabs.addTab(w, "Performance & timing")

    def run_perf(self):
        if self.busy:
            return
        if not NATIVE.available:
            self.pf_status.setText("The native library is not built (python native/build.py); only hashlib can be measured.")

        def work():
            bench = NATIVE.benchmark_sha256(1 << 20, 3)
            prof = labs.timing_profile(iters=50000, repeats=5) if NATIVE.available else None
            return bench, prof

        self.pf_status.setText("Measuring ... (a few seconds)")
        self._run_async(work, self._show_perf, [self.pf_btn])

    def _show_perf(self, result):
        bench, prof = result
        colors = ["#4f8cff", "#f5b942", "#2ec4b6"]
        self.pf_bar.set_data([(k, v, colors[i % 3]) for i, (k, v) in enumerate(bench.items())], "SHA-256 throughput (MiB/s)")
        if prof:
            labels = [str(k) for k in prof["matching_bytes"]]
            self.pf_line.set_data([("early-exit compare", prof["naive"], "fail"),
                                   ("constant-time compare", prof["constant_time"], "ok")], labels,
                                  "CPU cycles vs number of matching leading bytes")
            ratio = prof["naive"][-1] / max(prof["naive"][0], 1)
            spread = max(prof["constant_time"]) / max(min(prof["constant_time"]), 1)
            self.pf_text.setText(f"Early-exit compare: {ratio:.1f}x slower when all bytes match - an attacker can read the secret from timing. "
                                 f"Constant-time compare: spread {spread:.2f}x (flat).")
        self.pf_status.setText("Done.")
