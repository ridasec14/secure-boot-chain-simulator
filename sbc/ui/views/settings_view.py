"""Settings: signature / hash algorithms and the defences that can be switched off."""
from PySide6.QtWidgets import (QCheckBox, QComboBox, QFormLayout, QGroupBox, QHBoxLayout, QLabel, QPushButton,
                               QVBoxLayout, QWidget)

from ... import config as cfgmod
from ...crypto.native import NATIVE, rebuild
from ..controller import FuncWorker
from .common import title_label

TOGGLES = [
    ("dbx_enabled", "Revocation list (dbx) enabled"),
    ("enforce_rollback", "Enforce rollback protection (version counter)"),
    ("dm_verity", "dm-verity block verification"),
    ("strict_tpm", "Strict TPM (PCR mismatch halts the boot)"),
    ("iommu_enabled", "IOMMU active before PCIe enumeration"),
    ("constant_time_compare", "Constant-time comparison"),
    ("fail_on_warn", "Treat warnings as failures"),
    ("use_native", "Use the assembly backend when available"),
    ("realistic_delay", "Animate the boot (small delays)"),
]


class SettingsView(QWidget):
    def __init__(self, ctrl, parent=None):
        super().__init__(parent)
        self.ctrl = ctrl
        self.boxes = {}
        self._worker = None
        root = QVBoxLayout(self)
        root.addWidget(title_label("Settings"))

        algo = QGroupBox("Algorithms")
        form = QFormLayout(algo)
        self.engine = QComboBox()
        self.engine.addItems(cfgmod.ENGINES)
        self.engine.setCurrentText(ctrl.config["engine"])
        self.engine.currentTextChanged.connect(lambda t: ctrl.set_config("engine", t))
        form.addRow("Verification engine", self.engine)
        self.sig = QComboBox()
        self.sig.addItems(cfgmod.SIG_ALGOS)
        self.sig.setCurrentText(ctrl.config["sig_algo"])
        self.sig.currentTextChanged.connect(self._sig_changed)
        form.addRow("Signature algorithm", self.sig)
        self.hash = QComboBox()
        self.hash.addItems(cfgmod.HASH_ALGOS)
        self.hash.setCurrentText(ctrl.config["hash_algo"])
        self.hash.currentTextChanged.connect(lambda t: ctrl.set_config("hash_algo", t))
        form.addRow("Hash algorithm", self.hash)
        self.sha = QComboBox()
        self.sha.addItems(["auto", "portable", "shani"])
        self.sha.setEnabled(NATIVE.available)
        self.sha.currentTextChanged.connect(self._sha_changed)
        form.addRow("SHA-256 engine (assembly)", self.sha)
        root.addWidget(algo)

        defences = QGroupBox("Defences (switch off to see what an attacker gains)")
        dl = QVBoxLayout(defences)
        for key, label in TOGGLES:
            cb = QCheckBox(label)
            cb.setChecked(bool(ctrl.config[key]))
            cb.stateChanged.connect(lambda _s, k=key, c=cb: ctrl.set_config(k, c.isChecked()))
            self.boxes[key] = cb
            dl.addWidget(cb)
        root.addWidget(defences)

        native = QGroupBox("Assembly backend")
        nl = QVBoxLayout(native)
        self.native_label = QLabel(NATIVE.describe())
        self.native_label.setWordWrap(True)
        nl.addWidget(self.native_label)
        row = QHBoxLayout()
        self.build_btn = QPushButton("Build / rebuild native library (needs GCC)")
        self.build_btn.clicked.connect(self._build)
        row.addWidget(self.build_btn)
        row.addStretch(1)
        nl.addLayout(row)
        root.addWidget(native)
        reset = QPushButton("Restore default settings")
        reset.clicked.connect(self._reset)
        root.addWidget(reset)
        root.addStretch(1)
        ctrl.state_changed.connect(self._state)

    def _state(self, state):
        busy = self.ctrl.running or state in ("RUNNING", "GENERATING KEYS")
        for w in list(self.boxes.values()) + [self.sig, self.hash, self.engine]:
            w.setEnabled(not busy)

    def _sha_changed(self, text):
        if not NATIVE.set_sha_mode(text):
            self.native_label.setText(f"'{text}' is not available on this machine; using {NATIVE.sha_impl()}.")
            return
        self.native_label.setText(NATIVE.describe())
        self.ctrl.config_changed.emit()

    def _sig_changed(self, text):
        if self.ctrl.set_config("sig_algo", text):
            self.ctrl.regenerate_keys()

    def _reset(self):
        if self.ctrl.running:
            return
        defaults = cfgmod.new_config()
        for k, v in defaults.items():
            if k in self.ctrl.config:
                self.ctrl.sim.config[k] = v
        for k, cb in self.boxes.items():
            cb.setChecked(bool(defaults[k]))
        self.sig.setCurrentText(defaults["sig_algo"])
        self.engine.setCurrentText(defaults["engine"])
        self.hash.setCurrentText(defaults["hash_algo"])
        self.ctrl.config_changed.emit()

    def _build(self):
        self.build_btn.setEnabled(False)
        self.native_label.setText("Building ...")
        self._worker = FuncWorker(rebuild)
        self._worker.succeeded.connect(self._built)
        self._worker.failed.connect(lambda t: self._built((False, t)))
        self._worker.start()

    def _built(self, result):
        ok, msg = result
        self.native_label.setText(msg)
        self.sha.setEnabled(NATIVE.available)
        self.build_btn.setEnabled(True)
        self.ctrl.config_changed.emit()
