"""Keys and TPM: key hierarchy, signature mode, PCR measurement chain."""
from PySide6.QtWidgets import QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget

from ...crypto import signing, tpm
from ...crypto.keystore import KEY_DEFS
from ...crypto.native import NATIVE
from .. import theme
from .common import make_table, set_cell, title_label


class KeysView(QWidget):
    def __init__(self, ctrl, parent=None):
        super().__init__(parent)
        self.ctrl = ctrl
        root = QVBoxLayout(self)
        root.addWidget(title_label("Keys & TPM"))
        self.info = QLabel("")
        self.info.setObjectName("muted")
        root.addWidget(self.info)
        row = QHBoxLayout()
        self.regen = QPushButton("Regenerate key hierarchy")
        self.regen.clicked.connect(ctrl.regenerate_keys)
        row.addWidget(self.regen)
        row.addStretch(1)
        root.addLayout(row)

        self.key_table = make_table(["Key", "Description", "Algorithm", "Fingerprint (SHA-256)", "Uses", "Status"], stretch_col=3)
        root.addWidget(self.key_table, 2)

        root.addWidget(title_label("PCR measurement chain (clean boot)"))
        self.pcr_table = make_table(["Measured artefact", "SHA-256 of artefact", "PCR after extend"], stretch_col=2)
        root.addWidget(self.pcr_table, 2)
        self.sealed = QLabel("")
        self.sealed.setObjectName("muted")
        root.addWidget(self.sealed)
        ctrl.keys_changed.connect(self.refresh)
        ctrl.config_changed.connect(self.refresh)
        self.refresh()

    def refresh(self):
        ks = self.ctrl.sim.keystore
        cfg = self.ctrl.config
        self.info.setText(f"Signature mode: {signing.mode_name()}    |    configured algorithm: {cfg['sig_algo']}    |    {NATIVE.describe()}")
        self.regen.setEnabled(not self.ctrl.running)
        self.key_table.setRowCount(0)
        self.pcr_table.setRowCount(0)
        if ks is None or ks.algo != cfg["sig_algo"]:
            self.sealed.setText("Keys are being generated ...")
            return
        trust = ks.export_trust(cfg["dbx_enabled"])
        self.key_table.setRowCount(len(KEY_DEFS))
        for r, (kid, desc) in enumerate(KEY_DEFS):
            kp = ks.keys[kid]
            fp = kp.fingerprint
            revoked = trust.is_revoked(kid)
            set_cell(self.key_table, r, 0, kid)
            set_cell(self.key_table, r, 1, desc)
            set_cell(self.key_table, r, 2, kp.algo)
            set_cell(self.key_table, r, 3, ":".join(fp[i:i + 4] for i in range(0, 32, 4)))
            set_cell(self.key_table, r, 4, kp.uses)
            set_cell(self.key_table, r, 5, "REVOKED (dbx)" if revoked else "active",
                     theme.status_color("fail" if revoked else "pass"))
        try:
            ctx = self.ctrl.sim.new_context("none")
            entries = tpm.decode_eventlog(ctx.image.read("tpm.eventlog"))
            chain = tpm.pcr_chain([d for _, d in entries], cfg["use_native"])
            self.pcr_table.setRowCount(len(entries))
            for r, ((name, digest), pcr) in enumerate(zip(entries, chain)):
                set_cell(self.pcr_table, r, 0, name)
                set_cell(self.pcr_table, r, 1, digest.hex())
                set_cell(self.pcr_table, r, 2, pcr.hex())
            self.sealed.setText("Sealed PCR value: " + ctx.trust.sealed_pcr.hex())
        except Exception as exc:  # noqa: BLE001 - never crash the UI on a refresh
            self.sealed.setText("Could not build the measurement chain: " + str(exc))
