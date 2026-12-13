"""Small command console for the native layer and crypto helpers."""
from PySide6.QtWidgets import QLineEdit, QVBoxLayout, QWidget

from ... import catalog
from ...crypto import hashing, merkle, tpm
from ...crypto.native import NATIVE
from .common import text_box, title_label

HELP = """commands:
  help                      this text
  native                    state of the assembly backend
  selftest                  run the assembly self-test
  cpu                       CPU features reported by the CPUID routine
  hash <algo> <text>        digest of text (SHA-256 uses the assembly code when available)
  ct <a> <b>                constant-time equality of two strings
  naive <a> <b>             early-exit comparison: how many leading bytes match
  fletcher <text>           Fletcher-16 checksum (assembly)
  merkle <t1> <t2> ...      Merkle root of the given text blocks
  pcr <t1> <t2> ...         PCR chain: extend with SHA-256 of each text
  attacks                   list scenario ids
  clear                     clear the screen"""


def run_command(line, config):
    """Execute one console line and return the output text (no Qt needed)."""
    parts = line.strip().split()
    if not parts:
        return ""
    cmd, args = parts[0].lower(), parts[1:]
    nat = config.get("use_native", True)
    try:
        if cmd == "help":
            return HELP
        if cmd == "native":
            return NATIVE.describe()
        if cmd == "selftest":
            ok, msg = NATIVE.self_test()
            return "self-test OK" if ok else "self-test FAILED: " + msg
        if cmd == "cpu":
            return "\n".join(f"{k}: {'yes' if v else 'no'}" for k, v in NATIVE.cpu_features().items())
        if cmd == "hash" and len(args) >= 2:
            return hashing.hexdigest(" ".join(args[1:]).encode(), args[0], nat)
        if cmd == "ct" and len(args) == 2:
            return "equal" if NATIVE.ct_equal(args[0].encode(), args[1].encode(), nat) else "different"
        if cmd == "naive" and len(args) == 2:
            return f"{NATIVE.naive_match_len(args[0].encode(), args[1].encode(), nat)} leading bytes match"
        if cmd == "fletcher" and args:
            return f"0x{NATIVE.fletcher16(' '.join(args).encode(), nat):04x}"
        if cmd == "merkle" and args:
            return merkle.merkle_root([a.encode() for a in args], "SHA-256", nat).hex()
        if cmd == "pcr" and args:
            chain = tpm.pcr_chain([hashing.digest(a.encode(), "SHA-256", nat) for a in args], nat)
            return "\n".join(f"PCR after {a}: {p.hex()}" for a, p in zip(args, chain))
        if cmd == "attacks":
            return "\n".join(catalog.ATTACKS)
    except ValueError as exc:
        return "error: " + str(exc)
    return "unknown or incomplete command (type help)"


class ConsoleView(QWidget):
    def __init__(self, ctrl, parent=None):
        super().__init__(parent)
        self.ctrl = ctrl
        root = QVBoxLayout(self)
        root.addWidget(title_label("Console"))
        self.out = text_box()
        self.out.setPlainText("Secure Boot Chain console - type help\n")
        root.addWidget(self.out, 1)
        self.inp = QLineEdit()
        self.inp.setPlaceholderText("type a command and press Enter")
        self.inp.returnPressed.connect(self._enter)
        root.addWidget(self.inp)

    def _enter(self):
        line = self.inp.text()
        self.inp.clear()
        if line.strip().lower() == "clear":
            self.out.clear()
            return
        self.out.appendPlainText("> " + line)
        text = run_command(line, self.ctrl.config)
        if text:
            self.out.appendPlainText(text)
