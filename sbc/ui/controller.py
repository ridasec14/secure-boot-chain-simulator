"""Glue between the simulation core and the widgets (Qt signals, worker threads)."""
from PySide6.QtCore import QObject, QThread, Signal

from .. import config as cfgmod
from ..simulation.engine import Simulation


class FuncWorker(QThread):
    """Run a function off the GUI thread."""
    succeeded = Signal(object)
    failed = Signal(str)

    def __init__(self, fn, parent=None):
        super().__init__(parent)
        self._fn = fn

    def run(self):
        try:
            self.succeeded.emit(self._fn())
        except Exception as exc:  # noqa: BLE001 - shown to the user
            self.failed.emit(str(exc))


class BootWorker(QThread):
    event = Signal(object)
    done = Signal(object)
    failed = Signal(str)

    def __init__(self, sim, attacks, delay, parent=None):
        super().__init__(parent)
        self._sim, self._attacks, self._delay = sim, list(attacks), delay

    def run(self):
        results = []
        try:
            for attack in self._attacks:
                results.append(self._sim.run(attack, on_event=self.event.emit, delay=self._delay))
        except Exception as exc:  # noqa: BLE001
            self.failed.emit(str(exc))
        self.done.emit(results)


class Controller(QObject):
    boot_event = Signal(object)
    boot_finished = Signal(object)
    history_changed = Signal()
    config_changed = Signal()
    keys_changed = Signal()
    state_changed = Signal(str)
    message = Signal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.sim = Simulation(cfgmod.new_config())
        self.history = []
        self.running = False
        self._worker = None
        self._keyworker = None

    # ---- configuration ----------------------------------------------------
    @property
    def config(self):
        return self.sim.config

    def set_config(self, key, value):
        if self.running:
            return False
        self.sim.set_config(**{key: value})
        self.config_changed.emit()
        return True

    # ---- keys -----------------------------------------------------------------
    def regenerate_keys(self):
        if self._keyworker is not None and self._keyworker.isRunning():
            return
        self.state_changed.emit("GENERATING KEYS")
        self._keyworker = FuncWorker(self.sim.regenerate_keys)
        self._keyworker.succeeded.connect(self._keys_ready)
        self._keyworker.failed.connect(self._keys_failed)
        self._keyworker.start()

    def _keys_ready(self, _ks):
        self.state_changed.emit("IDLE" if not self.running else "RUNNING")
        self.keys_changed.emit()

    def _keys_failed(self, text):
        self.state_changed.emit("IDLE")
        self.message.emit("Key generation failed: " + text)

    def keys_ready(self):
        return self.sim.keystore is not None and self.sim.keystore.algo == self.sim.config["sig_algo"]

    # ---- boots ----------------------------------------------------------------
    def start(self, attacks):
        if self.running or not attacks:
            return False
        if self._keyworker is not None and self._keyworker.isRunning():
            self.message.emit("Keys are still being generated - try again in a moment.")
            return False
        delay = 0.03 if self.config["realistic_delay"] else 0.0
        if len(attacks) > 1:
            delay = delay / 3
        self.running = True
        self.state_changed.emit("RUNNING")
        self._worker = BootWorker(self.sim, attacks, delay)
        self._worker.event.connect(self.boot_event.emit)
        self._worker.done.connect(self._finished)
        self._worker.failed.connect(lambda t: self.message.emit("Boot failed: " + t))
        self._worker.start()
        return True

    def _finished(self, results):
        self.running = False
        self.history.extend(results)
        self.state_changed.emit("IDLE")
        self.boot_finished.emit(results)
        self.history_changed.emit()
        self.keys_changed.emit()

    def last_by_attack(self):
        out = {}
        for r in self.history:
            out[r.attack] = r
        return out
