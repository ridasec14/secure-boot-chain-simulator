"""Main window: sidebar navigation, stacked views, status bar."""
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import (QApplication, QFrame, QHBoxLayout, QLabel, QListWidget, QMainWindow, QMessageBox,
                               QPushButton, QStackedWidget, QVBoxLayout, QWidget)

from .. import __version__, catalog
from ..crypto import signing
from ..crypto.native import NATIVE
from . import theme
from .controller import Controller
from .views.analysis_view import AnalysisView
from .views.attacks_view import AttacksView
from .views.boot_view import BootView
from .views.console_view import ConsoleView
from .views.dashboard_view import DashboardView
from .views.disk_view import DiskView
from .views.emulator_view import EmulatorView
from .views.keys_view import KeysView
from .views.metrics_view import MetricsView
from .views.reverse_view import ReverseView
from .views.settings_view import SettingsView


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(f"Secure Boot Chain Simulator v{__version__} - Native Edition")
        self.resize(1360, 860)
        self.ctrl = Controller(self)

        self.dashboard = DashboardView(self.ctrl)
        self.emulator = EmulatorView(self.ctrl)
        self.analysis = AnalysisView(self.ctrl)
        self.boot = BootView(self.ctrl)
        self.attacks = AttacksView(self.ctrl)
        self.keys = KeysView(self.ctrl)
        self.disk = DiskView(self.ctrl)
        self.reverse = ReverseView(self.ctrl)
        self.metrics = MetricsView(self.ctrl)
        self.console = ConsoleView(self.ctrl)
        self.settings = SettingsView(self.ctrl)
        self.pages = [("Dashboard", self.dashboard), ("Boot Monitor", self.boot), ("Attack Simulator", self.attacks),
                      ("Keys & TPM", self.keys), ("Disk Explorer", self.disk), ("Reverse Lab", self.reverse),
                      ("Emulator", self.emulator), ("Analysis", self.analysis), ("Metrics & Reports", self.metrics),
                      ("Console", self.console), ("Settings", self.settings)]

        central = QWidget()
        outer = QHBoxLayout(central)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        side = QFrame()
        side.setObjectName("sidebar")
        side.setFixedWidth(220)
        sl = QVBoxLayout(side)
        title = QLabel("Secure Boot\nChain Simulator")
        title.setObjectName("title")
        sl.addWidget(title)
        sub = QLabel(f"v{__version__}  Native Edition")
        sub.setObjectName("muted")
        sl.addWidget(sub)
        self.nav = QListWidget()
        self.nav.setObjectName("nav")
        for name, _w in self.pages:
            self.nav.addItem(name)
        sl.addWidget(self.nav, 1)
        self.theme_btn = QPushButton("Switch to light theme")
        self.theme_btn.clicked.connect(self._toggle_theme)
        sl.addWidget(self.theme_btn)
        outer.addWidget(side)

        self.stack = QStackedWidget()
        for _name, w in self.pages:
            self.stack.addWidget(w)
        outer.addWidget(self.stack, 1)
        self.setCentralWidget(central)
        self.nav.currentRowChanged.connect(self.stack.setCurrentIndex)
        self.nav.setCurrentRow(0)

        self.state_label = QLabel("IDLE")
        self.native_label = QLabel("")
        self.sig_label = QLabel("signatures: " + signing.mode_name())
        bar = self.statusBar()
        bar.addWidget(self.state_label)
        bar.addPermanentWidget(self.native_label)
        bar.addPermanentWidget(self.sig_label)
        self._refresh_native()

        self.attacks.run_requested.connect(self._start)
        self.dashboard.goto.connect(self._goto)
        self.dashboard.run_all.connect(lambda: self._start(list(catalog.ATTACKS)))
        self.ctrl.boot_event.connect(self.boot.on_event)
        self.ctrl.state_changed.connect(self._state)
        self.ctrl.config_changed.connect(self._refresh_native)
        self.ctrl.message.connect(lambda t: QMessageBox.warning(self, "Secure Boot Chain", t))
        QTimer.singleShot(0, self.ctrl.regenerate_keys)

    def _start(self, attacks):
        if self.ctrl.start(attacks):
            if len(attacks) == 1:
                self.boot.select_attack(attacks[0])
            self._goto("Boot Monitor")

    def _goto(self, name):
        for i, (page_name, _w) in enumerate(self.pages):
            if page_name == name:
                self.nav.setCurrentRow(i)
                return

    def _state(self, state):
        self.state_label.setText(state)

    def _refresh_native(self):
        use = self.ctrl.config["use_native"]
        self.native_label.setText(NATIVE.describe() if use else "native backend disabled in settings (Python)")

    def _toggle_theme(self):
        name = theme.toggle()
        QApplication.instance().setStyleSheet(theme.stylesheet())
        self.theme_btn.setText("Switch to dark theme" if name == "light" else "Switch to light theme")
        for w in self.findChildren(QWidget):
            w.update()
