"""Application entry for the desktop interface."""
import sys

from PySide6.QtWidgets import QApplication

from . import theme
from .main_window import MainWindow


def main():
    app = QApplication(sys.argv)
    app.setApplicationName("Secure Boot Chain Simulator")
    app.setStyleSheet(theme.stylesheet())
    win = MainWindow()
    win.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
