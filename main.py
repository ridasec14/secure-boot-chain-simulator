"""Secure Boot Chain Simulator v5.0 - Native Edition.

    python main.py            start the desktop application (needs PySide6)
    python main.py --cli ...  command line mode, e.g.  python main.py --cli --all
"""
import sys


def run():
    if len(sys.argv) > 1 and sys.argv[1] == "--cli":
        from sbc.cli import main as cli_main
        return cli_main(sys.argv[2:])
    try:
        from PySide6 import QtCore, QtGui, QtWidgets  # noqa: F401
    except ImportError as exc:
        print(f"The Qt part of PySide6 could not be loaded ({exc}).")
        print("Fix (Linux, inside the project folder):")
        print("    python3 -m venv .venv && . .venv/bin/activate")
        print("    pip install --force-reinstall -r requirements.txt")
        print("    (Kali/Debian may also need: sudo apt install python3-venv libxcb-cursor0 libegl1)")
        print("Fix (Windows):  pip install --force-reinstall -r requirements.txt")
        print("The command line mode needs no Qt:  python main.py --cli --all")
        return 1
    from sbc.ui.app import main as ui_main
    return ui_main()


if __name__ == "__main__":
    sys.exit(run())
