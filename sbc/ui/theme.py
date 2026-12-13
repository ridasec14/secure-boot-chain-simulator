"""Dark and light themes (QSS) and the colour palette shared by custom widgets."""

DARK = dict(bg="#0f1722", panel="#16202e", panel2="#1c2a3b", border="#2b3b50", text="#e6edf5",
            muted="#8fa1b6", accent="#2ec4b6", accent2="#4f8cff", ok="#3ecf8e", warn="#f5b942",
            fail="#ef5b5b", skip="#5b6b80", select="#23405e", code_bg="#0b121b")
LIGHT = dict(bg="#f4f6fa", panel="#ffffff", panel2="#eaeff6", border="#cfd8e3", text="#14304f",
             muted="#5b6b80", accent="#0e7c86", accent2="#2f6db5", ok="#1a8a52", warn="#b97a00",
             fail="#c73a3a", skip="#8a97a8", select="#d6e6f7", code_bg="#f7f9fc")

_state = {"name": "dark"}


def name():
    return _state["name"]


def set_theme(theme_name):
    if theme_name not in ("dark", "light"):
        raise ValueError(theme_name)
    _state["name"] = theme_name


def toggle():
    set_theme("light" if _state["name"] == "dark" else "dark")
    return _state["name"]


def palette():
    return DARK if _state["name"] == "dark" else LIGHT


def status_color(status):
    p = palette()
    return {"pass": p["ok"], "ok": p["ok"], "warn": p["warn"], "fail": p["fail"], "run": p["accent2"],
            "skip": p["skip"], "idle": p["skip"], "halted": p["ok"], "clean": p["ok"],
            "mitigated": p["accent2"], "compromised": p["fail"]}.get(status, p["muted"])


def stylesheet():
    p = palette()
    return f"""
* {{ font-family: "Segoe UI", "Helvetica Neue", Arial, sans-serif; font-size: 13px; }}
QWidget {{ background-color: {p['bg']}; color: {p['text']}; }}
QLabel {{ background: transparent; }}
QLabel#title {{ font-size: 18px; font-weight: 600; color: {p['accent']}; }}
QLabel#heading {{ font-size: 16px; font-weight: 600; }}
QLabel#muted {{ color: {p['muted']}; }}
QFrame#sidebar {{ background-color: {p['panel']}; border-right: 1px solid {p['border']}; }}
QListWidget#nav {{ background: transparent; border: none; outline: none; }}
QListWidget#nav::item {{ padding: 10px 14px; border-radius: 6px; margin: 2px 8px; }}
QListWidget#nav::item:selected {{ background-color: {p['select']}; color: {p['text']}; }}
QListWidget#nav::item:hover {{ background-color: {p['panel2']}; }}
QPushButton {{ background-color: {p['panel2']}; border: 1px solid {p['border']}; border-radius: 6px; padding: 7px 14px; }}
QPushButton:hover {{ border-color: {p['accent']}; }}
QPushButton:disabled {{ color: {p['muted']}; }}
QPushButton#primary {{ background-color: {p['accent']}; color: #04201d; border: none; font-weight: 600; }}
QPushButton#primary:disabled {{ background-color: {p['skip']}; color: {p['bg']}; }}
QTableWidget {{ background-color: {p['panel']}; alternate-background-color: {p['panel2']}; gridline-color: {p['border']};
    border: 1px solid {p['border']}; border-radius: 6px; selection-background-color: {p['select']}; selection-color: {p['text']}; }}
QHeaderView::section {{ background-color: {p['panel2']}; color: {p['muted']}; padding: 6px; border: none;
    border-bottom: 1px solid {p['border']}; font-weight: 600; }}
QPlainTextEdit, QTextEdit, QLineEdit {{ background-color: {p['code_bg']}; border: 1px solid {p['border']}; border-radius: 6px;
    padding: 4px; font-family: Consolas, "Courier New", monospace; font-size: 12px; }}
QComboBox, QSpinBox {{ background-color: {p['panel2']}; border: 1px solid {p['border']}; border-radius: 6px; padding: 5px 8px; }}
QComboBox QAbstractItemView {{ background-color: {p['panel']}; selection-background-color: {p['select']}; }}
QTabWidget::pane {{ border: 1px solid {p['border']}; border-radius: 6px; top: -1px; }}
QTabBar::tab {{ background-color: {p['panel']}; padding: 8px 16px; border: 1px solid {p['border']}; border-bottom: none;
    border-top-left-radius: 6px; border-top-right-radius: 6px; margin-right: 2px; color: {p['muted']}; }}
QTabBar::tab:selected {{ background-color: {p['panel2']}; color: {p['text']}; }}
QCheckBox {{ spacing: 8px; background: transparent; }}
QGroupBox {{ border: 1px solid {p['border']}; border-radius: 8px; margin-top: 14px; padding-top: 10px; }}
QGroupBox::title {{ subcontrol-origin: margin; left: 12px; padding: 0 6px; color: {p['accent']}; }}
QFrame#card {{ background-color: {p['panel']}; border: 1px solid {p['border']}; border-radius: 10px; }}
QFrame#card QLabel {{ background: transparent; }}
QLabel#kpi {{ font-size: 28px; font-weight: 700; color: {p['accent']}; }}
QSplitter::handle {{ background-color: {p['border']}; }}
QStatusBar {{ background-color: {p['panel']}; border-top: 1px solid {p['border']}; }}
QStatusBar QLabel {{ padding: 0 10px; }}
QScrollBar:vertical {{ background: {p['bg']}; width: 12px; }}
QScrollBar::handle:vertical {{ background: {p['border']}; border-radius: 5px; min-height: 24px; }}
QScrollBar:horizontal {{ background: {p['bg']}; height: 12px; }}
QScrollBar::handle:horizontal {{ background: {p['border']}; border-radius: 5px; min-width: 24px; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
"""
