"""A tiny stand-in for PySide6, used only when PySide6 is not installed.

It lets the smoke test import and drive the UI code (views, controller, main window)
so Python-level mistakes are caught. It does NOT check Qt API usage - install
PySide6 and the same test runs against real Qt (offscreen) instead.
"""
import sys
import types


class _Bound:
    def __init__(self):
        self.slots = []

    def connect(self, fn, *a, **k):
        self.slots.append(fn)

    def disconnect(self, *a, **k):
        self.slots = []

    def emit(self, *args):
        for fn in list(self.slots):
            fn(*args)


class Signal:
    def __init__(self, *types_):
        self.name = None

    def __set_name__(self, owner, name):
        self.name = name

    def __get__(self, obj, owner=None):
        if obj is None:
            return self
        return obj.__dict__.setdefault("_signals", {}).setdefault(self.name, _Bound())


class _Any:
    """Absorbs any call or attribute access."""

    def __init__(self, name=""):
        self._name = name

    def __call__(self, *a, **k):
        return _Any(self._name + "()")

    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        return _Any(name)

    def connect(self, *a, **k):
        return None

    def emit(self, *a, **k):
        return None


class _Meta(type):
    def __getattr__(cls, name):
        if name.startswith("__"):
            raise AttributeError(name)
        return _cls(name)


_classes = {}


def _cls(name):
    if name not in _classes:
        _classes[name] = _Meta(name, (Stub,), {})
    return _classes[name]


class Stub(metaclass=_Meta):
    def __init__(self, *a, **k):
        self._st = {"text": "", "checked": False, "value": 0, "items": [], "index": -1, "rows": 0, "cells": {}}
        if a and isinstance(a[0], str):
            self._st["text"] = a[0]

    def __getattr__(self, name):
        if name.startswith("__") or name in ("_st",):
            raise AttributeError(name)
        return _Any(name)

    # text widgets
    def setText(self, t):
        self._st["text"] = str(t)

    def text(self):
        return self._st["text"]

    def setPlainText(self, t):
        self._st["text"] = str(t)

    def appendPlainText(self, t):
        self._st["text"] += str(t) + "\n"

    def toPlainText(self):
        return self._st["text"]

    def clear(self):
        self._st["text"] = ""
        self._st["items"] = []
        self._st["index"] = -1

    # checkable / numeric
    def setChecked(self, v):
        self._st["checked"] = bool(v)

    def isChecked(self):
        return self._st["checked"]

    def setValue(self, v):
        self._st["value"] = v

    def value(self):
        return self._st["value"]

    # combo / list
    def addItem(self, text, data=None):
        self._st["items"].append((text, data))
        if self._st["index"] < 0:
            self._st["index"] = 0

    def addItems(self, texts):
        for t in texts:
            self.addItem(t, t)

    def currentData(self):
        i = self._st["index"]
        return self._st["items"][i][1] if 0 <= i < len(self._st["items"]) else None

    def currentText(self):
        i = self._st["index"]
        return self._st["items"][i][0] if 0 <= i < len(self._st["items"]) else self._st["text"]

    def setCurrentText(self, t):
        for i, (txt, _d) in enumerate(self._st["items"]):
            if txt == t:
                self._st["index"] = i
        self._st["text"] = t

    def setCurrentIndex(self, i):
        self._st["index"] = i

    def currentIndex(self):
        return self._st["index"]

    def findData(self, d):
        for i, (_t, data) in enumerate(self._st["items"]):
            if data == d:
                return i
        return -1

    def count(self):
        return len(self._st["items"])

    # tables
    def setRowCount(self, n):
        self._st["rows"] = n

    def rowCount(self):
        return self._st["rows"]

    def setItem(self, r, c, item):
        self._st["cells"][(r, c)] = item

    def item(self, r, c):
        return self._st["cells"].get((r, c))

    def currentRow(self):
        return max(self._st["index"], 0)

    def selectRow(self, r):
        self._st["index"] = r

    def setCurrentRow(self, r):
        self._st["index"] = r

    def isRunning(self):
        return False

    def findChildren(self, *a):
        return []


class QThread(Stub):
    def start(self):
        self.run()

    def isRunning(self):
        return False


class QTimer(Stub):
    @staticmethod
    def singleShot(ms, fn):
        fn()


class QFileDialog(Stub):
    @staticmethod
    def getSaveFileName(*a, **k):
        return "", ""


class QMessageBox(Stub):
    @staticmethod
    def information(*a, **k):
        return None

    @staticmethod
    def warning(*a, **k):
        return None


class QApplication(Stub):
    _instance = None

    def __init__(self, *a, **k):
        super().__init__()
        QApplication._instance = self

    @staticmethod
    def instance():
        return QApplication._instance or _Any("app")


_SPECIAL = {"Signal": Signal, "QThread": QThread, "QTimer": QTimer, "QFileDialog": QFileDialog,
            "QMessageBox": QMessageBox, "QApplication": QApplication}


class _Module(types.ModuleType):
    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        return _SPECIAL.get(name) or _cls(name)


def install():
    root = _Module("PySide6")
    root.__path__ = []
    sys.modules["PySide6"] = root
    for sub in ("QtCore", "QtGui", "QtWidgets"):
        m = _Module("PySide6." + sub)
        sys.modules["PySide6." + sub] = m
        setattr(root, sub, m)
    return root
