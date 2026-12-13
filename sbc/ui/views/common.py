"""Small helpers shared by the views."""
from PySide6.QtGui import QColor, QFont
from PySide6.QtWidgets import QAbstractItemView, QHeaderView, QLabel, QPlainTextEdit, QTableWidget, QTableWidgetItem


def make_table(headers, stretch_col=None):
    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.verticalHeader().setVisible(False)
    t.setAlternatingRowColors(True)
    t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    t.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    t.setShowGrid(False)
    header = t.horizontalHeader()
    for i in range(len(headers)):
        header.setSectionResizeMode(i, QHeaderView.ResizeMode.ResizeToContents)
    if stretch_col is not None:
        header.setSectionResizeMode(stretch_col, QHeaderView.ResizeMode.Stretch)
    return t


def set_cell(table, row, col, text, color=None):
    item = QTableWidgetItem(str(text))
    if color:
        item.setForeground(QColor(color))
    table.setItem(row, col, item)
    return item


def mono_font(size=10):
    f = QFont("Consolas", size)
    f.setStyleHint(QFont.StyleHint.Monospace)
    return f


def text_box(read_only=True):
    box = QPlainTextEdit()
    box.setReadOnly(read_only)
    box.setFont(mono_font())
    box.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
    return box


def title_label(text, name="heading"):
    lbl = QLabel(text)
    lbl.setObjectName(name)
    return lbl
