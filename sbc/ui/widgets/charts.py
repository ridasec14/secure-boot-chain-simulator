"""Custom-painted widgets: stage strip, bar chart, entropy plot."""
from PySide6.QtCore import QRectF
from PySide6.QtGui import QBrush, QColor, QPainter, QPen
from PySide6.QtWidgets import QWidget

from .. import theme


def _text_width(painter, text):
    return painter.fontMetrics().horizontalAdvance(text)


STAGE_SIGNERS = {"s0": ["firmware_key"], "s1": ["firmware_key"], "s2": ["bootloader", "config_key"],
                 "s3": ["config_key"], "s5": ["kernel"], "s6": ["initrd_key"], "s11": ["kernel"], "s12": ["tpm_key"]}
KEY_ORDER = ["firmware_key", "bootloader", "config_key", "kernel", "initrd_key", "tpm_key"]
_RANK = {"idle": 0, "skip": 0, "pass": 1, "run": 1, "warn": 2, "fail": 3}


class ChainGraph(QWidget):
    """Chain of trust: signing keys on top, the 14 stages below, lines show which key verifies which stage."""

    def __init__(self, labels, parent=None):
        super().__init__(parent)
        self.labels = list(labels)
        self.status = {s: "idle" for s in self.labels}
        self.setMinimumHeight(150)

    def set_status(self, sid, status):
        if sid in self.status:
            self.status[sid] = status
            self.update()

    def reset(self):
        self.status = {s: "idle" for s in self.labels}
        self.update()

    def _key_status(self, key):
        worst = "idle"
        for sid, keys in STAGE_SIGNERS.items():
            if key in keys and _RANK.get(self.status.get(sid, "idle"), 0) > _RANK[worst]:
                worst = self.status[sid]
        return worst

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        pal = theme.palette()
        p.fillRect(self.rect(), QColor(pal["bg"]))
        n, gap = max(len(self.labels), 1), 6
        w = (self.width() - gap * (n + 1)) / n
        sh, sy = 34, self.height() - 34 - gap
        kw, kh, ky = min(120.0, (self.width() - 7 * gap) / len(KEY_ORDER)), 28, 10
        kgap = (self.width() - kw * len(KEY_ORDER)) / (len(KEY_ORDER) + 1)
        kx = {k: kgap + i * (kw + kgap) for i, k in enumerate(KEY_ORDER)}
        sx = {sid: gap + i * (w + gap) for i, sid in enumerate(self.labels)}
        for sid, keys in STAGE_SIGNERS.items():
            if sid not in sx:
                continue
            st = self.status[sid]
            color = QColor(theme.status_color(st))
            p.setPen(QPen(color, 2.6 if st == "fail" else 1.4))
            for k in keys:
                p.drawLine(int(kx[k] + kw / 2), ky + kh, int(sx[sid] + w / 2), int(sy))
        for k in KEY_ORDER:
            color = QColor(theme.status_color(self._key_status(k)) if self._key_status(k) != "idle" else pal["accent"])
            fill = QColor(color)
            fill.setAlpha(50)
            p.setPen(QPen(color, 1.5))
            p.setBrush(QBrush(fill))
            p.drawRoundedRect(QRectF(kx[k], ky, kw, kh), 8, 8)
            p.setPen(QPen(QColor(pal["text"])))
            p.drawText(int(kx[k] + (kw - _text_width(p, k)) / 2), int(ky + kh / 2 + 5), k)
        for sid in self.labels:
            st = self.status[sid]
            color = QColor(theme.status_color(st))
            fill = QColor(color)
            fill.setAlpha(60 if st in ("idle", "skip") else 140)
            p.setPen(QPen(color, 1.6))
            p.setBrush(QBrush(fill))
            p.drawRoundedRect(QRectF(sx[sid], sy, w, sh), 6, 6)
            p.setPen(QPen(QColor(pal["text"])))
            p.drawText(int(sx[sid] + (w - _text_width(p, sid)) / 2), int(sy + sh / 2 + 5), sid)
        p.end()


class BarChart(QWidget):
    """Simple labelled vertical bar chart. data: list of (label, value, status_or_color)."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.data = []
        self.title = ""
        self.setMinimumHeight(200)

    def set_data(self, data, title=""):
        self.data, self.title = list(data), title
        self.update()

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        pal = theme.palette()
        p.fillRect(self.rect(), QColor(pal["panel"]))
        p.setPen(QPen(QColor(pal["text"])))
        p.drawText(14, 22, self.title)
        if not self.data:
            p.setPen(QPen(QColor(pal["muted"])))
            p.drawText(14, int(self.height() / 2), "No data yet - run some boots first.")
            p.end()
            return
        left, right, top, bottom = 40, 16, 36, 34
        plot_w, plot_h = self.width() - left - right, self.height() - top - bottom
        vmax = max(max(v for _, v, _ in self.data), 1)
        p.setPen(QPen(QColor(pal["border"])))
        p.drawLine(left, top + plot_h, left + plot_w, top + plot_h)
        n = len(self.data)
        slot = plot_w / n
        bw = min(slot * 0.6, 70)
        for i, (label, value, color) in enumerate(self.data):
            x = left + i * slot + (slot - bw) / 2
            h = plot_h * value / vmax
            c = QColor(theme.status_color(color) if color in ("halted", "clean", "mitigated", "compromised", "pass", "warn", "fail") else color)
            p.setPen(QPen(c))
            p.setBrush(QBrush(c))
            p.drawRoundedRect(QRectF(x, top + plot_h - h, bw, h), 4, 4)
            p.setPen(QPen(QColor(pal["text"])))
            txt = f"{value:g}"
            p.drawText(int(x + (bw - _text_width(p, txt)) / 2), int(top + plot_h - h - 6), txt)
            p.setPen(QPen(QColor(pal["muted"])))
            p.drawText(int(x + (bw - _text_width(p, label)) / 2), int(top + plot_h + 18), label)
        p.end()


OUTCOME_CELL = {"halted": ("", "pass"), "mitigated": ("ok", "run"), "compromised": ("X", "fail"), "clean": ("", "pass")}


class HeatMap(QWidget):
    """Grid of coloured cells: rows are attacks, columns are settings."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.rows, self.cols, self.cells, self.row_labels = [], [], {}, {}
        self.setMinimumHeight(120)

    def set_data(self, rows, cols, cells, row_labels=None):
        """cells[(row, col)] = (text, status)."""
        self.rows, self.cols, self.cells = list(rows), list(cols), dict(cells)
        self.row_labels = dict(row_labels or {})
        self.setMinimumHeight(70 + 22 * len(self.rows))
        self.update()

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        pal = theme.palette()
        p.fillRect(self.rect(), QColor(pal["panel"]))
        if not self.rows:
            p.setPen(QPen(QColor(pal["muted"])))
            p.drawText(14, 30, "Run the analysis to fill the matrix.")
            p.end()
            return
        left, top, rh = 210, 56, 22
        cw = (self.width() - left - 10) / max(len(self.cols), 1)
        for j, col in enumerate(self.cols):
            words = col.split(" ")
            half = (len(words) + 1) // 2
            for k, line in enumerate((" ".join(words[:half]), " ".join(words[half:]))):
                p.setPen(QPen(QColor(pal["muted"])))
                p.drawText(int(left + j * cw + (cw - _text_width(p, line)) / 2), 22 + 16 * k, line)
        for i, row in enumerate(self.rows):
            y = top + i * rh
            p.setPen(QPen(QColor(pal["text"])))
            p.drawText(10, int(y + rh / 2 + 5), self.row_labels.get(row, row))
            for j, col in enumerate(self.cols):
                text, status = self.cells.get((row, col), ("", "idle"))
                color = QColor(theme.status_color(status))
                fill = QColor(color)
                fill.setAlpha(120 if status in ("fail", "warn") else 70)
                p.setPen(QPen(QColor(pal["panel"])))
                p.setBrush(QBrush(fill))
                p.drawRoundedRect(QRectF(left + j * cw + 2, y + 2, cw - 4, rh - 4), 4, 4)
                if text:
                    p.setPen(QPen(QColor(pal["text"])))
                    p.drawText(int(left + j * cw + (cw - _text_width(p, text)) / 2), int(y + rh / 2 + 5), text)
        p.end()


class LineChart(QWidget):
    """Multi-series line chart. series: list of (name, values, colour_key)."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.series, self.xlabels, self.title = [], [], ""
        self.setMinimumHeight(230)

    def set_data(self, series, xlabels, title=""):
        self.series, self.xlabels, self.title = list(series), list(xlabels), title
        self.update()

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        pal = theme.palette()
        p.fillRect(self.rect(), QColor(pal["panel"]))
        p.setPen(QPen(QColor(pal["text"])))
        p.drawText(14, 22, self.title)
        if not self.series or not self.xlabels:
            p.setPen(QPen(QColor(pal["muted"])))
            p.drawText(14, int(self.height() / 2), "No data yet.")
            p.end()
            return
        left, right, top, bottom = 70, 16, 40, 34
        w, h = self.width() - left - right, self.height() - top - bottom
        vmax = max(max(v) for _, v, _ in self.series) or 1
        n = len(self.xlabels)
        xs = [left + (w * i / max(n - 1, 1)) for i in range(n)]
        p.setPen(QPen(QColor(pal["border"])))
        for frac in (0, 0.5, 1):
            y = top + h - h * frac
            p.drawLine(left, int(y), left + w, int(y))
            p.setPen(QPen(QColor(pal["muted"])))
            p.drawText(6, int(y) + 4, f"{vmax * frac:,.0f}")
            p.setPen(QPen(QColor(pal["border"])))
        for i, lab in enumerate(self.xlabels):
            p.setPen(QPen(QColor(pal["muted"])))
            p.drawText(int(xs[i] - _text_width(p, lab) / 2), self.height() - 12, lab)
        lx = left
        for name, vals, ckey in self.series:
            color = QColor(pal.get(ckey, ckey))
            p.setPen(QPen(color, 2.2))
            pts = [(xs[i], top + h - h * (v / vmax)) for i, v in enumerate(vals)]
            for a, b in zip(pts, pts[1:]):
                p.drawLine(int(a[0]), int(a[1]), int(b[0]), int(b[1]))
            p.setBrush(QBrush(color))
            for x, y in pts:
                p.drawEllipse(QRectF(x - 3.5, y - 3.5, 7, 7))
            p.drawLine(int(lx), 30, int(lx + 18), 30)
            p.setPen(QPen(QColor(pal["text"])))
            p.drawText(int(lx + 24), 34, name)
            lx += 40 + _text_width(p, name)
        p.end()


class EntropyPlot(QWidget):
    """Line plot of Shannon entropy (0..8 bits per byte) with a threshold line."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.points = []
        self.threshold = 7.4
        self.window = 512
        self.setMinimumHeight(220)

    def set_profile(self, points, threshold=7.4, window=512):
        self.points, self.threshold, self.window = list(points), threshold, window
        self.update()

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        pal = theme.palette()
        p.fillRect(self.rect(), QColor(pal["panel"]))
        left, right, top, bottom = 44, 16, 16, 28
        w, h = self.width() - left - right, self.height() - top - bottom

        def y_of(e):
            return top + h - h * (e / 8.0)

        p.setPen(QPen(QColor(pal["border"])))
        for e in (0, 2, 4, 6, 8):
            p.drawLine(left, int(y_of(e)), left + w, int(y_of(e)))
            p.setPen(QPen(QColor(pal["muted"])))
            p.drawText(8, int(y_of(e)) + 4, str(e))
            p.setPen(QPen(QColor(pal["border"])))
        p.setPen(QPen(QColor(pal["warn"]), 1.2))
        p.drawLine(left, int(y_of(self.threshold)), left + w, int(y_of(self.threshold)))
        if len(self.points) >= 1:
            last_off = self.points[-1][0] + self.window
            xs = lambda off: left + w * off / max(last_off, 1)  # noqa: E731
            prev = None
            for off, e in self.points:
                pt = (xs(off + self.window / 2), y_of(e))
                col = QColor(pal["fail"] if e >= self.threshold else pal["accent"])
                p.setPen(QPen(col, 2))
                if prev is not None:
                    p.drawLine(int(prev[0]), int(prev[1]), int(pt[0]), int(pt[1]))
                p.setBrush(QBrush(col))
                p.drawEllipse(QRectF(pt[0] - 3, pt[1] - 3, 6, 6))
                prev = pt
        else:
            p.setPen(QPen(QColor(pal["muted"])))
            p.drawText(left + 10, int(top + h / 2), "File too small for an entropy profile.")
        p.setPen(QPen(QColor(pal["muted"])))
        p.drawText(left, self.height() - 8, "byte offset ->     red = above threshold (possible encrypted implant)")
        p.end()
