"""Lightweight custom QPainter charts (zero extra chart-library dependencies)."""

from __future__ import annotations

from typing import Dict, List, Tuple

from PyQt6.QtCore import QRectF, Qt
from PyQt6.QtGui import QColor, QFont, QPainter, QPen
from PyQt6.QtWidgets import QSizePolicy, QWidget

_SEV_PALETTE = [
    ("Critical", "#EF4444"),
    ("High", "#F97316"),
    ("Medium", "#EAB308"),
    ("Low", "#3B82F6"),
    ("Info", "#64748B"),
]


class SeverityDonutChart(QWidget):
    """Donut chart displaying active unique findings by severity with clean empty state."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._counts: Dict[str, int] = {k: 0 for k, _ in _SEV_PALETTE}
        self.setMinimumSize(220, 170)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

    def set_counts(self, counts: Dict[str, int]) -> None:
        self._counts = {k: int(counts.get(k, 0)) for k, _ in _SEV_PALETTE}
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.fillRect(self.rect(), QColor("#0B1220"))

        total = sum(self._counts.values())
        w, h = self.width(), self.height()
        ring_size = max(80, min(h - 32, int(w * 0.48)))
        ring_rect = QRectF(18, (h - ring_size) / 2, ring_size, ring_size)
        thickness = max(14, int(ring_size * 0.22))

        if total == 0:
            pen = QPen(QColor("#1E293B"), thickness)
            p.setPen(pen)
            p.drawEllipse(ring_rect.adjusted(thickness / 2, thickness / 2, -thickness / 2, -thickness / 2))
            p.setPen(QColor("#94A3B8"))
            p.setFont(QFont("sans-serif", 10, QFont.Weight.DemiBold))
            p.drawText(ring_rect, Qt.AlignmentFlag.AlignCenter, "0\nFindings")
        else:
            start_angle = 90 * 16
            draw_rect = ring_rect.adjusted(thickness / 2, thickness / 2, -thickness / 2, -thickness / 2)
            for name, hex_color in _SEV_PALETTE:
                val = self._counts.get(name, 0)
                if val <= 0:
                    continue
                span = -int(round((val / total) * 360 * 16))
                pen = QPen(QColor(hex_color), thickness, Qt.PenStyle.SolidLine, Qt.PenCapStyle.FlatCap)
                p.setPen(pen)
                p.drawArc(draw_rect, start_angle, span)
                start_angle += span

            p.setPen(QColor("#F8FAFC"))
            p.setFont(QFont("sans-serif", 13, QFont.Weight.Bold))
            p.drawText(ring_rect, Qt.AlignmentFlag.AlignCenter, f"{total}\nUnique")

        # Legend on right side
        lx = int(ring_rect.right()) + 24
        ly = max(18, int((h - len(_SEV_PALETTE) * 22) / 2))
        p.setFont(QFont("sans-serif", 9))
        for idx, (name, hex_color) in enumerate(_SEV_PALETTE):
            y = ly + idx * 22
            p.fillRect(QRectF(lx, y + 4, 10, 10), QColor(hex_color))
            p.setPen(QColor("#CBD5E1"))
            p.drawText(lx + 16, y + 13, f"{name}: {self._counts.get(name, 0)}")


class TrendBarChart(QWidget):
    """Stacked vertical bar chart showing unique findings trend across saved scans."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._series: List[Tuple[str, Dict[str, int]]] = []
        self.setMinimumSize(260, 170)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

    def set_series(self, series: List[Tuple[str, Dict[str, int]]]) -> None:
        self._series = list(series[-8:])
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.fillRect(self.rect(), QColor("#0B1220"))

        if not self._series:
            p.setPen(QColor("#64748B"))
            p.setFont(QFont("sans-serif", 10))
            p.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, "No scan history yet — run scans to track trends")
            return

        w, h = self.width(), self.height()
        pad_l, pad_r, pad_t, pad_b = 34, 14, 18, 30
        plot_w = max(40, w - pad_l - pad_r)
        plot_h = max(40, h - pad_t - pad_b)

        max_total = max((sum(counts.values()) for _, counts in self._series), default=1) or 1
        p.setPen(QPen(QColor("#1E293B"), 1))
        p.drawLine(pad_l, pad_t + plot_h, pad_l + plot_w, pad_t + plot_h)

        n = len(self._series)
        slot_w = plot_w / max(1, n)
        bar_w = max(14, min(42, slot_w * 0.56))

        p.setFont(QFont("sans-serif", 8))
        for idx, (label, counts) in enumerate(self._series):
            cx = pad_l + idx * slot_w + (slot_w - bar_w) / 2
            cur_y = pad_t + plot_h
            total = sum(counts.values())
            for sev, hex_color in reversed(_SEV_PALETTE):
                val = int(counts.get(sev, 0))
                if val <= 0:
                    continue
                seg_h = max(2, int((val / max_total) * plot_h))
                cur_y -= seg_h
                p.fillRect(QRectF(cx, cur_y, bar_w, seg_h), QColor(hex_color))

            p.setPen(QColor("#E2E8F0"))
            p.drawText(QRectF(cx - 8, max(2, cur_y - 16), bar_w + 16, 14), Qt.AlignmentFlag.AlignCenter, str(total))
            p.setPen(QColor("#94A3B8"))
            short_lbl = label if len(label) <= 10 else label[:10]
            p.drawText(QRectF(cx - 12, pad_t + plot_h + 6, bar_w + 24, 18), Qt.AlignmentFlag.AlignCenter, short_lbl)
