"""Self-contained dismissible dialogs for session comparison and network topology visualization."""

from __future__ import annotations

import math
from typing import List, Optional

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QBrush, QColor, QFont, QKeySequence, QPainter, QPen, QShortcut
from PyQt6.QtWidgets import (
    QComboBox,
    QDialog,
    QGraphicsEllipseItem,
    QGraphicsLineItem,
    QGraphicsScene,
    QGraphicsTextItem,
    QGraphicsView,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from netscope.core.findings import compute_accurate_metrics
from netscope.models import ScanSession
from netscope.services.history_store import compare_sessions
from netscope.utils.device_classifier import classify_device

_GRADE_COLORS = {
    "A": "#34D399",
    "B": "#6EE7B7",
    "C": "#FBBF24",
    "D": "#F97316",
    "F": "#EF4444",
}

_TYPE_COLORS = {
    "Router / AP": "#38BDF8",
    "NAS / Storage": "#A78BFA",
    "Camera / NVR": "#F472B6",
    "Printer": "#FBBF24",
    "IoT / Smart Home": "#34D399",
    "Server / VM": "#60A5FA",
    "Computer": "#818CF8",
    "Unknown": "#94A3B8",
}

_DIALOG_FLAGS = (
    Qt.WindowType.Dialog
    | Qt.WindowType.WindowTitleHint
    | Qt.WindowType.WindowCloseButtonHint
    | Qt.WindowType.WindowMaximizeButtonHint
    | Qt.WindowType.WindowMinimizeButtonHint
)


def _center_on_parent(dialog: QDialog, parent: Optional[QWidget]) -> None:
    """Center a dialog cleanly over its parent window when visible."""
    if parent is None:
        return
    parent_geo = parent.frameGeometry()
    dialog_geo = dialog.frameGeometry()
    dialog_geo.moveCenter(parent_geo.center())
    dialog.move(dialog_geo.topLeft())


def _build_dialog_header(title: str, on_close) -> QHBoxLayout:
    """Build a prominent in-dialog header with a top-right [× Close] dismiss button."""
    row = QHBoxLayout()
    row.setSpacing(8)
    title_lbl = QLabel(title)
    title_lbl.setStyleSheet("font-size: 15px; font-weight: 700; color: #F8FAFC;")
    row.addWidget(title_lbl, stretch=1)

    close_top_btn = QPushButton("× Close")
    close_top_btn.setToolTip("Close dialog (Esc)")
    close_top_btn.setFixedHeight(28)
    close_top_btn.setStyleSheet(
        "QPushButton { background-color: #1E293B; border: 1px solid #475569; "
        "border-radius: 6px; padding: 2px 10px; color: #F1F5F9; font-weight: 600; } "
        "QPushButton:hover { background-color: #991B1B; border-color: #DC2626; color: #FFFFFF; }"
    )
    close_top_btn.clicked.connect(on_close)
    row.addWidget(close_top_btn)
    return row


def _build_dialog_footer(on_close) -> QHBoxLayout:
    """Build a bottom-right footer row containing a dedicated Close button."""
    row = QHBoxLayout()
    hint = QLabel("Press Esc to close")
    hint.setStyleSheet("color: #64748B; font-size: 11px;")
    row.addWidget(hint, stretch=1)

    close_btn = QPushButton("Close")
    close_btn.setMinimumWidth(96)
    close_btn.setToolTip("Close dialog (Esc)")
    close_btn.clicked.connect(on_close)
    row.addWidget(close_btn)
    return row


class CompareSessionsDialog(QDialog):
    """Compare two saved ScanSessions and show added/removed hosts and port diffs."""

    def __init__(self, sessions: List[ScanSession], parent=None) -> None:
        super().__init__(parent)
        self.setWindowFlags(_DIALOG_FLAGS)
        self.setWindowTitle("Compare Scan Sessions")
        self.resize(740, 520)
        self._sessions = sessions

        self._esc_shortcut = QShortcut(QKeySequence(Qt.Key.Key_Escape), self)
        self._esc_shortcut.activated.connect(self.close)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(10)

        layout.addLayout(_build_dialog_header("Compare Scan Sessions", self.close))

        row = QHBoxLayout()
        self.older_combo = QComboBox()
        self.newer_combo = QComboBox()
        for s in sessions:
            self.older_combo.addItem(s.summary_label)
            self.newer_combo.addItem(s.summary_label)
        if len(sessions) >= 2:
            self.older_combo.setCurrentIndex(1)
            self.newer_combo.setCurrentIndex(0)

        row.addWidget(QLabel("Baseline:"))
        row.addWidget(self.older_combo, stretch=1)
        row.addWidget(QLabel("Compare to:"))
        row.addWidget(self.newer_combo, stretch=1)
        btn = QPushButton("Compare")
        btn.setObjectName("PrimaryBtn")
        btn.clicked.connect(self._render_diff)
        row.addWidget(btn)
        layout.addLayout(row)

        self.browser = QTextBrowser()
        layout.addWidget(self.browser, stretch=1)
        layout.addLayout(_build_dialog_footer(self.close))
        self._render_diff()
        _center_on_parent(self, parent)

    def _render_diff(self) -> None:
        i_old = self.older_combo.currentIndex()
        i_new = self.newer_combo.currentIndex()
        if i_old < 0 or i_new < 0 or len(self._sessions) < 1:
            self.browser.setHtml("<p>Need at least two saved sessions to compare.</p>")
            return

        diff = compare_sessions(self._sessions[i_old], self._sessions[i_new])
        parts = [
            f"<h3>Baseline: {diff['older_label']}</h3>",
            f"<h3>Current: {diff['newer_label']}</h3>",
            f"<h4>Added Hosts ({len(diff['added_hosts'])})</h4>",
            "<ul>" + "".join(f"<li style='color:#34D399'>+ {ip}</li>" for ip in diff["added_hosts"]) + "</ul>"
            if diff["added_hosts"] else "<p style='color:#94A3B8'>None</p>",
            f"<h4>Removed Hosts ({len(diff['removed_hosts'])})</h4>",
            "<ul>" + "".join(f"<li style='color:#F87171'>- {ip}</li>" for ip in diff["removed_hosts"]) + "</ul>"
            if diff["removed_hosts"] else "<p style='color:#94A3B8'>None</p>",
            f"<h4>Changed Open Ports ({len(diff['changed_ports'])})</h4>",
        ]
        if diff["changed_ports"]:
            parts.append("<ul>")
            for ip, delta in diff["changed_ports"].items():
                add_s = f"+{', '.join(delta['added'])}" if delta["added"] else ""
                rem_s = f"-{', '.join(delta['removed'])}" if delta["removed"] else ""
                sep = " | " if (add_s and rem_s) else ""
                parts.append(f"<li><b>{ip}</b>: {add_s}{sep}{rem_s}</li>")
            parts.append("</ul>")
        else:
            parts.append("<p style='color:#94A3B8'>No open-port changes between matching hosts.</p>")

        self.browser.setHtml("\n".join(parts))


class TopologyDialog(QDialog):
    """Non-modal, dismissible centered radial network topology overlay."""

    def __init__(self, session: ScanSession, parent=None) -> None:
        super().__init__(parent)
        self.setWindowFlags(_DIALOG_FLAGS)
        self.setModal(False)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose, False)
        target_label = session.target or session.interface or "Session"
        self.setWindowTitle(f"Network Topology — {target_label}")
        self.resize(920, 680)
        self.setMinimumSize(620, 440)

        self._esc_shortcut = QShortcut(QKeySequence(Qt.Key.Key_Escape), self)
        self._esc_shortcut.activated.connect(self.close)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(10)

        layout.addLayout(_build_dialog_header(f"Network Topology — {target_label}", self.close))

        legend = QLabel(
            "Solid edge = Active discovery  |  Dashed edge = Passive ARP/DHCP/mDNS observation  |  Hover nodes for details"
        )
        legend.setStyleSheet("color: #94A3B8; font-size: 11px;")
        layout.addWidget(legend)

        scene = QGraphicsScene(self)
        scene.setBackgroundBrush(QBrush(QColor("#0B1220")))

        view = QGraphicsView(scene)
        view.setRenderHint(QPainter.RenderHint.Antialiasing)
        layout.addWidget(view, stretch=1)

        hosts = list(session.hosts.values())
        center_x, center_y = 0.0, 0.0
        radius = max(180.0, min(340.0, 120.0 + len(hosts) * 14.0))

        # Draw edges first so nodes render cleanly on top
        for idx, host in enumerate(hosts):
            angle = (2.0 * math.pi * idx) / max(1, len(hosts))
            hx = center_x + radius * math.cos(angle)
            hy = center_y + radius * math.sin(angle)
            is_passive = "Passive" in (host.discovery_method or "")
            pen = QPen(QColor("#34D399" if is_passive else "#475569"), 1.5)
            if is_passive:
                pen.setStyle(Qt.PenStyle.DashLine)
            line = QGraphicsLineItem(center_x, center_y, hx, hy)
            line.setPen(pen)
            scene.addItem(line)

        # Central hub node (local subnet / gateway)
        hub = QGraphicsEllipseItem(center_x - 30, center_y - 30, 60, 60)
        hub.setBrush(QBrush(QColor("#0284C7")))
        hub.setPen(QPen(QColor("#7DD3FC"), 2))
        hub.setToolTip(f"Subnet / Scanner\nTarget: {session.target or 'N/A'}\nInterface: {session.interface or 'N/A'}")
        scene.addItem(hub)

        hub_lbl = QGraphicsTextItem(session.target or session.interface or "LAN")
        hub_lbl.setDefaultTextColor(QColor("#F8FAFC"))
        hub_lbl.setFont(QFont("sans-serif", 9, QFont.Weight.Bold))
        hub_lbl.setPos(center_x - hub_lbl.boundingRect().width() / 2, center_y + 34)
        scene.addItem(hub_lbl)

        # Host nodes (tinted by Security Grade / Risk Level)
        metrics = compute_accurate_metrics(session)
        for idx, host in enumerate(hosts):
            angle = (2.0 * math.pi * idx) / max(1, len(hosts))
            hx = center_x + radius * math.cos(angle)
            hy = center_y + radius * math.sin(angle)
            dev_type = classify_device(host)
            hr = metrics["host_risks"].get(
                host.ip_address,
                {"risk_score": 0, "security_score": 100, "grade": "A", "active_findings": 0},
            )
            color = _GRADE_COLORS.get(hr["grade"], "#94A3B8")
            top_f = [f for f in metrics["findings"] if f.host_ip == host.ip_address and f.is_active_risk][:3]
            top_lines = "\n".join(f"• [{f.severity}] {f.rule_id}" for f in top_f) or "• No active findings"

            node = QGraphicsEllipseItem(hx - 18, hy - 18, 36, 36)
            node.setBrush(QBrush(QColor(color)))
            node.setPen(QPen(QColor("#0F172A"), 2))
            node.setToolTip(
                f"IP: {host.ip_address}\n"
                f"MAC: {host.mac_address or 'N/A'}\n"
                f"Vendor: {host.vendor}\n"
                f"Type: {dev_type}\n"
                f"Risk Score: {hr['risk_score']}/100 | Grade: {hr['grade']}\n"
                f"Hostname: {host.hostname or '—'}\n"
                f"Method: {host.discovery_method}\n"
                f"Open ports: {len(host.ports)} | Active unique: {hr['active_findings']}\n"
                f"Top Findings:\n{top_lines}"
            )
            scene.addItem(node)

            label_text = host.hostname or host.ip_address
            if len(label_text) > 18:
                label_text = label_text[:17] + "…"
            lbl = QGraphicsTextItem(label_text)
            lbl.setDefaultTextColor(QColor("#E2E8F0"))
            lbl.setFont(QFont("sans-serif", 8))
            lbl.setPos(hx - lbl.boundingRect().width() / 2, hy + 20)
            scene.addItem(lbl)

        layout.addLayout(_build_dialog_footer(self.close))
        _center_on_parent(self, parent)
