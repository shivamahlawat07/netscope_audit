"""Modular views for NetScope Audit's 6-view navigation shell."""

from __future__ import annotations

import html
import math
from typing import Dict, List, Optional

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QBrush, QColor, QFont, QPainter, QPen
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFrame,
    QGraphicsEllipseItem,
    QGraphicsLineItem,
    QGraphicsScene,
    QGraphicsTextItem,
    QGraphicsView,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from netscope.core.findings import TRIAGE_STATUSES, UniqueFinding, compute_accurate_metrics
from netscope.gui.theme import SEVERITY_COLORS
from netscope.models import ScanSession
from netscope.services.diff_engine import diff_scans
from netscope.services.report_exporter import ReportExporter
from netscope.ui.charts import SeverityDonutChart, TrendBarChart
from netscope.ui.evidence_viewer import EvidenceViewerWidget, StructuredFindingDialog
from netscope.utils.device_classifier import classify_device


def _make_kpi_card(title: str) -> tuple[QFrame, QLabel, QLabel]:
    card = QFrame()
    card.setObjectName("Card")
    lay = QVBoxLayout(card)
    lay.setContentsMargins(14, 10, 14, 10)
    lay.setSpacing(2)
    val_lbl = QLabel("—")
    val_lbl.setStyleSheet("font-size: 20px; font-weight: 700; color: #38BDF8;")
    lbl = QLabel(title.upper())
    lbl.setStyleSheet("font-size: 10px; font-weight: 700; color: #94A3B8; letter-spacing: 0.6px;")
    sub_lbl = QLabel("")
    sub_lbl.setStyleSheet("font-size: 11px; color: #64748B;")
    lay.addWidget(lbl)
    lay.addWidget(val_lbl)
    lay.addWidget(sub_lbl)
    return card, val_lbl, sub_lbl


class OverviewDashboardView(QWidget):
    """View 1: Executive dashboard with KPIs, charts, host risk ranking, trends, and live activity."""

    host_selected = pyqtSignal(str)
    export_executive_requested = pyqtSignal()

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)

        # Header + quick export button
        hdr = QHBoxLayout()
        title = QLabel("Security Posture Overview")
        title.setStyleSheet("font-size: 16px; font-weight: 700; color: #F8FAFC;")
        hdr.addWidget(title, stretch=1)
        self.exec_export_btn = QPushButton("Export Executive Summary")
        self.exec_export_btn.setObjectName("PrimaryBtn")
        self.exec_export_btn.clicked.connect(self.export_executive_requested.emit)
        hdr.addWidget(self.exec_export_btn)
        layout.addLayout(hdr)

        # KPI Cards Row
        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(10)
        c1, self.kpi_health, self.kpi_health_sub = _make_kpi_card("Network Health")
        c2, self.kpi_hosts, self.kpi_hosts_sub = _make_kpi_card("Active Hosts")
        c3, self.kpi_unique, self.kpi_unique_sub = _make_kpi_card("Unique Findings")
        c4, self.kpi_triage, self.kpi_triage_sub = _make_kpi_card("Confirmed / Info / FP")
        c5, self.kpi_cves, self.kpi_cves_sub = _make_kpi_card("CVE Matches")
        for c in (c1, c2, c3, c4, c5):
            kpi_row.addWidget(c, stretch=1)
        layout.addLayout(kpi_row)

        # Charts row
        charts_row = QHBoxLayout()
        charts_row.setSpacing(10)

        donut_card = QFrame()
        donut_card.setObjectName("Card")
        dc_lay = QVBoxLayout(donut_card)
        dc_lay.setContentsMargins(12, 10, 12, 10)
        dc_lay.addWidget(QLabel("Severity Distribution (Active Unique Findings)"))
        self.donut_chart = SeverityDonutChart()
        dc_lay.addWidget(self.donut_chart, stretch=1)
        charts_row.addWidget(donut_card, stretch=1)

        trend_card = QFrame()
        trend_card.setObjectName("Card")
        tc_lay = QVBoxLayout(trend_card)
        tc_lay.setContentsMargins(12, 10, 12, 10)
        tc_lay.addWidget(QLabel("Vulnerability Trends (Saved Scans)"))
        self.trend_chart = TrendBarChart()
        tc_lay.addWidget(self.trend_chart, stretch=1)
        charts_row.addWidget(trend_card, stretch=1)
        layout.addLayout(charts_row, stretch=1)

        # Bottom row: Host Risk Ranking + Live Scan Activity
        bottom_split = QSplitter(Qt.Orientation.Horizontal)

        rank_card = QFrame()
        rank_card.setObjectName("Card")
        rk_lay = QVBoxLayout(rank_card)
        rk_lay.setContentsMargins(12, 10, 12, 10)
        rk_lay.addWidget(QLabel("Host Risk Ranking (click row to inspect)"))
        self.rank_table = QTableWidget(0, 8)
        self.rank_table.setHorizontalHeaderLabels(
            ["IP Address", "Name", "Risk", "Grade", "Ports", "C", "H", "M / L"]
        )
        self.rank_table.setAlternatingRowColors(True)
        self.rank_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.rank_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.rank_table.verticalHeader().setVisible(False)
        rh = self.rank_table.horizontalHeader()
        rh.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        rh.setStretchLastSection(True)
        self.rank_table.cellClicked.connect(self._on_rank_clicked)
        rk_lay.addWidget(self.rank_table, stretch=1)
        bottom_split.addWidget(rank_card)

        activity_card = QFrame()
        activity_card.setObjectName("Card")
        ac_lay = QVBoxLayout(activity_card)
        ac_lay.setContentsMargins(12, 10, 12, 10)
        ac_lay.addWidget(QLabel("Live Scan Activity"))
        self.activity_status = QLabel("Idle — start discovery or select a host to audit.")
        self.activity_status.setStyleSheet("color: #38BDF8; font-size: 12px; font-weight: 600;")
        ac_lay.addWidget(self.activity_status)
        self.activity_log = QPlainTextEdit()
        self.activity_log.setReadOnly(True)
        self.activity_log.setStyleSheet("font-size: 11px;")
        ac_lay.addWidget(self.activity_log, stretch=1)
        bottom_split.addWidget(activity_card)
        bottom_split.setStretchFactor(0, 62)
        bottom_split.setStretchFactor(1, 38)
        layout.addWidget(bottom_split, stretch=1)

    def _on_rank_clicked(self, row: int, _col: int) -> None:
        item = self.rank_table.item(row, 0)
        if item and item.text():
            self.host_selected.emit(item.text())

    def set_activity(self, status_text: str, recent_lines: List[str]) -> None:
        self.activity_status.setText(status_text or "Idle")
        self.activity_log.setPlainText("\n".join(recent_lines[-12:]))

    def refresh(self, session: ScanSession, history: List[ScanSession], triage_map: Dict[str, dict]) -> None:
        metrics = compute_accurate_metrics(session, triage_map=triage_map)
        self.kpi_health.setText(f"{metrics['network_health_score']} / 100")
        self.kpi_health_sub.setText(f"Network Grade: {metrics['network_grade']}")
        self.kpi_hosts.setText(f"{metrics['up_hosts']} / {metrics['total_hosts']}")
        self.kpi_hosts_sub.setText(f"{metrics['open_ports']} open ports")
        self.kpi_unique.setText(str(metrics["unique_findings"]))
        self.kpi_unique_sub.setText(f"{metrics['alert_instances']} raw alert instances")
        self.kpi_triage.setText(f"{metrics['confirmed']} / {metrics['informational']} / {metrics['false_positives']}")
        self.kpi_triage_sub.setText(f"{metrics['resolved']} resolved")
        self.kpi_cves.setText(str(metrics["cve_matches"]))
        self.kpi_cves_sub.setText("Banner matches are unverified")

        self.donut_chart.set_counts(metrics["severity_counts"])

        trend_series = []
        for s in reversed(history[:8]):
            sm = compute_accurate_metrics(s, triage_map=triage_map)
            trend_series.append((s.timestamp[5:16], sm["severity_counts"]))
        self.trend_chart.set_series(trend_series)

        ranked_hosts = sorted(
            session.hosts.values(),
            key=lambda h: metrics["host_risks"].get(h.ip_address, {}).get("risk_score", 0),
            reverse=True,
        )
        self.rank_table.setRowCount(len(ranked_hosts))
        for r_idx, h in enumerate(ranked_hosts):
            hr = metrics["host_risks"].get(h.ip_address, {"risk_score": 0, "security_score": 100, "grade": "A", "sev_counts": {}, "formula": ""})
            sc = hr["sev_counts"]
            ip_item = QTableWidgetItem(h.ip_address)
            ip_item.setToolTip(hr["formula"])
            self.rank_table.setItem(r_idx, 0, ip_item)
            self.rank_table.setItem(r_idx, 1, QTableWidgetItem(h.hostname or h.vendor or "—"))
            risk_item = QTableWidgetItem(f"{hr['risk_score']}/100")
            risk_item.setToolTip(hr["formula"])
            self.rank_table.setItem(r_idx, 2, risk_item)
            self.rank_table.setItem(r_idx, 3, QTableWidgetItem(hr["grade"]))
            self.rank_table.setItem(r_idx, 4, QTableWidgetItem(str(len(h.ports))))
            self.rank_table.setItem(r_idx, 5, QTableWidgetItem(str(sc.get("Critical", 0))))
            self.rank_table.setItem(r_idx, 6, QTableWidgetItem(str(sc.get("High", 0))))
            self.rank_table.setItem(r_idx, 7, QTableWidgetItem(f"{sc.get('Medium', 0)} / {sc.get('Low', 0)}"))
        self.rank_table.resizeColumnsToContents()


class FindingsTriageView(QWidget):
    """View 3: Unified cross-host Findings & Triage Queue with deduplication toggle & bulk actions."""

    triage_updated = pyqtSignal(str, str, str)

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._all_unique: List[UniqueFinding] = []
        self._displayed_rows: List[tuple[UniqueFinding, Optional[object]]] = []
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        # Filters bar
        f_row = QHBoxLayout()
        f_row.setSpacing(6)
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Search ID, title, host, CVE, or evidence...")
        self.search_input.textChanged.connect(self._apply_filters)
        f_row.addWidget(self.search_input, stretch=1)

        self.sev_combo = QComboBox()
        self.sev_combo.addItems(["All Sev", "Critical", "High", "Medium", "Low", "Info"])
        self.sev_combo.currentTextChanged.connect(self._apply_filters)
        f_row.addWidget(self.sev_combo)

        self.conf_combo = QComboBox()
        self.conf_combo.addItems(["All Conf", "Verified", "High", "Firm", "Tentative"])
        self.conf_combo.currentTextChanged.connect(self._apply_filters)
        f_row.addWidget(self.conf_combo)

        self.status_combo = QComboBox()
        self.status_combo.addItems(["All Status", *TRIAGE_STATUSES])
        self.status_combo.currentTextChanged.connect(self._apply_filters)
        f_row.addWidget(self.status_combo)

        self.source_combo = QComboBox()
        self.source_combo.addItems(
            ["All Source", "NVD", "Nmap NSE", "testssl.sh", "Nuclei", "Nikto", "OWASP ZAP", "WhatWeb"]
        )
        self.source_combo.currentTextChanged.connect(self._apply_filters)
        f_row.addWidget(self.source_combo)

        self.host_combo = QComboBox()
        self.host_combo.addItems(["All Hosts"])
        self.host_combo.currentTextChanged.connect(self._apply_filters)
        f_row.addWidget(self.host_combo)
        layout.addLayout(f_row)

        # Mode & bulk triage bar
        b_row = QHBoxLayout()
        b_row.setSpacing(8)
        self.instances_cb = QCheckBox("Show All Alert Instances")
        self.instances_cb.toggled.connect(self._apply_filters)
        b_row.addWidget(self.instances_cb)

        self.show_fp_cb = QCheckBox("Show False Positives / Accepted Risk")
        self.show_fp_cb.toggled.connect(self._apply_filters)
        b_row.addWidget(self.show_fp_cb)

        self.has_cve_cb = QCheckBox("Has CVE Only")
        self.has_cve_cb.toggled.connect(self._apply_filters)
        b_row.addWidget(self.has_cve_cb)

        self.count_lbl = QLabel("Showing 0 of 0")
        self.count_lbl.setStyleSheet("color: #94A3B8; font-size: 11px; font-weight: 600;")
        b_row.addWidget(self.count_lbl, stretch=1)

        b_row.addWidget(QLabel("Bulk:"))
        self.bulk_status_combo = QComboBox()
        self.bulk_status_combo.addItems(list(TRIAGE_STATUSES))
        b_row.addWidget(self.bulk_status_combo)
        apply_btn = QPushButton("Apply to Selected")
        apply_btn.setObjectName("PrimaryBtn")
        apply_btn.setStyleSheet("padding: 4px 10px; font-size: 12px;")
        apply_btn.clicked.connect(self._apply_bulk_triage)
        b_row.addWidget(apply_btn)

        expand_btn = QPushButton("⤢ Pop Out")
        expand_btn.setStyleSheet("padding: 4px 10px; font-size: 12px;")
        expand_btn.clicked.connect(self._open_popout)
        b_row.addWidget(expand_btn)
        layout.addLayout(b_row)

        # Master-detail vertical splitter
        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.setChildrenCollapsible(False)

        self.table = QTableWidget(0, 8)
        self.table.setHorizontalHeaderLabels(
            ["Host", "Source", "ID / Title", "Severity", "Confidence", "Triage Status", "Hits", "CVE(s)"]
        )
        self.table.setAlternatingRowColors(True)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableWidget.SelectionMode.ExtendedSelection)
        self.table.verticalHeader().setVisible(False)
        th = self.table.horizontalHeader()
        th.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        th.setStretchLastSection(True)
        self.table.itemSelectionChanged.connect(self._on_selected)
        self.table.cellDoubleClicked.connect(lambda _r, _c: self._open_popout())
        splitter.addWidget(self.table)

        self.viewer = EvidenceViewerWidget(self)
        self.viewer.triage_updated.connect(self._on_viewer_triage)
        splitter.addWidget(self.viewer)
        splitter.setStretchFactor(0, 62)
        splitter.setStretchFactor(1, 38)
        splitter.setSizes([380, 240])
        layout.addWidget(splitter, stretch=1)

    def refresh(self, session: ScanSession, triage_map: Dict[str, dict]) -> None:
        metrics = compute_accurate_metrics(session, triage_map=triage_map)
        self._all_unique = metrics["findings"]

        cur_host = self.host_combo.currentText()
        self.host_combo.blockSignals(True)
        self.host_combo.clear()
        self.host_combo.addItem("All Hosts")
        for ip in sorted(session.hosts.keys()):
            self.host_combo.addItem(ip)
        idx = self.host_combo.findText(cur_host)
        self.host_combo.setCurrentIndex(max(0, idx))
        self.host_combo.blockSignals(False)
        self._apply_filters()

    def _apply_filters(self) -> None:
        q = self.search_input.text().strip().lower()
        sev = self.sev_combo.currentText()
        conf = self.conf_combo.currentText()
        st = self.status_combo.currentText()
        src = self.source_combo.currentText()
        host = self.host_combo.currentText()
        show_fp = self.show_fp_cb.isChecked()
        only_cve = self.has_cve_cb.isChecked()
        show_instances = self.instances_cb.isChecked()

        rows: List[tuple[UniqueFinding, Optional[object]]] = []
        for uf in self._all_unique:
            if not show_fp and uf.is_false_positive:
                continue
            if sev != "All Sev" and uf.severity != sev:
                continue
            if conf != "All Conf" and uf.confidence != conf:
                continue
            if st != "All Status" and uf.triage_status != st:
                continue
            if src != "All Source" and uf.source.lower() != src.lower():
                continue
            if host != "All Hosts" and uf.host_ip != host:
                continue
            if only_cve and not uf.cve_ids:
                continue
            blob = f"{uf.host_ip} {uf.source} {uf.rule_id} {uf.title} {uf.where_discovered} {' '.join(uf.cve_ids)}".lower()
            if q and q not in blob:
                continue
            if show_instances:
                for inst in uf.instances:
                    rows.append((uf, inst))
            else:
                rows.append((uf, None))

        self._displayed_rows = rows
        self.table.setRowCount(len(rows))
        for r_idx, (uf, inst) in enumerate(rows):
            self.table.setItem(r_idx, 0, QTableWidgetItem(uf.host_ip))
            self.table.setItem(r_idx, 1, QTableWidgetItem(uf.source))
            label = f"{uf.rule_id} — {uf.title}"
            if inst is not None and getattr(inst, "endpoint", ""):
                label += f"  [{inst.endpoint}]"
            self.table.setItem(r_idx, 2, QTableWidgetItem(label))
            sev_item = QTableWidgetItem(uf.severity)
            bg, fg = SEVERITY_COLORS.get(uf.severity, SEVERITY_COLORS["Informational"])
            sev_item.setBackground(QColor(bg))
            sev_item.setForeground(QColor(fg))
            self.table.setItem(r_idx, 3, sev_item)
            self.table.setItem(r_idx, 4, QTableWidgetItem(uf.confidence))
            self.table.setItem(r_idx, 5, QTableWidgetItem(uf.triage_status))
            hits = "1" if inst is not None else str(uf.occurrence_count)
            self.table.setItem(r_idx, 6, QTableWidgetItem(hits))
            self.table.setItem(r_idx, 7, QTableWidgetItem(", ".join(uf.cve_ids) or "—"))

        self.table.resizeColumnsToContents()
        total_ref = sum(f.occurrence_count for f in self._all_unique) if show_instances else len(self._all_unique)
        unit = "instances" if show_instances else "unique findings"
        self.count_lbl.setText(f"Showing {len(rows)} of {total_ref} {unit}")
        if rows:
            self.table.selectRow(0)
        else:
            self.viewer.clear()

    def _on_selected(self) -> None:
        sel = self.table.selectionModel().selectedRows()
        if not sel:
            self.viewer.clear()
            return
        idx = sel[0].row()
        if 0 <= idx < len(self._displayed_rows):
            self.viewer.display_finding(self._displayed_rows[idx][0])

    def _on_viewer_triage(self, fp: str, status: str, note: str) -> None:
        self.triage_updated.emit(fp, status, note)

    def _apply_bulk_triage(self) -> None:
        status = self.bulk_status_combo.currentText()
        seen_fps = set()
        for idx in self.table.selectionModel().selectedRows():
            r = idx.row()
            if 0 <= r < len(self._displayed_rows):
                uf = self._displayed_rows[r][0]
                if uf.fingerprint not in seen_fps:
                    seen_fps.add(uf.fingerprint)
                    uf.triage_status = status
                    self.triage_updated.emit(uf.fingerprint, status, uf.analyst_note)

    def _open_popout(self) -> None:
        sel = self.table.selectionModel().selectedRows()
        if not sel:
            return
        idx = sel[0].row()
        if 0 <= idx < len(self._displayed_rows):
            dlg = StructuredFindingDialog(self._displayed_rows[idx][0], self)
            dlg.triage_updated.connect(self._on_viewer_triage)
            dlg.exec()


class HistoryCompareView(QWidget):
    """View 4: Side-by-side Baseline vs. Target scan comparison with filter pills."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._sessions: List[ScanSession] = []
        self._triage_map: Dict[str, dict] = {}
        self._current_diff: Optional[dict] = None
        self._active_pill = "All"
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        ctrl = QHBoxLayout()
        ctrl.addWidget(QLabel("Baseline:"))
        self.base_combo = QComboBox()
        ctrl.addWidget(self.base_combo, stretch=1)
        ctrl.addWidget(QLabel("Target:"))
        self.targ_combo = QComboBox()
        ctrl.addWidget(self.targ_combo, stretch=1)
        cmp_btn = QPushButton("Compare")
        cmp_btn.setObjectName("PrimaryBtn")
        cmp_btn.clicked.connect(self._run_diff)
        ctrl.addWidget(cmp_btn)
        layout.addLayout(ctrl)

        pills = QHBoxLayout()
        self._pill_btns: Dict[str, QPushButton] = {}
        for label in ("All", "New", "Resolved", "Changed", "Persisting"):
            b = QPushButton(label)
            b.setCheckable(True)
            b.setChecked(label == "All")
            b.clicked.connect(lambda _checked, lbl=label: self._select_pill(lbl))
            pills.addWidget(b)
            self._pill_btns[label] = b
        pills.addStretch(1)
        layout.addLayout(pills)

        self.browser = QTextBrowser()
        self.browser.setLineWrapMode(QTextBrowser.LineWrapMode.WidgetWidth)
        layout.addWidget(self.browser, stretch=1)

    def _select_pill(self, label: str) -> None:
        self._active_pill = label
        for name, btn in self._pill_btns.items():
            btn.setChecked(name == label)
        self._render_diff()

    def refresh(self, sessions: List[ScanSession], triage_map: Dict[str, dict]) -> None:
        self._sessions = list(sessions)
        self._triage_map = dict(triage_map)
        self.base_combo.clear()
        self.targ_combo.clear()
        for s in self._sessions:
            self.base_combo.addItem(s.summary_label)
            self.targ_combo.addItem(s.summary_label)
        if len(self._sessions) >= 2:
            self.base_combo.setCurrentIndex(1)
            self.targ_combo.setCurrentIndex(0)
        self._run_diff()

    def _run_diff(self) -> None:
        if len(self._sessions) < 2:
            self._current_diff = None
            self.browser.setHtml("<p style='color:#94A3B8;'>Run at least two scans to compare Baseline vs. Target.</p>")
            return
        b = self._sessions[self.base_combo.currentIndex()]
        t = self._sessions[self.targ_combo.currentIndex()]
        self._current_diff = diff_scans(b, t, triage_map=self._triage_map)
        self._render_diff()

    def _render_diff(self) -> None:
        d = self._current_diff
        if not d:
            return
        esc = html.escape
        pill = self._active_pill
        parts = [
            f"<p><b>Baseline:</b> {esc(d['older_label'])} &nbsp;|&nbsp; <b>Target:</b> {esc(d['newer_label'])}</p>",
            f"<p><b>Hosts:</b> +{len(d['added_hosts'])} added, -{len(d['removed_hosts'])} removed, "
            f"{len(d['changed_ports'])} with port changes.</p>",
        ]

        def _fmt_list(title: str, color: str, items: List[UniqueFinding]) -> None:
            parts.append(f"<h4 style='color:{color};'>{title} ({len(items)})</h4>")
            if not items:
                parts.append("<p style='color:#64748B;'>None</p>")
                return
            parts.append("<ul>" + "".join(
                f"<li><code>{esc(f.host_ip)}</code> [{esc(f.severity)}] <b>{esc(f.rule_id)}</b> — {esc(f.title)}</li>"
                for f in items[:150]
            ) + "</ul>")

        if pill in ("All", "New"):
            _fmt_list("New Findings", "#F87171", d["new_findings"])
        if pill in ("All", "Resolved"):
            _fmt_list("Resolved Findings", "#34D399", d["resolved_findings"])
        if pill in ("All", "Changed"):
            chg = d["changed_findings"]
            parts.append(f"<h4 style='color:#FBBF24;'>Changed Findings ({len(chg)})</h4>")
            if not chg:
                parts.append("<p style='color:#64748B;'>None</p>")
            else:
                parts.append("<ul>" + "".join(
                    f"<li><code>{esc(c['finding'].host_ip)}</code> <b>{esc(c['finding'].rule_id)}</b> — {esc('; '.join(c['changes']))}</li>"
                    for c in chg[:150]
                ) + "</ul>")
        if pill in ("All", "Persisting"):
            _fmt_list("Persisting Findings", "#94A3B8", d["persisting_findings"])

        self.browser.setHtml("\n".join(parts))


class ReportsView(QWidget):
    """View 5: Interactive report configurator, preview, and HTML/PDF/CSV/JSON export."""

    export_requested = pyqtSignal(str, dict)  # (fmt, options)

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._session: Optional[ScanSession] = None
        self._triage_map: Dict[str, dict] = {}
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)

        cfg_card = QFrame()
        cfg_card.setObjectName("Card")
        grid = QGridLayout(cfg_card)
        grid.setContentsMargins(14, 12, 14, 12)
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(8)

        grid.addWidget(QLabel("Report Scope:"), 0, 0)
        self.scope_combo = QComboBox()
        self.scope_combo.addItems(["Full Technical", "Executive Summary"])
        self.scope_combo.currentTextChanged.connect(self._update_preview)
        grid.addWidget(self.scope_combo, 0, 1)

        grid.addWidget(QLabel("Target Host:"), 0, 2)
        self.host_combo = QComboBox()
        self.host_combo.addItem("All Hosts", userData=None)
        self.host_combo.currentIndexChanged.connect(self._update_preview)
        grid.addWidget(self.host_combo, 0, 3)

        self.inc_info_cb = QCheckBox("Include Informational")
        self.inc_info_cb.setChecked(True)
        self.inc_info_cb.toggled.connect(self._update_preview)
        grid.addWidget(self.inc_info_cb, 1, 0, 1, 2)

        self.inc_fp_cb = QCheckBox("Include False Positives Appendix")
        self.inc_fp_cb.toggled.connect(self._update_preview)
        grid.addWidget(self.inc_fp_cb, 1, 2)

        self.inc_ev_cb = QCheckBox("Include Raw Evidence")
        self.inc_ev_cb.setChecked(True)
        self.inc_ev_cb.toggled.connect(self._update_preview)
        grid.addWidget(self.inc_ev_cb, 1, 3)

        btn_row = QHBoxLayout()
        for label, fmt in (
            ("Export HTML", "html"),
            ("Export PDF", "pdf"),
            ("Export CSV", "csv"),
            ("Export JSON", "json"),
        ):
            btn = QPushButton(label)
            if fmt in ("html", "pdf"):
                btn.setObjectName("PrimaryBtn")
            btn.clicked.connect(lambda _c, f=fmt: self.export_requested.emit(f, self.get_options()))
            btn_row.addWidget(btn)
        btn_row.addStretch(1)
        grid.addLayout(btn_row, 2, 0, 1, 4)
        layout.addWidget(cfg_card)

        self.preview = QTextBrowser()
        self.preview.setOpenExternalLinks(True)
        layout.addWidget(self.preview, stretch=1)

    def get_options(self) -> dict:
        return {
            "scope": self.scope_combo.currentText(),
            "target_host_ip": self.host_combo.currentData(),
            "include_info": self.inc_info_cb.isChecked(),
            "include_false_positives": self.inc_fp_cb.isChecked(),
            "include_evidence": self.inc_ev_cb.isChecked(),
        }

    def refresh(self, session: ScanSession, triage_map: Dict[str, dict]) -> None:
        self._session = session
        self._triage_map = dict(triage_map)
        cur = self.host_combo.currentData()
        self.host_combo.blockSignals(True)
        self.host_combo.clear()
        self.host_combo.addItem("All Hosts", userData=None)
        for ip in sorted(session.hosts.keys()):
            self.host_combo.addItem(ip, userData=ip)
        idx = self.host_combo.findData(cur)
        self.host_combo.setCurrentIndex(max(0, idx))
        self.host_combo.blockSignals(False)
        self._update_preview()

    def _update_preview(self) -> None:
        if self._session is None or not self._session.hosts:
            self.preview.setHtml("<p style='color:#94A3B8;'>Discover at least one host to preview the report.</p>")
            return
        opts = self.get_options()
        html_doc = ReportExporter.render_html(
            session=self._session,
            triage_map=self._triage_map,
            **opts,
        )
        self.preview.setHtml(html_doc)


def _risk_color_for_grade(grade: str) -> str:
    return {
        "A": "#34D399",
        "B": "#6EE7B7",
        "C": "#FBBF24",
        "D": "#F97316",
        "F": "#EF4444",
    }.get(grade, "#94A3B8")


class EmbeddedTopologyView(QWidget):
    """View 6: Risk-tinted radial topology graph embedded inside the main workspace."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)
        legend = QLabel(
            "Node color = Host Security Grade (A/B green, C amber, D orange, F red)  |  "
            "Solid edge = Active  |  Dashed = Passive  |  Hover nodes for Risk Score & top findings"
        )
        legend.setStyleSheet("color: #94A3B8; font-size: 11px;")
        layout.addWidget(legend)
        self.scene = QGraphicsScene(self)
        self.scene.setBackgroundBrush(QBrush(QColor("#0B1220")))
        self.view = QGraphicsView(self.scene)
        self.view.setRenderHint(QPainter.RenderHint.Antialiasing)
        layout.addWidget(self.view, stretch=1)

    def refresh(self, session: ScanSession, triage_map: Dict[str, dict]) -> None:
        self.scene.clear()
        hosts = list(session.hosts.values())
        if not hosts:
            txt = QGraphicsTextItem("No hosts discovered yet — start discovery to populate topology.")
            txt.setDefaultTextColor(QColor("#94A3B8"))
            self.scene.addItem(txt)
            return

        metrics = compute_accurate_metrics(session, triage_map=triage_map)
        radius = max(180.0, min(340.0, 120.0 + len(hosts) * 14.0))

        for idx, host in enumerate(hosts):
            angle = (2.0 * math.pi * idx) / max(1, len(hosts))
            hx, hy = radius * math.cos(angle), radius * math.sin(angle)
            is_passive = "Passive" in (host.discovery_method or "")
            pen = QPen(QColor("#34D399" if is_passive else "#475569"), 1.5)
            if is_passive:
                pen.setStyle(Qt.PenStyle.DashLine)
            line = QGraphicsLineItem(0.0, 0.0, hx, hy)
            line.setPen(pen)
            self.scene.addItem(line)

        hub = QGraphicsEllipseItem(-30, -30, 60, 60)
        hub.setBrush(QBrush(QColor("#0284C7")))
        hub.setPen(QPen(QColor("#7DD3FC"), 2))
        hub.setToolTip(f"Network Health: {metrics['network_health_score']}/100 (Grade {metrics['network_grade']})")
        self.scene.addItem(hub)
        hub_lbl = QGraphicsTextItem(session.target or session.interface or "LAN")
        hub_lbl.setDefaultTextColor(QColor("#F8FAFC"))
        hub_lbl.setFont(QFont("sans-serif", 9, QFont.Weight.Bold))
        hub_lbl.setPos(-hub_lbl.boundingRect().width() / 2, 34)
        self.scene.addItem(hub_lbl)

        for idx, host in enumerate(hosts):
            angle = (2.0 * math.pi * idx) / max(1, len(hosts))
            hx, hy = radius * math.cos(angle), radius * math.sin(angle)
            hr = metrics["host_risks"].get(host.ip_address, {"risk_score": 0, "security_score": 100, "grade": "A", "active_findings": 0})
            color = _risk_color_for_grade(hr["grade"])
            top_f = [f for f in metrics["findings"] if f.host_ip == host.ip_address and f.is_active_risk][:3]
            top_lines = "\n".join(f"• [{f.severity}] {f.rule_id}" for f in top_f) or "• No active findings"

            node = QGraphicsEllipseItem(hx - 20, hy - 20, 40, 40)
            node.setBrush(QBrush(QColor(color)))
            node.setPen(QPen(QColor("#0F172A"), 2))
            node.setToolTip(
                f"IP: {host.ip_address} ({classify_device(host)})\n"
                f"Risk Score: {hr['risk_score']}/100 | Grade: {hr['grade']}\n"
                f"Open ports: {len(host.ports)} | Active unique: {hr['active_findings']}\n"
                f"Top Findings:\n{top_lines}"
            )
            self.scene.addItem(node)
            lbl_text = host.hostname or host.ip_address
            lbl = QGraphicsTextItem(lbl_text[:17] + "…" if len(lbl_text) > 18 else lbl_text)
            lbl.setDefaultTextColor(QColor("#E2E8F0"))
            lbl.setFont(QFont("sans-serif", 8))
            lbl.setPos(hx - lbl.boundingRect().width() / 2, hy + 22)
            self.scene.addItem(lbl)
