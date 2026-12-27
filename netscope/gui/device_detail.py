"""Single-device inspection panel with maximize/restore, collapsible header, filterable vulns, and pop-out dialog."""

from __future__ import annotations

import html
import json
from typing import List, Optional, Tuple

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QColor, QKeySequence, QShortcut
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSpinBox,
    QSplitter,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from netscope.config import CustomScanProfile, SCAN_PROFILES, SEVERITY_RANK, TESTSSL_DEFAULT_PORT
from netscope.core.findings import UniqueFinding, deduplicate_host_findings
from netscope.gui.profile_dialog import CustomProfileDialog
from netscope.gui.theme import SEVERITY_COLORS
from netscope.models import CVEEntry, HostRecord, ScanOutcomeStatus, SecurityFinding
from netscope.ui.evidence_viewer import EvidenceViewerWidget, StructuredFindingDialog
from netscope.utils.device_classifier import classify_device


class FindingDetailDialog(QDialog):
    """Spacious, resizable pop-out viewer for a single CVE or multi-tool SecurityFinding."""

    def __init__(self, source: str, item: object, parent=None) -> None:
        super().__init__(parent)
        self.setWindowFlags(
            Qt.WindowType.Dialog
            | Qt.WindowType.WindowTitleHint
            | Qt.WindowType.WindowMinimizeButtonHint
            | Qt.WindowType.WindowMaximizeButtonHint
            | Qt.WindowType.WindowCloseButtonHint
        )
        self.resize(780, 620)
        self.setMinimumSize(520, 380)

        self._esc_shortcut = QShortcut(QKeySequence(Qt.Key.Key_Escape), self)
        self._esc_shortcut.activated.connect(self.close)

        esc = html.escape
        plain_lines: List[str] = []

        if isinstance(item, CVEEntry):
            title_id = item.cve_id
            sev = item.severity
            self.setWindowTitle(f"Finding Details — {title_id} (NVD)")
            bg_hex, fg_hex = SEVERITY_COLORS.get(sev, SEVERITY_COLORS["UNKNOWN"])
            score_str = f"{item.cvss_score:.1f}" if item.cvss_score is not None else "N/A"
            refs_html = "".join(
                f'<li><a href="{esc(u)}">{esc(u)}</a></li>' for u in item.remediation_urls
            ) or "<li>No advisory links returned by NVD.</li>"
            body_html = f"""
                <p><b>ID:</b> {esc(item.cve_id)} &nbsp;|&nbsp;
                <b>Source:</b> NVD &nbsp;|&nbsp;
                <b>CVSS:</b> {esc(score_str)} &nbsp;|&nbsp;
                <b>Published:</b> {esc(item.published or 'Unknown')}</p>
                <p><b>Matched CPE:</b> <code>{esc(item.cpe_matched)}</code><br>
                <b>CVSS Vector:</b> <code>{esc(item.cvss_vector or 'N/A')}</code></p>
                <h4>Description</h4>
                <p style="white-space: pre-wrap;">{esc(item.description or '—')}</p>
                <h4>Remediation &amp; References</h4>
                <ul>{refs_html}</ul>
            """
            plain_lines = [
                f"ID: {item.cve_id}",
                "Source: NVD",
                f"Severity: {sev}",
                f"CVSS: {score_str} ({item.cvss_vector or 'N/A'})",
                f"Matched CPE: {item.cpe_matched}",
                f"Published: {item.published or 'Unknown'}",
                "",
                "Description:",
                item.description or "—",
                "",
                "References:",
                *(item.remediation_urls or ["None"]),
            ]
        elif isinstance(item, SecurityFinding):
            title_id = item.finding_id
            sev = item.severity
            self.setWindowTitle(f"Finding Details — {title_id} ({source})")
            bg_hex, fg_hex = SEVERITY_COLORS.get(sev, SEVERITY_COLORS["Informational"])
            meta_bits = [f"<b>ID:</b> {esc(item.finding_id)}", f"<b>Source:</b> {esc(item.source_tool)}"]
            if item.source_tool == "Nikto":
                meta_bits.append("<i>(Nikto does not rate severity)</i>")
            if item.cve_ids:
                meta_bits.append(f"<b>CVE(s):</b> <code>{esc(', '.join(item.cve_ids))}</code>")
            if item.osvdb_id:
                meta_bits.append(f"<b>OSVDB:</b> <code>{esc(item.osvdb_id)}</code>")
            if item.cwe_id:
                meta_bits.append(f"<b>CWE:</b> <code>{esc(item.cwe_id)}</code>")
            refs_html = "".join(
                f'<li><a href="{esc(u)}">{esc(u)}</a></li>' for u in item.reference_urls
            ) or "<li>No references provided.</li>"
            raw_json = esc(json.dumps(item.raw, indent=2, sort_keys=True)) if item.raw else ""
            raw_section = (
                f"<h4>Raw Output</h4><pre style='white-space: pre-wrap; font-size: 11px;'>{raw_json}</pre>"
                if raw_json
                else ""
            )
            body_html = f"""
                <p>{' &nbsp;|&nbsp; '.join(meta_bits)}</p>
                <h4>Title / Description</h4>
                <p style="white-space: pre-wrap;">{esc(item.title or '—')}</p>
                <h4>Evidence</h4>
                <p style="white-space: pre-wrap;">{esc(item.evidence or '—')}</p>
                <h4>Remediation &amp; References</h4>
                <ul>{refs_html}</ul>
                {raw_section}
            """
            plain_lines = [
                f"ID: {item.finding_id}",
                f"Source: {item.source_tool}",
                f"Severity: {sev}",
                f"CVEs: {', '.join(item.cve_ids)}" if item.cve_ids else "CVEs: None",
                f"Title: {item.title or '—'}",
                "",
                "Evidence:",
                item.evidence or "—",
                "",
                "References:",
                *(item.reference_urls or ["None"]),
            ]
        else:
            title_id = "Finding"
            sev = "Unknown"
            bg_hex, fg_hex = SEVERITY_COLORS["UNKNOWN"]
            body_html = "<p>No details available.</p>"
            plain_lines = ["No details available."]

        self._plain_text = "\n".join(plain_lines)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(10)

        hdr = QHBoxLayout()
        title_lbl = QLabel(f"{title_id}  —  {source}")
        title_lbl.setStyleSheet("font-size: 15px; font-weight: 700; color: #F8FAFC;")
        hdr.addWidget(title_lbl, stretch=1)

        sev_badge = QLabel(sev)
        sev_badge.setStyleSheet(
            f"background-color: {bg_hex}; color: {fg_hex}; "
            "border-radius: 10px; padding: 3px 10px; font-weight: 700; font-size: 11px;"
        )
        hdr.addWidget(sev_badge)

        close_top_btn = QPushButton("× Close")
        close_top_btn.setFixedHeight(28)
        close_top_btn.setToolTip("Close dialog (Esc)")
        close_top_btn.clicked.connect(self.close)
        hdr.addWidget(close_top_btn)
        layout.addLayout(hdr)

        browser = QTextBrowser()
        browser.setOpenExternalLinks(True)
        browser.setLineWrapMode(QTextBrowser.LineWrapMode.WidgetWidth)
        browser.setHtml(body_html)
        layout.addWidget(browser, stretch=1)

        footer = QHBoxLayout()
        self.copy_status_lbl = QLabel("Press Esc to close")
        self.copy_status_lbl.setStyleSheet("color: #64748B; font-size: 11px;")
        footer.addWidget(self.copy_status_lbl, stretch=1)

        copy_btn = QPushButton("Copy Details")
        copy_btn.setObjectName("PrimaryBtn")
        copy_btn.clicked.connect(self._copy_details)
        footer.addWidget(copy_btn)

        close_btn = QPushButton("Close")
        close_btn.setMinimumWidth(90)
        close_btn.clicked.connect(self.close)
        footer.addWidget(close_btn)
        layout.addLayout(footer)

    def _copy_details(self) -> None:
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(self._plain_text)
        self.copy_status_lbl.setText("Copied finding details to clipboard.")


class DeviceDetailPanel(QFrame):
    """Collapsible, maximizable inspection panel with filterable Vulnerabilities splitter."""

    close_requested = pyqtSignal()
    toggle_maximize_requested = pyqtSignal()
    triage_updated = pyqtSignal(str, str, str)  # (fingerprint, triage_status, analyst_note)
    run_audit_requested = pyqtSignal(str, str)  # (ip_address, profile_id)
    check_cves_requested = pyqtSignal(str)  # ip_address
    custom_profile_added = pyqtSignal(object)  # CustomScanProfile
    run_nuclei_requested = pyqtSignal(str)  # ip_address
    run_testssl_requested = pyqtSignal(str, int)  # (ip_address, port)
    run_nikto_requested = pyqtSignal(str)  # ip_address
    run_zap_requested = pyqtSignal(str)  # ip_address
    run_whatweb_requested = pyqtSignal(str)  # ip_address

    _COMMON_WEB_PORTS = {80, 443, 8000, 8080, 8081, 8443, 8888, 3000, 5000, 9000}

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("Card")
        self.setMinimumWidth(340)
        self.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Expanding)
        self._current_host: Optional[HostRecord] = None
        self._custom_profiles: dict[str, CustomScanProfile] = {}
        self._scan_busy = False
        self._maximized = False
        self._triage_map: dict[str, dict] = {}
        self._unique_findings: List[UniqueFinding] = []
        self._filtered_unique_rows: List[tuple[UniqueFinding, Optional[object]]] = []
        self._merged_vuln_rows: List[Tuple[str, object]] = []
        self._filtered_vuln_rows: List[Tuple[str, object]] = []
        self._build_ui()

    def _build_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(14, 12, 14, 12)
        outer.setSpacing(8)

        # Header row: title + Maximize/Restore (□/❐) + Close (× Close)
        top_row = QHBoxLayout()
        top_row.setSpacing(6)
        self.title_label = QLabel("Device Inspection")
        self.title_label.setWordWrap(True)
        self.title_label.setStyleSheet("font-size: 15px; font-weight: 700; color: #F8FAFC;")
        top_row.addWidget(self.title_label, stretch=1)

        self.maximize_btn = QPushButton("□")
        self.maximize_btn.setFixedSize(32, 28)
        self.maximize_btn.setToolTip("Maximize Device Inspection (F11 / Ctrl+Shift+M)")
        self.maximize_btn.setStyleSheet(
            "QPushButton { background-color: #1E293B; border: 1px solid #475569; "
            "border-radius: 6px; padding: 0px; color: #F1F5F9; font-weight: 700; font-size: 14px; } "
            "QPushButton:hover { background-color: #0284C7; border-color: #38BDF8; color: #FFFFFF; }"
        )
        self.maximize_btn.clicked.connect(self.toggle_maximize_requested.emit)
        top_row.addWidget(self.maximize_btn)

        self.close_btn = QPushButton("× Close")
        self.close_btn.setToolTip("Collapse Device Inspection panel to give full width to the hosts list")
        self.close_btn.setFixedHeight(28)
        self.close_btn.setStyleSheet(
            "QPushButton { background-color: #1E293B; border: 1px solid #475569; "
            "border-radius: 6px; padding: 2px 10px; color: #F1F5F9; font-weight: 600; } "
            "QPushButton:hover { background-color: #991B1B; border-color: #DC2626; color: #FFFFFF; }"
        )
        self.close_btn.clicked.connect(self.close_requested.emit)
        top_row.addWidget(self.close_btn)
        outer.addLayout(top_row)

        # Stacked body: page 0 = clean empty state, page 1 = full host inspection
        self.content_stack = QStackedWidget()
        outer.addWidget(self.content_stack, stretch=1)

        # ---- Page 0: Empty State ----
        empty_page = QWidget()
        empty_layout = QVBoxLayout(empty_page)
        empty_layout.setContentsMargins(24, 24, 24, 24)
        empty_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)

        empty_icon = QLabel("◎")
        empty_icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        empty_icon.setStyleSheet("font-size: 36px; color: #38BDF8;")
        empty_layout.addWidget(empty_icon)

        empty_title = QLabel("No device selected")
        empty_title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        empty_title.setStyleSheet("font-size: 15px; font-weight: 700; color: #E2E8F0; margin-top: 6px;")
        empty_layout.addWidget(empty_title)

        empty_hint = QLabel("Select a device from the list on the left to view ports and vulnerabilities")
        empty_hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
        empty_hint.setWordWrap(True)
        empty_hint.setStyleSheet("font-size: 13px; color: #94A3B8; max-width: 320px;")
        empty_layout.addWidget(empty_hint)

        self.content_stack.addWidget(empty_page)

        # ---- Page 1: Full Inspection Content (scrollable so buttons/metadata never crush) ----
        detail_scroll = QScrollArea()
        detail_scroll.setWidgetResizable(True)
        detail_scroll.setFrameShape(QFrame.Shape.NoFrame)
        detail_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        detail_scroll.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)

        detail_page = QWidget()
        layout = QVBoxLayout(detail_page)
        layout.setContentsMargins(0, 0, 4, 0)
        layout.setSpacing(6)

        # Collapsible toggle for Host Info & Scanners so tables can claim full height
        self.info_toggle_btn = QPushButton("▾ Host Info & Scanners")
        self.info_toggle_btn.setCheckable(True)
        self.info_toggle_btn.setChecked(True)
        self.info_toggle_btn.setStyleSheet(
            "QPushButton { text-align: left; background-color: #0B1220; border: 1px solid #1E293B; "
            "border-radius: 6px; padding: 4px 10px; color: #94A3B8; font-size: 11px; font-weight: 700; } "
            "QPushButton:hover { color: #F1F5F9; border-color: #334155; }"
        )
        self.info_toggle_btn.toggled.connect(self._toggle_info_section)
        layout.addWidget(self.info_toggle_btn)

        self.info_section = QWidget()
        self.info_section.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
        info_layout = QVBoxLayout(self.info_section)
        info_layout.setContentsMargins(0, 2, 0, 2)
        info_layout.setSpacing(6)

        # Action row 1: Profile + Device Audit + NVD lookup
        audit_row = QHBoxLayout()
        audit_row.setSpacing(6)
        self.profile_combo = QComboBox()
        self.profile_combo.setMinimumWidth(130)
        self.profile_combo.setMinimumHeight(28)
        self.profile_combo.setSizeAdjustPolicy(
            QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon
        )
        for pid, cfg in SCAN_PROFILES.items():
            self.profile_combo.addItem(cfg.label, userData=pid)
        self.profile_combo.setToolTip("Choose a non-intrusive targeted audit profile")
        audit_row.addWidget(self.profile_combo, stretch=1)

        self.custom_profile_btn = QPushButton("+ Profile")
        self.custom_profile_btn.setMinimumHeight(28)
        self.custom_profile_btn.setToolTip("Build a custom scan profile (ports, -sV, -O, -sU, timing)")
        self.custom_profile_btn.setStyleSheet("padding: 4px 10px;")
        self.custom_profile_btn.clicked.connect(self._open_custom_profile_dialog)
        audit_row.addWidget(self.custom_profile_btn)

        self.audit_btn = QPushButton("Run Audit")
        self.audit_btn.setObjectName("PrimaryBtn")
        self.audit_btn.setMinimumHeight(28)
        self.audit_btn.setEnabled(False)
        self.audit_btn.setStyleSheet("padding: 4px 12px;")
        self.audit_btn.clicked.connect(self._on_run_audit_clicked)
        audit_row.addWidget(self.audit_btn)

        self.cve_btn = QPushButton("Lookup CVEs")
        self.cve_btn.setMinimumHeight(28)
        self.cve_btn.setEnabled(False)
        self.cve_btn.setStyleSheet("padding: 4px 10px;")
        self.cve_btn.setToolTip("Query official NVD REST API v2.0 for detected CPEs (read-only)")
        self.cve_btn.clicked.connect(self._on_check_cves_clicked)
        audit_row.addWidget(self.cve_btn)
        info_layout.addLayout(audit_row)

        # Optional unchecked-by-default toggle for intrusive SSH auth-methods NSE script
        self.ssh_auth_cb = QCheckBox("Include ssh-auth-methods (TCP 22, intrusive)")
        self.ssh_auth_cb.setChecked(False)
        self.ssh_auth_cb.setMinimumHeight(22)
        self.ssh_auth_cb.setStyleSheet("color: #94A3B8; font-size: 11px;")
        self.ssh_auth_cb.setToolTip(
            "Nmap classifies ssh-auth-methods as 'intrusive' because it initiates an "
            "authentication attempt against TCP 22 that targets will likely log."
        )
        info_layout.addWidget(self.ssh_auth_cb)

        # Honest Windows/macOS/0-port coverage note
        self.coverage_banner = QLabel(
            "Unauthenticated network scans check exposed services only—missing OS patches and "
            "outdated desktop apps require credentialed scanning (e.g., Greenbone/OpenVAS) or "
            "an endpoint agent (e.g., Wazuh)."
        )
        self.coverage_banner.setWordWrap(True)
        self.coverage_banner.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        self.coverage_banner.setStyleSheet(
            "background-color: #0F2942; border: 1px solid #0369A1; border-radius: 6px; "
            "color: #BAE6FD; padding: 6px 9px; font-size: 11px;"
        )
        self.coverage_banner.setVisible(False)
        info_layout.addWidget(self.coverage_banner)

        # Action row 2: Additive per-host multi-tool checks
        tools_grid = QGridLayout()
        tools_grid.setHorizontalSpacing(6)
        tools_grid.setVerticalSpacing(5)

        compact_btn_style = "padding: 4px 10px; font-size: 12px;"
        self.nuclei_btn = QPushButton("Nuclei")
        self.nuclei_btn.setMinimumHeight(28)
        self.nuclei_btn.setEnabled(False)
        self.nuclei_btn.setStyleSheet(compact_btn_style)
        self.nuclei_btn.setToolTip("Run Nuclei template checks (-jsonl -silent) against selected host")
        self.nuclei_btn.clicked.connect(self._on_run_nuclei_clicked)

        testssl_wrap = QWidget()
        testssl_layout = QHBoxLayout(testssl_wrap)
        testssl_layout.setContentsMargins(0, 0, 0, 0)
        testssl_layout.setSpacing(4)
        self.testssl_btn = QPushButton("testssl.sh")
        self.testssl_btn.setMinimumHeight(28)
        self.testssl_btn.setEnabled(False)
        self.testssl_btn.setStyleSheet(compact_btn_style)
        self.testssl_btn.setToolTip("Run testssl.sh TLS audit against selected host:port")
        self.testssl_btn.clicked.connect(self._on_run_testssl_clicked)
        self.testssl_port_spin = QSpinBox()
        self.testssl_port_spin.setMinimumHeight(28)
        self.testssl_port_spin.setRange(1, 65535)
        self.testssl_port_spin.setValue(TESTSSL_DEFAULT_PORT)
        self.testssl_port_spin.setPrefix(":")
        self.testssl_port_spin.setFixedWidth(72)
        self.testssl_port_spin.setStyleSheet("padding: 3px 5px; font-size: 11px;")
        self.testssl_port_spin.setToolTip("Target TLS port for testssl.sh")
        testssl_layout.addWidget(self.testssl_btn, stretch=1)
        testssl_layout.addWidget(self.testssl_port_spin)

        self.nikto_btn = QPushButton("Nikto")
        self.nikto_btn.setMinimumHeight(28)
        self.nikto_btn.setEnabled(False)
        self.nikto_btn.setStyleSheet(compact_btn_style)
        self.nikto_btn.setToolTip("Run Nikto web server audit (Nikto does not rate severity)")
        self.nikto_btn.clicked.connect(self._on_run_nikto_clicked)

        self.zap_btn = QPushButton("OWASP ZAP")
        self.zap_btn.setMinimumHeight(28)
        self.zap_btn.setEnabled(False)
        self.zap_btn.setStyleSheet(compact_btn_style)
        self.zap_btn.setToolTip("Run OWASP ZAP spider + active scan via daemon API (requires authorization confirmation)")
        self.zap_btn.clicked.connect(self._on_run_zap_clicked)

        self.whatweb_btn = QPushButton("WhatWeb")
        self.whatweb_btn.setMinimumHeight(28)
        self.whatweb_btn.setEnabled(False)
        self.whatweb_btn.setStyleSheet(compact_btn_style)
        self.whatweb_btn.setToolTip("Run WhatWeb technology fingerprinting (shown in Metadata & Notes)")
        self.whatweb_btn.clicked.connect(self._on_run_whatweb_clicked)

        tools_grid.addWidget(self.nuclei_btn, 0, 0)
        tools_grid.addWidget(testssl_wrap, 0, 1)
        tools_grid.addWidget(self.nikto_btn, 0, 2)
        tools_grid.addWidget(self.zap_btn, 1, 0)
        tools_grid.addWidget(self.whatweb_btn, 1, 1)
        info_layout.addLayout(tools_grid)

        # Per-tool outcome status strip
        self.tool_status_row = QHBoxLayout()
        self.tool_status_row.setSpacing(6)
        self.tool_status_widgets: dict[str, QLabel] = {}
        self.tool_status_container = QWidget()
        self.tool_status_container.setLayout(self.tool_status_row)
        self.tool_status_container.setVisible(False)
        info_layout.addWidget(self.tool_status_container)

        # Metadata summary grid (organized 3x2 grid)
        meta_frame = QFrame()
        meta_frame.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
        meta_frame.setStyleSheet("background-color: #0B1220; border: 1px solid #1E293B; border-radius: 6px;")
        meta_grid = QGridLayout(meta_frame)
        meta_grid.setContentsMargins(10, 8, 10, 8)
        meta_grid.setHorizontalSpacing(14)
        meta_grid.setVerticalSpacing(5)

        self.lbl_ip = self._make_meta_label("—")
        self.lbl_mac = self._make_meta_label("—")
        self.lbl_vendor = self._make_meta_label("—")
        self.lbl_hostname = self._make_meta_label("—")
        self.lbl_os = self._make_meta_label("Not fingerprinted")
        self.lbl_latency = self._make_meta_label("—")

        meta_grid.addWidget(self._make_key_label("IP:"), 0, 0)
        meta_grid.addWidget(self.lbl_ip, 0, 1)
        meta_grid.addWidget(self._make_key_label("MAC:"), 0, 2)
        meta_grid.addWidget(self.lbl_mac, 0, 3)

        meta_grid.addWidget(self._make_key_label("Vendor:"), 1, 0)
        meta_grid.addWidget(self.lbl_vendor, 1, 1)
        meta_grid.addWidget(self._make_key_label("Hostname:"), 1, 2)
        meta_grid.addWidget(self.lbl_hostname, 1, 3)

        meta_grid.addWidget(self._make_key_label("OS:"), 2, 0)
        meta_grid.addWidget(self.lbl_os, 2, 1)
        meta_grid.addWidget(self._make_key_label("Latency:"), 2, 2)
        meta_grid.addWidget(self.lbl_latency, 2, 3)

        meta_grid.setColumnStretch(1, 1)
        meta_grid.setColumnStretch(3, 1)
        info_layout.addWidget(meta_frame)

        layout.addWidget(self.info_section)

        # Tabs: Open Ports | Vulnerabilities | Metadata & Notes (full vertical stretch)
        self.tabs = QTabWidget()
        self.tabs.setMinimumHeight(260)

        # Tab 1: Ports Table
        self.ports_table = QTableWidget(0, 5)
        self.ports_table.setHorizontalHeaderLabels(["Port / Proto", "State", "Service", "Product / Banner", "CPE"])
        self.ports_table.setAlternatingRowColors(True)
        self.ports_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.ports_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.ports_table.verticalHeader().setVisible(False)
        p_header = self.ports_table.horizontalHeader()
        p_header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        p_header.setStretchLastSection(True)
        p_header.setMinimumSectionSize(70)
        self.tabs.addTab(self.ports_table, "Open Ports (0)")

        # Tab 2: Filter Bar + Resizable Vertical QSplitter (65% table / 35% detail pane)
        cve_tab = QWidget()
        cve_layout = QVBoxLayout(cve_tab)
        cve_layout.setContentsMargins(6, 6, 6, 6)
        cve_layout.setSpacing(6)

        filter_row = QHBoxLayout()
        filter_row.setSpacing(6)
        self.vuln_search_input = QLineEdit()
        self.vuln_search_input.setPlaceholderText("Filter by ID, description, or evidence...")
        self.vuln_search_input.setMinimumWidth(120)
        self.vuln_search_input.textChanged.connect(self._apply_vuln_filters)
        filter_row.addWidget(self.vuln_search_input, stretch=1)

        self.vuln_sev_filter = QComboBox()
        self.vuln_sev_filter.addItems(["All", "Critical", "High", "Medium", "Low", "Info"])
        self.vuln_sev_filter.setToolTip("Filter findings by severity")
        self.vuln_sev_filter.currentTextChanged.connect(self._apply_vuln_filters)
        filter_row.addWidget(self.vuln_sev_filter)

        self.vuln_source_filter = QComboBox()
        self.vuln_source_filter.addItems(
            ["All", "NVD", "Nmap NSE", "testssl.sh", "Nuclei", "Nikto", "OWASP ZAP", "WhatWeb"]
        )
        self.vuln_source_filter.setToolTip("Filter findings by source tool")
        self.vuln_source_filter.currentTextChanged.connect(self._apply_vuln_filters)
        filter_row.addWidget(self.vuln_source_filter)

        self.vuln_count_lbl = QLabel("Showing 0 of 0")
        self.vuln_count_lbl.setStyleSheet("color: #94A3B8; font-size: 11px; font-weight: 600;")
        filter_row.addWidget(self.vuln_count_lbl)

        self.vuln_instances_cb = QCheckBox("All Instances")
        self.vuln_instances_cb.setStyleSheet("color: #94A3B8; font-size: 11px;")
        self.vuln_instances_cb.setToolTip("Switch between deduplicated Unique Findings and raw Alert Instances")
        self.vuln_instances_cb.toggled.connect(self._apply_vuln_filters)
        filter_row.addWidget(self.vuln_instances_cb)

        self.vuln_show_fp_cb = QCheckBox("Show FPs")
        self.vuln_show_fp_cb.setStyleSheet("color: #94A3B8; font-size: 11px;")
        self.vuln_show_fp_cb.setToolTip("Include dismissed False Positives / Accepted Risk")
        self.vuln_show_fp_cb.toggled.connect(self._apply_vuln_filters)
        filter_row.addWidget(self.vuln_show_fp_cb)

        self.expand_finding_btn = QPushButton("⤢")
        self.expand_finding_btn.setFixedSize(28, 28)
        self.expand_finding_btn.setToolTip("Open selected finding in a spacious pop-out dialog (or double-click row)")
        self.expand_finding_btn.clicked.connect(self._open_selected_finding_dialog)
        filter_row.addWidget(self.expand_finding_btn)

        cve_layout.addLayout(filter_row)

        self.vuln_splitter = QSplitter(Qt.Orientation.Vertical)
        self.vuln_splitter.setChildrenCollapsible(False)

        self.cve_table = QTableWidget(0, 7)
        self.cve_table.setHorizontalHeaderLabels(
            ["Source", "ID", "Severity", "Confidence", "Triage", "Hits", "Target / Matched CPE"]
        )
        self.cve_table.setAlternatingRowColors(True)
        self.cve_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.cve_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.cve_table.verticalHeader().setVisible(False)
        self.cve_table.setMinimumHeight(110)
        c_header = self.cve_table.horizontalHeader()
        c_header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        c_header.setStretchLastSection(True)
        c_header.setMinimumSectionSize(58)
        self.cve_table.itemSelectionChanged.connect(self._on_cve_selected)
        self.cve_table.cellDoubleClicked.connect(lambda _r, _c: self._open_selected_finding_dialog())
        self.vuln_splitter.addWidget(self.cve_table)

        self.evidence_viewer = EvidenceViewerWidget(self)
        self.evidence_viewer.setMinimumHeight(120)
        self.evidence_viewer.triage_updated.connect(self.triage_updated.emit)
        self.cve_detail_browser = self.evidence_viewer.summary_browser
        self.vuln_splitter.addWidget(self.evidence_viewer)
        self.vuln_splitter.setStretchFactor(0, 62)
        self.vuln_splitter.setStretchFactor(1, 38)
        self.vuln_splitter.setSizes([310, 190])
        cve_layout.addWidget(self.vuln_splitter, stretch=1)

        self.tabs.addTab(cve_tab, "Vulnerabilities (0)")

        # Tab 3: Host Notes, WhatWeb Technologies & OS Candidates
        self.notes_browser = QTextBrowser()
        self.tabs.addTab(self.notes_browser, "Metadata & Notes")

        layout.addWidget(self.tabs, stretch=1)
        detail_scroll.setWidget(detail_page)
        self.content_stack.addWidget(detail_scroll)
        self.content_stack.setCurrentIndex(0)

    def _toggle_info_section(self, expanded: bool) -> None:
        self.info_section.setVisible(expanded)
        self.info_toggle_btn.setText("▾ Host Info & Scanners" if expanded else "▸ Host Info & Scanners")

    def set_maximized(self, maximized: bool) -> None:
        self._maximized = maximized
        if maximized:
            self.maximize_btn.setText("❐")
            self.maximize_btn.setToolTip("Restore layout (Esc / F11 / Ctrl+Shift+M)")
        else:
            self.maximize_btn.setText("□")
            self.maximize_btn.setToolTip("Maximize Device Inspection (F11 / Ctrl+Shift+M)")

    @staticmethod
    def _make_key_label(text: str) -> QLabel:
        lbl = QLabel(text)
        lbl.setStyleSheet("color: #94A3B8; font-weight: 600;")
        return lbl

    @staticmethod
    def _make_meta_label(text: str) -> QLabel:
        lbl = QLabel(text)
        lbl.setWordWrap(True)
        lbl.setStyleSheet("color: #F1F5F9;")
        lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        return lbl

    def set_custom_profiles(self, profiles: dict[str, CustomScanProfile]) -> None:
        self._custom_profiles = dict(profiles)
        self.profile_combo.blockSignals(True)
        self.profile_combo.clear()
        for pid, cfg in SCAN_PROFILES.items():
            self.profile_combo.addItem(cfg.label, userData=pid)
        for pid, cp in self._custom_profiles.items():
            self.profile_combo.addItem(f"Custom: {cp.name} ({cp.timing_template})", userData=pid)
        self.profile_combo.blockSignals(False)

    def _open_custom_profile_dialog(self) -> None:
        dlg = CustomProfileDialog(self)
        if dlg.exec() and dlg.created_profile is not None:
            cp = dlg.created_profile
            self._custom_profiles[cp.id] = cp
            self.profile_combo.addItem(f"Custom: {cp.name} ({cp.timing_template})", userData=cp.id)
            self.profile_combo.setCurrentIndex(self.profile_combo.count() - 1)
            self.custom_profile_added.emit(cp)

    def include_ssh_auth(self) -> bool:
        return bool(self.ssh_auth_cb.isChecked())

    @staticmethod
    def _needs_coverage_note(host: HostRecord) -> bool:
        os_text = " ".join(
            [o.name or "" for o in host.os_matches] + [o.os_family or "" for o in host.os_matches]
        ).lower()
        vendor_text = (host.vendor or "").lower()
        is_win_mac = any(tok in os_text for tok in ("windows", "mac os", "macos", "darwin", "os x")) or (
            "apple" in vendor_text
        )
        has_open_ports = any(p.state in ("open", "open|filtered") for p in host.ports)
        return is_win_mac or not has_open_ports

    def get_custom_profile(self, profile_id: str) -> Optional[CustomScanProfile]:
        return self._custom_profiles.get(profile_id)

    def set_busy(self, busy: bool) -> None:
        self._scan_busy = busy
        self._update_buttons()

    def set_tool_availability(self, availability: dict[str, tuple[bool, str]]) -> None:
        """Update hover tooltips on optional tool buttons based on startup checks."""
        btn_map = {
            "Nuclei": (
                self.nuclei_btn,
                "Run Nuclei template checks (-jsonl -silent) against selected host",
            ),
            "testssl.sh": (
                self.testssl_btn,
                "Run testssl.sh TLS audit against selected host:port",
            ),
            "Nikto": (
                self.nikto_btn,
                "Run Nikto web server audit (Nikto does not rate severity)",
            ),
            "ZAP": (
                self.zap_btn,
                "Run OWASP ZAP spider + active scan (auto-starts local daemon if needed; requires confirmation)",
            ),
            "WhatWeb": (
                self.whatweb_btn,
                "Run WhatWeb technology fingerprinting (shown in Metadata & Notes)",
            ),
        }
        for tool_name, (btn, default_tip) in btn_map.items():
            if tool_name not in availability:
                continue
            ok, detail = availability[tool_name]
            if ok:
                btn.setToolTip(f"{default_tip}\nStatus: {detail}")
            else:
                btn.setToolTip(f"[Missing] {detail}")

    def _update_buttons(self) -> None:
        has_host = self._current_host is not None
        enabled = has_host and not self._scan_busy
        self.audit_btn.setEnabled(enabled)
        has_cpes = bool(self._current_host and self._current_host.collect_cpes())
        self.cve_btn.setEnabled(has_host and has_cpes and not self._scan_busy)
        for btn in (self.nuclei_btn, self.testssl_btn, self.nikto_btn, self.zap_btn, self.whatweb_btn):
            btn.setEnabled(enabled)

    @staticmethod
    def _normalize_cve_severity(raw_sev: str) -> str:
        mapping = {
            "CRITICAL": "Critical",
            "HIGH": "High",
            "MEDIUM": "Medium",
            "LOW": "Low",
            "INFO": "Informational",
            "INFORMATIONAL": "Informational",
        }
        return mapping.get((raw_sev or "").strip().upper(), "Unknown")

    def _render_tool_status_pills(self, host: Optional[HostRecord]) -> None:
        while self.tool_status_row.count():
            item = self.tool_status_row.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.deleteLater()
        self.tool_status_widgets.clear()

        if not host or not host.tool_statuses:
            self.tool_status_container.setVisible(False)
            return

        for tool_name, info in host.tool_statuses.items():
            status = str(info.get("status", "")).lower()
            message = str(info.get("message", ""))
            pill = QLabel()
            pill.setTextFormat(Qt.TextFormat.PlainText)
            if status == ScanOutcomeStatus.MISSING.value:
                pill.setText(f"{tool_name}: not installed")
                pill.setStyleSheet(
                    "background-color: #450A0A; border: 1px solid #DC2626; "
                    "border-radius: 9px; color: #FECACA; padding: 2px 8px; font-size: 11px;"
                )
            elif status == ScanOutcomeStatus.PARSE_ERROR.value:
                pill.setText(f"{tool_name}: output could not be parsed")
                pill.setStyleSheet(
                    "background-color: #451A03; border: 1px solid #B45309; "
                    "border-radius: 9px; color: #FDE68A; padding: 2px 8px; font-size: 11px;"
                )
            elif status == ScanOutcomeStatus.FAILED.value:
                compact = message if len(message) <= 34 else "Partial/Error — see log"
                pill.setText(f"{tool_name}: {compact or 'Scan failed'}")
                pill.setStyleSheet(
                    "background-color: #450A0A; border: 1px solid #DC2626; "
                    "border-radius: 9px; color: #FECACA; padding: 2px 8px; font-size: 11px;"
                )
            else:
                compact_ok = message if len(message) <= 34 else f"{message[:31]}…"
                pill.setText(f"{tool_name}: {compact_ok or '0 findings'}")
                pill.setStyleSheet(
                    "background-color: #064E3B; border: 1px solid #059669; "
                    "border-radius: 9px; color: #A7F3D0; padding: 2px 8px; font-size: 11px;"
                )
            raw_err = str(info.get("raw_error", "") or message)
            if raw_err:
                pill.setToolTip(raw_err)
            self.tool_status_row.addWidget(pill)
            self.tool_status_widgets[tool_name] = pill

        self.tool_status_row.addStretch(1)
        self.tool_status_container.setVisible(True)

    def set_triage_map(self, triage_map: dict[str, dict]) -> None:
        self._triage_map = dict(triage_map)
        if self._current_host is not None:
            self._unique_findings = deduplicate_host_findings(self._current_host, self._triage_map)
            self._apply_vuln_filters()

    def _apply_vuln_filters(self) -> None:
        query = (self.vuln_search_input.text() or "").strip().lower()
        sev_choice = self.vuln_sev_filter.currentText()
        src_choice = self.vuln_source_filter.currentText()
        show_instances = self.vuln_instances_cb.isChecked()
        show_fp = self.vuln_show_fp_cb.isChecked()

        rows: List[tuple[UniqueFinding, Optional[object]]] = []
        for uf in self._unique_findings:
            if not show_fp and uf.is_false_positive:
                continue
            if src_choice != "All":
                if src_choice == "OWASP ZAP":
                    if uf.source not in ("ZAP", "OWASP ZAP"):
                        continue
                elif uf.source.lower() != src_choice.lower():
                    continue
            if sev_choice != "All":
                target_sev = "Info" if sev_choice in ("Info", "Informational") else sev_choice
                if uf.severity != target_sev:
                    continue
            blob = " ".join(
                [uf.rule_id, uf.title, uf.where_discovered, uf.why_concern, " ".join(uf.cve_ids), uf.source]
            ).lower()
            if query and query not in blob:
                continue

            if show_instances:
                for inst in uf.instances:
                    rows.append((uf, inst))
            else:
                rows.append((uf, None))

        self._filtered_unique_rows = rows
        self._filtered_vuln_rows = [(uf.source, uf) for uf, _inst in rows]

        self.cve_table.setRowCount(len(rows))
        for row_idx, (uf, inst) in enumerate(rows):
            self.cve_table.setItem(row_idx, 0, QTableWidgetItem(uf.source))
            self.cve_table.setItem(row_idx, 1, QTableWidgetItem(uf.rule_id))
            sev_item = QTableWidgetItem(uf.severity)
            sev_key = "Informational" if uf.severity == "Info" else uf.severity
            bg_hex, fg_hex = SEVERITY_COLORS.get(sev_key, SEVERITY_COLORS["Informational"])
            sev_item.setBackground(QColor(bg_hex))
            sev_item.setForeground(QColor(fg_hex))
            self.cve_table.setItem(row_idx, 2, sev_item)
            self.cve_table.setItem(row_idx, 3, QTableWidgetItem(uf.confidence))
            self.cve_table.setItem(row_idx, 4, QTableWidgetItem(uf.triage_status))
            hits_str = "1" if inst is not None else str(uf.occurrence_count)
            self.cve_table.setItem(row_idx, 5, QTableWidgetItem(hits_str))
            target_label = (
                getattr(inst, "endpoint", "") if inst is not None else (uf.title or uf.where_discovered or "—")
            )
            self.cve_table.setItem(row_idx, 6, QTableWidgetItem(target_label))

        self.cve_table.resizeColumnsToContents()
        total = sum(f.occurrence_count for f in self._unique_findings) if show_instances else len(self._unique_findings)
        shown = len(rows)
        self.vuln_count_lbl.setText(f"Showing {shown} of {total}")
        self.tabs.setTabText(1, f"Vulnerabilities ({len(self._unique_findings)})")
        if rows:
            self.cve_table.selectRow(0)
        else:
            self.evidence_viewer.clear()

    def _open_selected_finding_dialog(self) -> None:
        rows = self.cve_table.selectionModel().selectedRows()
        if not rows:
            return
        idx = rows[0].row()
        if 0 <= idx < len(self._filtered_unique_rows):
            uf, _inst = self._filtered_unique_rows[idx]
            dlg = StructuredFindingDialog(uf, self)
            dlg.triage_updated.connect(self.triage_updated.emit)
            dlg.exec()

    def display_host(self, host: Optional[HostRecord]) -> None:
        """Render the full state of the selected HostRecord, or a clean empty state."""
        self._current_host = host
        self._update_buttons()

        if host is None:
            self.title_label.setText("Device Inspection")
            self.lbl_ip.setText("—")
            self.lbl_mac.setText("—")
            self.lbl_vendor.setText("—")
            self.lbl_hostname.setText("—")
            self.lbl_os.setText("Not fingerprinted")
            self.lbl_latency.setText("—")
            self.ports_table.setRowCount(0)
            self._merged_vuln_rows = []
            self._filtered_vuln_rows = []
            self._unique_findings = []
            self._filtered_unique_rows = []
            self.cve_table.setRowCount(0)
            self.vuln_count_lbl.setText("Showing 0 of 0")
            self.evidence_viewer.clear()
            self.notes_browser.clear()
            self._render_tool_status_pills(None)
            self.tabs.setTabText(0, "Open Ports (0)")
            self.tabs.setTabText(1, "Vulnerabilities (0)")
            self.content_stack.setCurrentIndex(0)
            return

        self.content_stack.setCurrentIndex(1)
        self.coverage_banner.setVisible(self._needs_coverage_note(host))
        display_name = host.hostname or host.vendor or host.ip_address
        self.title_label.setText(f"{host.ip_address} — {display_name}  [{classify_device(host)}]")
        self.lbl_ip.setText(host.ip_address)
        self.lbl_mac.setText(host.mac_address or "—")
        self.lbl_vendor.setText(host.vendor or "Unknown")

        all_names = [n for n in [host.hostname, *host.hostnames_extra] if n]
        self.lbl_hostname.setText(", ".join(all_names) if all_names else "—")

        os_primary = host.primary_os
        self.lbl_os.setText(f"{os_primary.name} ({os_primary.accuracy}%)" if os_primary else "Not fingerprinted")
        self.lbl_latency.setText(f"{host.latency_ms} ms" if host.latency_ms is not None else "—")

        # Populate Ports table
        self.ports_table.setRowCount(len(host.ports))
        for row_idx, port in enumerate(host.ports):
            self.ports_table.setItem(row_idx, 0, QTableWidgetItem(f"{port.port}/{port.protocol}"))
            self.ports_table.setItem(row_idx, 1, QTableWidgetItem(port.state))
            self.ports_table.setItem(row_idx, 2, QTableWidgetItem(port.service))
            self.ports_table.setItem(row_idx, 3, QTableWidgetItem(port.banner))
            self.ports_table.setItem(row_idx, 4, QTableWidgetItem(port.cpe or "—"))
        self.ports_table.resizeColumnsToContents()
        self.tabs.setTabText(0, f"Open Ports ({len(host.ports)})")

        # Render explicit per-tool outcome badges
        self._render_tool_status_pills(host)

        # Merge NVD host.cves + multi-tool host.findings, sorted by severity
        merged: List[Tuple[str, object]] = []
        for cve in host.cves:
            merged.append(("NVD", cve))
        for finding in host.findings:
            merged.append((finding.source_tool, finding))

        def _row_sort_key(item: Tuple[str, object]) -> tuple[int, str, str]:
            source, obj = item
            if isinstance(obj, CVEEntry):
                norm_sev = self._normalize_cve_severity(obj.severity)
                return (SEVERITY_RANK.get(norm_sev, 5), source, obj.cve_id)
            if isinstance(obj, SecurityFinding):
                return (SEVERITY_RANK.get(obj.severity, 5), source, obj.finding_id)
            return (5, source, "")

        merged.sort(key=_row_sort_key)
        self._merged_vuln_rows = merged
        self._unique_findings = deduplicate_host_findings(host, self._triage_map)
        self._apply_vuln_filters()

        # Populate Metadata & Notes tab (including WhatWeb TechFingerprints)
        esc = html.escape
        os_list_html = "".join(
            f"<li>{esc(o.name)} — <b>{o.accuracy}%</b> "
            f"(<code>{esc(o.cpe or 'no CPE')}</code>)</li>"
            for o in host.os_matches
        ) or "<li>No OS fingerprint matches yet. Run Standard Audit (-O) as root/Admin.</li>"

        tech_list_html = "".join(
            f"<li><b>{esc(t.plugin_name)}</b>"
            + (f" — <code>{esc(t.version)}</code>" if t.version else "")
            + "</li>"
            for t in host.tech_fingerprints
        ) or "<li>No technologies fingerprinted yet. Click WhatWeb above to fingerprint.</li>"

        notes_list_html = "".join(f"<li>{esc(n)}</li>" for n in host.notes) or "<li>None</li>"
        protos = ", ".join(host.passive_protocols) if host.passive_protocols else "None"

        self.notes_browser.setHtml(
            f"""
            <p><b>Discovery Method:</b> {esc(host.discovery_method)}<br>
            <b>Passive Protocols Observed:</b> {esc(protos)}<br>
            <b>First Seen:</b> {esc(host.first_seen)}<br>
            <b>Last Seen:</b> {esc(host.last_seen)}<br>
            <b>Last Audit Profile:</b> {esc(host.last_audit_profile or 'None')}</p>
            <p><b>Detected Technologies (WhatWeb):</b></p>
            <ul>{tech_list_html}</ul>
            <p><b>OS Fingerprint Candidates:</b></p>
            <ul>{os_list_html}</ul>
            <p><b>Observed Traffic Notes:</b></p>
            <ul>{notes_list_html}</ul>
            """
        )

    def _on_cve_selected(self) -> None:
        if not self._current_host:
            return
        rows = self.cve_table.selectionModel().selectedRows()
        if not rows:
            self.evidence_viewer.clear()
            return
        idx = rows[0].row()
        if 0 <= idx < len(self._filtered_unique_rows):
            self.evidence_viewer.display_finding(self._filtered_unique_rows[idx][0])

    def _on_run_audit_clicked(self) -> None:
        if not self._current_host:
            return
        profile_id = self.profile_combo.currentData()
        self.run_audit_requested.emit(self._current_host.ip_address, profile_id)

    def _on_check_cves_clicked(self) -> None:
        if not self._current_host:
            return
        self.check_cves_requested.emit(self._current_host.ip_address)

    def _on_run_nuclei_clicked(self) -> None:
        if not self._current_host:
            return
        self.run_nuclei_requested.emit(self._current_host.ip_address)

    def _confirm_open_port(self, tool_name: str, target_port: Optional[int] = None) -> bool:
        """Warn cleanly before launching web/TLS scanners when target ports do not appear open."""
        host = self._current_host
        if host is None:
            return False

        open_tcp_ports = {
            p.port: (p.service or "").lower()
            for p in host.ports
            if (p.protocol or "tcp").lower() == "tcp" and (p.state or "") in ("open", "open|filtered")
        }
        audited = bool(host.last_audit_profile or host.ports)

        if target_port is not None:
            if not audited or target_port not in open_tcp_ports:
                detail = (
                    f"No open ports have been recorded for {host.ip_address}."
                    if not open_tcp_ports
                    else f"Open TCP ports detected: {', '.join(str(p) for p in sorted(open_tcp_ports))}."
                )
                reply = QMessageBox.warning(
                    self,
                    f"{tool_name} — Port {target_port} Not Open",
                    f"TCP port {target_port} does not appear open on {host.ip_address}.\n{detail}\n\n"
                    f"Run {tool_name} against port {target_port} anyway?",
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                    QMessageBox.StandardButton.No,
                )
                return reply == QMessageBox.StandardButton.Yes
            return True

        has_web_port = any(
            (port in self._COMMON_WEB_PORTS) or ("http" in svc)
            for port, svc in open_tcp_ports.items()
        )
        if not has_web_port:
            detail = (
                f"No open ports have been recorded for {host.ip_address}. Run an Audit first or proceed manually."
                if not open_tcp_ports
                else f"Open TCP ports detected ({', '.join(str(p) for p in sorted(open_tcp_ports))}) do not include common HTTP/HTTPS ports."
            )
            reply = QMessageBox.warning(
                self,
                f"{tool_name} — No Open Web Port Detected",
                f"No open web port was detected on {host.ip_address}.\n{detail}\n\n"
                f"Run {tool_name} anyway?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            return reply == QMessageBox.StandardButton.Yes
        return True

    def _on_run_testssl_clicked(self) -> None:
        if not self._current_host:
            return
        port = int(self.testssl_port_spin.value())
        if not self._confirm_open_port("testssl.sh", target_port=port):
            return
        self.run_testssl_requested.emit(self._current_host.ip_address, port)

    def _on_run_nikto_clicked(self) -> None:
        if not self._current_host:
            return
        if not self._confirm_open_port("Nikto"):
            return
        self.run_nikto_requested.emit(self._current_host.ip_address)

    def _on_run_zap_clicked(self) -> None:
        if not self._current_host:
            return
        if not self._confirm_open_port("OWASP ZAP"):
            return
        target_ip = self._current_host.ip_address
        reply = QMessageBox.warning(
            self,
            "Confirm Authorized OWASP ZAP Active Scan",
            f"This sends live attack payloads to {target_ip} via the OWASP ZAP daemon.\n\n"
            "Unlike passive checks, active scanning is intrusive and should only be run against "
            "targets you are explicitly authorized to test.\n\n"
            "Confirm you are authorized to run an active scan on this target?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply == QMessageBox.StandardButton.Yes:
            self.run_zap_requested.emit(target_ip)

    def _on_run_whatweb_clicked(self) -> None:
        if not self._current_host:
            return
        if not self._confirm_open_port("WhatWeb"):
            return
        self.run_whatweb_requested.emit(self._current_host.ip_address)
