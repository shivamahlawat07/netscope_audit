"""Main dark-mode PyQt6 application window with sidebar, sortable/searchable host table, console drawer, and export."""

from __future__ import annotations

import html
import ipaddress
import json
import platform
import time
from datetime import datetime
from typing import Dict, List, Optional, Tuple

from PyQt6.QtCore import QAbstractTableModel, QModelIndex, QRectF, QSettings, QSortFilterProxyModel, Qt
from PyQt6.QtGui import QColor, QFont, QKeySequence, QPainter, QShortcut, QTextCursor
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QRadioButton,
    QSplitter,
    QStackedWidget,
    QStyledItemDelegate,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from netscope import __app_name__, __version__
from netscope.config import CustomScanProfile
from netscope.engines.privileged_runner import is_linux, is_pkexec_available
from netscope.engines.subprocess_runner import strip_ansi
from netscope.core.findings import compute_accurate_metrics, deduplicate_host_findings
from netscope.gui.device_detail import DeviceDetailPanel
from netscope.gui.theme import DARK_STYLESHEET
from netscope.gui.topology_dialog import CompareSessionsDialog, TopologyDialog
from netscope.ui.views import (
    EmbeddedTopologyView,
    FindingsTriageView,
    HistoryCompareView,
    OverviewDashboardView,
    ReportsView,
)
from netscope.gui.workers import (
    ActiveDiscoveryWorker,
    ArpDiscoveryWorker,
    BaseScanWorker,
    CVELookupWorker,
    DeviceAuditWorker,
    NiktoScanWorker,
    NucleiScanWorker,
    PassiveScanWorker,
    TestSSLScanWorker,
    WhatWebScanWorker,
    ZapScanWorker,
)
from netscope.models import CVEEntry, HostRecord, ScanOutcomeStatus, ScanSession, ToolRunResult, utc_now_iso
from netscope.services.history_store import HistoryStore
from netscope.services.nvd_client import NVDClient
from netscope.services.report_exporter import ReportExporter
from netscope.services.zap_scanner import ZapDaemonManager
from netscope.utils.device_classifier import classify_device
from netscope.utils.logger import get_app_logger, log_message
from netscope.utils.privileges import (
    NetworkInterfaceInfo,
    check_nmap_installed,
    get_privilege_guidance,
    is_privileged,
    list_network_interfaces,
)
from netscope.utils.tool_checks import check_all_tools


class StatusPillDelegate(QStyledItemDelegate):
    """Renders the Status column as a clean rounded pill badge."""

    def paint(self, painter: QPainter, option, index: QModelIndex) -> None:
        text = str(index.data(Qt.ItemDataRole.DisplayRole) or "")
        host = index.data(Qt.ItemDataRole.UserRole)
        if not text:
            super().paint(painter, option, index)
            return

        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        # Draw selection background if selected
        if option.state & option.state.State_Selected:
            painter.fillRect(option.rect, option.palette.highlight())
        else:
            bg = index.data(Qt.ItemDataRole.BackgroundRole)
            if bg is not None:
                painter.fillRect(option.rect, bg)

        is_up = bool(host and (host.status or "").lower() == "up")
        has_issues = "(" in text and not text.endswith("(0)")
        if not is_up:
            fill, fg = QColor("#450A0A"), QColor("#FECACA")
        elif has_issues:
            fill, fg = QColor("#78350F"), QColor("#FDE68A")
        else:
            fill, fg = QColor("#064E3B"), QColor("#6EE7B7")

        rect = option.rect.adjusted(6, 5, -6, -5)
        painter.setBrush(fill)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.drawRoundedRect(QRectF(rect), 10.0, 10.0)

        font = QFont(option.font)
        font.setPointSize(max(8, font.pointSize() - 1))
        font.setWeight(QFont.Weight.DemiBold)
        painter.setFont(font)
        painter.setPen(fg)
        painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, text)
        painter.restore()


class HostTableModel(QAbstractTableModel):
    """Table model backed by an ordered list of HostRecord items."""

    COLUMNS = [
        "Status",
        "IP Address",
        "MAC Address",
        "Hardware / Vendor",
        "Hostname",
        "OS / Fingerprint",
        "Open Ports",
        "Last Seen",
    ]
    DEFAULT_COLUMN_WIDTHS = [108, 130, 150, 175, 185, 170, 110, 145]

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._hosts: List[HostRecord] = []
        self._triage_map: Dict[str, dict] = {}

    def set_triage_map(self, triage_map: Dict[str, dict]) -> None:
        self._triage_map = dict(triage_map)
        if self._hosts:
            self.dataChanged.emit(self.index(0, 0), self.index(len(self._hosts) - 1, 0))

    def rowCount(self, parent: Optional[QModelIndex] = None) -> int:
        del parent
        return len(self._hosts)

    def columnCount(self, parent: Optional[QModelIndex] = None) -> int:
        del parent
        return len(self.COLUMNS)

    def headerData(self, section: int, orientation: Qt.Orientation, role: int = Qt.ItemDataRole.DisplayRole):
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal:
            return self.COLUMNS[section]
        return None

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        host = self._hosts[index.row()]
        col = index.column()

        if role == Qt.ItemDataRole.DisplayRole:
            if col == 0:
                unique = deduplicate_host_findings(host, self._triage_map)
                active_unique = sum(1 for f in unique if f.is_active_risk)
                if active_unique:
                    return f"{host.status} ({active_unique})"
                return host.status
            if col == 1:
                return host.ip_address
            if col == 2:
                return host.mac_address or "—"
            if col == 3:
                return host.vendor or "Unknown"
            if col == 4:
                return host.hostname or "—"
            if col == 5:
                os_primary = host.primary_os
                if os_primary:
                    return f"{os_primary.name} ({os_primary.accuracy}%)"
                return classify_device(host)
            if col == 6:
                if not host.ports:
                    return "—"
                open_ports = [p for p in host.ports if p.state in ("open", "open|filtered")]
                preview = ", ".join(str(p.port) for p in open_ports[:4])
                if len(open_ports) > 4:
                    preview += ", …"
                return f"{len(open_ports)} ({preview})" if open_ports else "0"
            if col == 7:
                return (host.last_seen or "—").replace(" UTC", "")

        if role == Qt.ItemDataRole.ToolTipRole:
            if col == 0:
                unique = deduplicate_host_findings(host, self._triage_map)
                active_unique = sum(1 for f in unique if f.is_active_risk)
                raw_hits = sum(f.occurrence_count for f in unique)
                if raw_hits:
                    return f"{active_unique} unique active findings ({raw_hits} raw alert hits)"
                return f"{host.status} — 0 findings"
            if col == 5 and host.primary_os:
                return f"{host.primary_os.name} ({host.primary_os.accuracy}%) | Type: {classify_device(host)}"
            if col == 6 and host.ports:
                return ", ".join(f"{p.port}/{p.protocol} {p.service}".strip() for p in host.ports)

        if role == Qt.ItemDataRole.UserRole:
            return host

        return None

    def set_hosts(self, hosts_dict: Dict[str, HostRecord]) -> None:
        self.beginResetModel()
        self._hosts = list(hosts_dict.values())
        self.endResetModel()

    def upsert_host(self, host: HostRecord) -> None:
        for row, existing in enumerate(self._hosts):
            if existing.ip_address == host.ip_address:
                self._hosts[row] = host
                top_left = self.index(row, 0)
                bottom_right = self.index(row, len(self.COLUMNS) - 1)
                self.dataChanged.emit(top_left, bottom_right)
                return

        insert_row = len(self._hosts)
        self.beginInsertRows(QModelIndex(), insert_row, insert_row)
        self._hosts.append(host)
        self.endInsertRows()

    def host_at(self, row: int) -> Optional[HostRecord]:
        if 0 <= row < len(self._hosts):
            return self._hosts[row]
        return None


class HostSortFilterProxyModel(QSortFilterProxyModel):
    """Provides case-insensitive multi-column search, method filtering, and numeric IP sorting."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._search_text = ""
        self._method_filter = "All"

    def set_search_text(self, text: str) -> None:
        self._search_text = (text or "").strip().lower()
        self.invalidateFilter()

    def set_method_filter(self, method: str) -> None:
        self._method_filter = method
        self.invalidateFilter()

    def filterAcceptsRow(self, source_row: int, source_parent: QModelIndex) -> bool:
        model = self.sourceModel()
        if not isinstance(model, HostTableModel):
            return True
        host = model.host_at(source_row)
        if host is None:
            return False

        if self._method_filter != "All":
            if self._method_filter.lower() not in host.discovery_method.lower():
                return False

        if not self._search_text:
            return True

        searchable = " ".join(
            [
                host.ip_address,
                host.mac_address,
                host.vendor,
                host.hostname,
                *host.hostnames_extra,
                classify_device(host),
                host.discovery_method,
                *host.passive_protocols,
                host.status,
            ]
        ).lower()
        return self._search_text in searchable

    def lessThan(self, source_left: QModelIndex, source_right: QModelIndex) -> bool:
        # Sort column 1 ("IP Address") numerically by IPv4/IPv6 value
        if source_left.column() == 1 and source_right.column() == 1:
            l_val = str(source_left.data() or "")
            r_val = str(source_right.data() or "")
            try:
                return int(ipaddress.ip_address(l_val)) < int(ipaddress.ip_address(r_val))
            except ValueError:
                pass
        return super().lessThan(source_left, source_right)


class MainWindow(QMainWindow):
    """Primary desktop window for NetScope Audit."""

    MAX_CONCURRENT_AUDITS = 3

    def __init__(self, history_db_path: Optional[str] = None, log_path: Optional[str] = None) -> None:
        super().__init__()
        self.setWindowFlags(
            Qt.WindowType.Window
            | Qt.WindowType.WindowTitleHint
            | Qt.WindowType.WindowMinimizeButtonHint
            | Qt.WindowType.WindowMaximizeButtonHint
            | Qt.WindowType.WindowCloseButtonHint
        )
        self.setWindowTitle(f"{__app_name__} v{__version__} — Authorized Network Discovery & Defensive Audit")
        self.resize(1440, 880)
        self.setMinimumSize(1180, 700)
        self.setStyleSheet(DARK_STYLESHEET)

        self._detail_maximized = False
        self._console_minimized = False
        self._last_worker_failed = False
        self._saved_layout_state: Optional[dict] = None
        self._saved_console_sizes: Optional[List[int]] = None
        self._saved_root_sizes: Optional[List[int]] = None

        self._settings = QSettings("NetScopeAudit", "NetScopeGUI")
        self._logger = get_app_logger(log_path)
        self._history_store = HistoryStore(history_db_path)
        self._log_entries: List[str] = []
        self._privileged = is_privileged()
        self._pkexec_ok = is_pkexec_available()
        self._nmap_ok, self._nmap_info = check_nmap_installed()
        self._interfaces: List[NetworkInterfaceInfo] = []
        self._active_worker: Optional[BaseScanWorker] = None
        self._audit_workers: Dict[str, DeviceAuditWorker] = {}
        self._audit_queue: List[Tuple[str, str]] = []
        self._scan_started_at: Optional[float] = None
        self._nvd_client = NVDClient(db_store=self._history_store.db)
        self._zap_daemon = ZapDaemonManager()
        self._tool_availability = check_all_tools()
        self._custom_profiles: Dict[str, CustomScanProfile] = self._load_custom_profiles()
        self._triage_map: Dict[str, dict] = self._history_store.load_all_triage()

        self._current_session = ScanSession()
        self._history: List[ScanSession] = self._history_store.load_all()

        self._build_ui()
        self._bind_shortcuts()
        self.detail_panel.set_custom_profiles(self._custom_profiles)
        self.detail_panel.set_tool_availability(self._tool_availability)
        self.detail_panel.set_triage_map(self._triage_map)
        self.table_model.set_triage_map(self._triage_map)
        self._populate_history_list()
        self._update_stats_strip()
        self._refresh_interfaces()
        self._log_startup_diagnostics()

    def _build_ui(self) -> None:
        root = QWidget()
        self.setCentralWidget(root)
        main_layout = QHBoxLayout(root)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)

        self.root_splitter = QSplitter(Qt.Orientation.Horizontal)
        self.root_splitter.setChildrenCollapsible(False)

        # ================= LEFT SIDEBAR =================
        self.sidebar = QFrame()
        self.sidebar.setObjectName("Sidebar")
        self.sidebar.setMinimumWidth(285)
        self.sidebar.setMaximumWidth(380)
        sb_layout = QVBoxLayout(self.sidebar)
        sb_layout.setContentsMargins(14, 14, 14, 14)
        sb_layout.setSpacing(10)

        sb_hdr_row = QHBoxLayout()
        app_title = QLabel("NetScope Audit")
        app_title.setObjectName("AppTitle")
        sb_hdr_row.addWidget(app_title, stretch=1)
        self.sidebar_header_collapse_btn = QPushButton("«")
        self.sidebar_header_collapse_btn.setFixedSize(28, 28)
        self.sidebar_header_collapse_btn.setToolTip("Collapse sidebar")
        self.sidebar_header_collapse_btn.setStyleSheet("padding: 0px; font-weight: 700;")
        self.sidebar_header_collapse_btn.clicked.connect(lambda: self._set_sidebar_visible(False))
        sb_hdr_row.addWidget(self.sidebar_header_collapse_btn)
        sb_layout.addLayout(sb_hdr_row)

        subtitle = QLabel("Authorized Discovery & Defensive Auditing")
        subtitle.setWordWrap(True)
        subtitle.setStyleSheet("color: #64748B; font-size: 11px;")
        sb_layout.addWidget(subtitle)

        # Interface Selection
        sb_layout.addWidget(self._section_label("Network Interface"))
        iface_row = QHBoxLayout()
        self.iface_combo = QComboBox()
        self.iface_combo.setSizeAdjustPolicy(
            QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon
        )
        self.iface_combo.setMinimumContentsLength(22)
        self.iface_combo.currentIndexChanged.connect(self._on_interface_changed)
        iface_row.addWidget(self.iface_combo, stretch=1)

        refresh_btn = QPushButton("↻")
        refresh_btn.setFixedWidth(34)
        refresh_btn.setToolTip("Refresh network interfaces")
        refresh_btn.clicked.connect(self._refresh_interfaces)
        iface_row.addWidget(refresh_btn)
        sb_layout.addLayout(iface_row)

        # Discovery Mode
        sb_layout.addWidget(self._section_label("Discovery Mode"))
        self.radio_active = QRadioButton("Active Ping Sweep (Nmap)")
        self.radio_passive = QRadioButton("Passive Listener (Scapy)")
        self.radio_arp = QRadioButton("ARP Sweep (Scapy, no Nmap)")
        self.radio_active.setChecked(True)
        self.radio_active.toggled.connect(self._on_mode_toggled)
        self.radio_passive.toggled.connect(self._on_mode_toggled)
        self.radio_arp.toggled.connect(self._on_mode_toggled)
        sb_layout.addWidget(self.radio_active)
        sb_layout.addWidget(self.radio_passive)
        sb_layout.addWidget(self.radio_arp)

        self.non_root_cb = QCheckBox("Non-Root Mode (unprivileged only)")
        self.non_root_cb.setStyleSheet("color: #94A3B8; font-size: 11px;")
        self.non_root_cb.setToolTip(
            "Skip pkexec elevation prompts and run unprivileged Nmap (-sT / non-raw ping) only."
        )
        if not self._privileged and is_linux() and not self._pkexec_ok:
            self.non_root_cb.setChecked(True)
            self.non_root_cb.setEnabled(False)
            self.non_root_cb.setToolTip("pkexec is not available — using unprivileged mode.")
        elif self._privileged:
            self.non_root_cb.setEnabled(False)
            self.non_root_cb.setToolTip("Already running with elevated privileges.")
        self.non_root_cb.toggled.connect(self._update_privilege_banner)
        sb_layout.addWidget(self.non_root_cb)

        # Target Subnet CIDR
        self.cidr_label = self._section_label("Target Subnet (CIDR)")
        sb_layout.addWidget(self.cidr_label)
        self.cidr_input = QLineEdit()
        self.cidr_input.setPlaceholderText("e.g., 192.168.1.0/24 or fe80::/120")
        sb_layout.addWidget(self.cidr_input)

        self.use_ipv6_cb = QCheckBox("Use IPv6 CIDR (when available)")
        self.use_ipv6_cb.setStyleSheet("color: #94A3B8; font-size: 11px;")
        self.use_ipv6_cb.toggled.connect(self._on_interface_changed)
        sb_layout.addWidget(self.use_ipv6_cb)

        # Passive Capture Duration
        self.duration_label = self._section_label("Passive Capture Duration")
        sb_layout.addWidget(self.duration_label)
        self.duration_combo = QComboBox()
        self.duration_combo.addItem("Continuous (until Stop clicked)", userData=None)
        self.duration_combo.addItem("30 seconds", userData=30)
        self.duration_combo.addItem("60 seconds", userData=60)
        self.duration_combo.addItem("120 seconds", userData=120)
        sb_layout.addWidget(self.duration_combo)
        self.duration_label.setVisible(False)
        self.duration_combo.setVisible(False)

        # Optional NVD API Key
        sb_layout.addWidget(self._section_label("NVD API Key (Optional)"))
        self.nvd_key_input = QLineEdit()
        self.nvd_key_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.nvd_key_input.setPlaceholderText("Optional — speeds up CVE lookups")
        self.nvd_key_input.textChanged.connect(lambda txt: self._nvd_client.set_api_key(txt))
        sb_layout.addWidget(self.nvd_key_input)

        # Action Buttons (padded & min-height so labels never clip)
        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)
        self.start_btn = QPushButton("Start Discovery")
        self.start_btn.setObjectName("PrimaryBtn")
        self.start_btn.setMinimumHeight(34)
        self.start_btn.setStyleSheet("padding: 6px 10px;")
        self.start_btn.clicked.connect(self._start_discovery)
        btn_row.addWidget(self.start_btn, stretch=1)

        self.stop_btn = QPushButton("Stop Scan")
        self.stop_btn.setObjectName("DangerBtn")
        self.stop_btn.setMinimumHeight(34)
        self.stop_btn.setStyleSheet("padding: 6px 10px;")
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self._stop_active_worker)
        btn_row.addWidget(self.stop_btn)
        sb_layout.addLayout(btn_row)

        # Scan History
        hist_hdr = QHBoxLayout()
        hist_hdr.addWidget(self._section_label("Scan History"), stretch=1)
        self.compare_btn = QPushButton("Compare...")
        self.compare_btn.setMinimumHeight(26)
        self.compare_btn.setStyleSheet("padding: 2px 10px; font-size: 11px;")
        self.compare_btn.setToolTip("Compare two saved scan sessions (added/removed hosts & ports)")
        self.compare_btn.clicked.connect(self._open_compare_dialog)
        hist_hdr.addWidget(self.compare_btn)
        sb_layout.addLayout(hist_hdr)
        self.history_list = QListWidget()
        self.history_list.itemClicked.connect(self._on_history_selected)
        sb_layout.addWidget(self.history_list, stretch=1)

        self.root_splitter.addWidget(self.sidebar)

        # ================= MAIN WORKSPACE =================
        workspace = QWidget()
        ws_layout = QVBoxLayout(workspace)
        ws_layout.setContentsMargins(16, 14, 16, 12)
        ws_layout.setSpacing(10)

        # Privilege & Environment Status Banner
        banner_row = QHBoxLayout()
        self.priv_banner = QLabel()
        self._update_privilege_banner()
        banner_row.addWidget(self.priv_banner, stretch=1)

        self.nmap_banner = QLabel()
        if self._nmap_ok:
            self.nmap_banner.setObjectName("StatusBannerOk")
            self.nmap_banner.setText("Nmap: Ready")
            self.nmap_banner.setToolTip(self._nmap_info)
        else:
            self.nmap_banner.setObjectName("StatusBannerError")
            self.nmap_banner.setText("Nmap: Missing")
            self.nmap_banner.setToolTip(self._nmap_info)
        banner_row.addWidget(self.nmap_banner)
        ws_layout.addLayout(banner_row)

        # Dashboard Stats Strip
        stats_frame = QFrame()
        stats_frame.setObjectName("Card")
        stats_row = QHBoxLayout(stats_frame)
        stats_row.setContentsMargins(12, 6, 12, 6)
        stats_row.setSpacing(16)
        self.stat_hosts = QLabel("Hosts: 0 (Up: 0 | Down: 0)")
        self.stat_ports = QLabel("Open Ports: 0")
        self.stat_cves = QLabel("CVEs: 0 (C:0 H:0 M:0 L:0)")
        self.stat_findings = QLabel("Findings: 0 (C:0 H:0 M:0 L:0 I:0)")
        self.stat_duration = QLabel("Last Scan: —")
        for lbl in (self.stat_hosts, self.stat_ports, self.stat_cves, self.stat_findings, self.stat_duration):
            lbl.setStyleSheet("color: #CBD5E1; font-size: 12px; font-weight: 600;")
            stats_row.addWidget(lbl)
        stats_row.addStretch(1)
        ws_layout.addWidget(stats_frame)

        # Search, Filter, and Export Toolbar
        toolbar = QHBoxLayout()
        self.sidebar_toggle_btn = QPushButton("«")
        self.sidebar_toggle_btn.setFixedSize(32, 32)
        self.sidebar_toggle_btn.setToolTip("Collapse / expand left sidebar")
        self.sidebar_toggle_btn.setStyleSheet("padding: 0px; font-weight: 700; font-size: 14px;")
        self.sidebar_toggle_btn.clicked.connect(lambda: self._set_sidebar_visible(not self.sidebar.isVisible()))
        toolbar.addWidget(self.sidebar_toggle_btn)

        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Search hosts by IP, MAC, vendor, hostname, or protocol...")
        self.search_input.textChanged.connect(lambda t: self.proxy_model.set_search_text(t))
        toolbar.addWidget(self.search_input, stretch=1)

        self.method_filter = QComboBox()
        self.method_filter.addItems(["All", "Active", "Passive"])
        self.method_filter.currentTextChanged.connect(lambda m: self.proxy_model.set_method_filter(m))
        toolbar.addWidget(self.method_filter)

        self.export_btn = QPushButton("Export Report ▾")
        export_menu = QMenu(self)
        export_menu.addAction("Export as HTML Audit Report (.html)", lambda: self._export_report("html"))
        export_menu.addAction("Export as PDF Report (.pdf)", lambda: self._export_report("pdf"))
        export_menu.addAction("Export as JSON (.json)", lambda: self._export_report("json"))
        export_menu.addAction("Export as CSV (.csv)", lambda: self._export_report("csv"))
        self.export_btn.setMenu(export_menu)
        toolbar.addWidget(self.export_btn)

        self.topology_btn = QPushButton("Topology")
        self.topology_btn.setToolTip("Open radial network topology view for the current session")
        self.topology_btn.clicked.connect(self._open_topology_dialog)
        toolbar.addWidget(self.topology_btn)

        self.toggle_detail_btn = QPushButton("Details Panel")
        self.toggle_detail_btn.setCheckable(True)
        self.toggle_detail_btn.setChecked(True)
        self.toggle_detail_btn.setToolTip("Show or collapse the Device Inspection panel")
        self.toggle_detail_btn.toggled.connect(self._toggle_detail_panel)
        toolbar.addWidget(self.toggle_detail_btn)

        self.toggle_console_btn = QPushButton("Console Log")
        self.toggle_console_btn.setCheckable(True)
        self.toggle_console_btn.setChecked(True)
        self.toggle_console_btn.toggled.connect(self._toggle_console_drawer)
        toolbar.addWidget(self.toggle_console_btn)

        ws_layout.addLayout(toolbar)

        # Top-level 6-view navigation bar
        nav_row = QHBoxLayout()
        nav_row.setSpacing(6)
        self._nav_buttons: List[QPushButton] = []
        nav_labels = [
            "Overview",
            "Hosts & Inspection",
            "Findings",
            "History & Compare",
            "Reports",
            "Topology",
        ]
        for idx, lbl in enumerate(nav_labels):
            nb = QPushButton(lbl)
            nb.setCheckable(True)
            nb.setChecked(idx == 1)
            nb.setStyleSheet(
                "QPushButton { padding: 5px 12px; font-size: 12px; border-radius: 6px; } "
                "QPushButton:checked { background-color: #0284C7; border-color: #38BDF8; color: #FFFFFF; }"
            )
            nb.clicked.connect(lambda _c, i=idx: self._switch_view(i))
            nav_row.addWidget(nb)
            self._nav_buttons.append(nb)
        nav_row.addStretch(1)
        ws_layout.addLayout(nav_row)

        # Central Splitter: [6-view Stack] / [Console Log Drawer]
        self.vertical_splitter = QSplitter(Qt.Orientation.Vertical)
        self.view_stack = QStackedWidget()

        # View 0: Overview Dashboard
        self.overview_view = OverviewDashboardView(self)
        self.overview_view.host_selected.connect(self._jump_to_host)
        self.overview_view.export_executive_requested.connect(
            lambda: self._export_report("html", {"scope": "Executive Summary"})
        )
        self.view_stack.addWidget(self.overview_view)

        # View 1: Hosts & Inspection (Master-Detail QSplitter)

        # Upper horizontal Master-Detail splitter (55:45 ratio)
        self.top_splitter = QSplitter(Qt.Orientation.Horizontal)
        self.top_splitter.setChildrenCollapsible(True)

        self.hosts_panel = QFrame()
        self.hosts_panel.setObjectName("Card")
        self.hosts_panel.setMinimumWidth(500)
        hosts_layout = QVBoxLayout(self.hosts_panel)
        hosts_layout.setContentsMargins(10, 10, 10, 10)
        hosts_layout.setSpacing(6)

        hosts_hdr = QHBoxLayout()
        hosts_title = QLabel("Discovered Devices (Hosts List)")
        hosts_title.setStyleSheet("font-size: 14px; font-weight: 700; color: #F8FAFC;")
        hosts_hdr.addWidget(hosts_title, stretch=1)
        self.hosts_count_lbl = QLabel("0 devices")
        self.hosts_count_lbl.setStyleSheet("color: #94A3B8; font-size: 11px; font-weight: 600;")
        hosts_hdr.addWidget(self.hosts_count_lbl)
        hosts_layout.addLayout(hosts_hdr)

        self.table_model = HostTableModel(self)
        self.proxy_model = HostSortFilterProxyModel(self)
        self.proxy_model.setSourceModel(self.table_model)

        self.device_table = QTableView()
        self.device_table.setModel(self.proxy_model)
        self.device_table.setItemDelegateForColumn(0, StatusPillDelegate(self.device_table))
        self.device_table.setSortingEnabled(True)
        self.device_table.setAlternatingRowColors(True)
        self.device_table.setSelectionBehavior(QTableView.SelectionBehavior.SelectRows)
        self.device_table.setSelectionMode(QTableView.SelectionMode.ExtendedSelection)
        self.device_table.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self.device_table.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.device_table.setWordWrap(False)
        self.device_table.verticalHeader().setVisible(False)
        self.device_table.verticalHeader().setDefaultSectionSize(30)
        hdr = self.device_table.horizontalHeader()
        hdr.setMinimumSectionSize(92)
        hdr.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        hdr.setStretchLastSection(True)
        for col_idx, width in enumerate(HostTableModel.DEFAULT_COLUMN_WIDTHS):
            self.device_table.setColumnWidth(col_idx, width)
        self.device_table.sortByColumn(1, Qt.SortOrder.AscendingOrder)
        self.device_table.selectionModel().selectionChanged.connect(self._on_device_selected)
        hosts_layout.addWidget(self.device_table, stretch=1)

        self.top_splitter.addWidget(self.hosts_panel)

        self.detail_panel = DeviceDetailPanel(self)
        self.detail_panel.close_requested.connect(self._collapse_detail_panel)
        self.detail_panel.toggle_maximize_requested.connect(self._toggle_detail_maximize)
        self.detail_panel.triage_updated.connect(self._on_triage_updated)
        self.detail_panel.run_audit_requested.connect(self._run_device_audit)
        self.detail_panel.check_cves_requested.connect(self._run_cve_lookup)
        self.detail_panel.custom_profile_added.connect(self._on_custom_profile_added)
        self.detail_panel.run_nuclei_requested.connect(self._run_nuclei_scan)
        self.detail_panel.run_testssl_requested.connect(self._run_testssl_scan)
        self.detail_panel.run_nikto_requested.connect(self._run_nikto_scan)
        self.detail_panel.run_zap_requested.connect(self._run_zap_scan)
        self.detail_panel.run_whatweb_requested.connect(self._run_whatweb_scan)
        self.top_splitter.addWidget(self.detail_panel)
        self.top_splitter.setStretchFactor(0, 55)
        self.top_splitter.setStretchFactor(1, 45)
        self.top_splitter.setSizes([640, 520])

        self.view_stack.addWidget(self.top_splitter)

        # View 2: Findings & Triage Queue
        self.findings_view = FindingsTriageView(self)
        self.findings_view.triage_updated.connect(self._on_triage_updated)
        self.view_stack.addWidget(self.findings_view)

        # View 3: History & Compare
        self.compare_view = HistoryCompareView(self)
        self.view_stack.addWidget(self.compare_view)

        # View 4: Reports Configurator & Preview
        self.reports_view = ReportsView(self)
        self.reports_view.export_requested.connect(self._export_report)
        self.view_stack.addWidget(self.reports_view)

        # View 5: Embedded Risk-Tinted Topology
        self.topology_view = EmbeddedTopologyView(self)
        self.view_stack.addWidget(self.topology_view)

        self.view_stack.setCurrentIndex(1)
        self.vertical_splitter.addWidget(self.view_stack)

        # Console Log Drawer
        self.console_drawer = QFrame()
        self.console_drawer.setObjectName("Card")
        console_layout = QVBoxLayout(self.console_drawer)
        console_layout.setContentsMargins(10, 8, 10, 8)
        console_layout.setSpacing(6)

        console_hdr = QHBoxLayout()
        console_title = QLabel("Console & Audit Log")
        console_title.setStyleSheet("font-weight: 600; color: #94A3B8;")
        console_hdr.addWidget(console_title)
        self.console_latest_lbl = QLabel("")
        self.console_latest_lbl.setStyleSheet("color: #64748B; font-size: 11px;")
        self.console_latest_lbl.setVisible(False)
        console_hdr.addWidget(self.console_latest_lbl, stretch=1)
        self.warn_only_cb = QCheckBox("Warnings/Errors only")
        self.warn_only_cb.setStyleSheet("color: #94A3B8; font-size: 11px;")
        self.warn_only_cb.toggled.connect(self._rerender_console_log)
        console_hdr.addWidget(self.warn_only_cb)
        clear_log_btn = QPushButton("Clear")
        clear_log_btn.setMinimumHeight(24)
        clear_log_btn.setStyleSheet("padding: 2px 10px; font-size: 11px;")
        clear_log_btn.clicked.connect(self._clear_console_log)
        console_hdr.addWidget(clear_log_btn)
        self.minimize_log_btn = QPushButton("−")
        self.minimize_log_btn.setFixedSize(28, 24)
        self.minimize_log_btn.setToolTip("Minimize Console Log to its header bar")
        self.minimize_log_btn.setStyleSheet("padding: 0px; font-weight: 700; font-size: 14px;")
        self.minimize_log_btn.clicked.connect(self._toggle_console_minimize)
        console_hdr.addWidget(self.minimize_log_btn)
        close_log_btn = QPushButton("× Close")
        close_log_btn.setMinimumHeight(24)
        close_log_btn.setStyleSheet("padding: 2px 10px; font-size: 11px;")
        close_log_btn.setToolTip("Hide Console Log drawer")
        close_log_btn.clicked.connect(lambda: self.toggle_console_btn.setChecked(False))
        console_hdr.addWidget(close_log_btn)
        console_layout.addLayout(console_hdr)

        self.console_text = QPlainTextEdit()
        self.console_text.setObjectName("ConsoleLog")
        self.console_text.setReadOnly(True)
        console_layout.addWidget(self.console_text)

        self.vertical_splitter.addWidget(self.console_drawer)
        self.vertical_splitter.setStretchFactor(0, 1)
        self.vertical_splitter.setStretchFactor(1, 0)
        self.vertical_splitter.setSizes([580, 170])
        self.vertical_splitter.setChildrenCollapsible(False)

        ws_layout.addWidget(self.vertical_splitter, stretch=1)

        # Bottom Progress Bar
        progress_row = QHBoxLayout()
        self.status_label = QLabel("Ready.")
        self.status_label.setStyleSheet("color: #94A3B8;")
        progress_row.addWidget(self.status_label, stretch=1)

        self.progress_bar = QProgressBar()
        self.progress_bar.setMinimumWidth(160)
        self.progress_bar.setMaximumWidth(280)
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        progress_row.addWidget(self.progress_bar)
        ws_layout.addLayout(progress_row)

        self.root_splitter.addWidget(workspace)
        self.root_splitter.setStretchFactor(0, 0)
        self.root_splitter.setStretchFactor(1, 1)
        self.root_splitter.setSizes([295, 1145])
        main_layout.addWidget(self.root_splitter)

    def _bind_shortcuts(self) -> None:
        self._shortcut_f11 = QShortcut(QKeySequence(Qt.Key.Key_F11), self)
        self._shortcut_f11.activated.connect(self._toggle_detail_maximize)
        self._shortcut_max = QShortcut(QKeySequence("Ctrl+Shift+M"), self)
        self._shortcut_max.activated.connect(self._toggle_detail_maximize)
        self._shortcut_esc = QShortcut(QKeySequence(Qt.Key.Key_Escape), self)
        self._shortcut_esc.activated.connect(self._on_escape_pressed)

    def _on_escape_pressed(self) -> None:
        if self._detail_maximized:
            self._toggle_detail_maximize()

    def _set_sidebar_visible(self, visible: bool) -> None:
        if not visible and self.sidebar.isVisible():
            self._saved_root_sizes = self.root_splitter.sizes()
            self.sidebar.setVisible(False)
            self.sidebar_toggle_btn.setText("»")
        elif visible and not self.sidebar.isVisible():
            self.sidebar.setVisible(True)
            self.sidebar_toggle_btn.setText("«")
            if self._saved_root_sizes and self._saved_root_sizes[0] > 0:
                self.root_splitter.setSizes(self._saved_root_sizes)
            else:
                self.root_splitter.setSizes([295, max(800, self.width() - 295)])

    def _toggle_detail_maximize(self) -> None:
        if not self._detail_maximized:
            self._saved_layout_state = {
                "sidebar_visible": self.sidebar.isVisible(),
                "hosts_visible": self.hosts_panel.isVisible(),
                "console_visible": self.console_drawer.isVisible(),
                "root_sizes": self.root_splitter.sizes(),
                "top_sizes": self.top_splitter.sizes(),
                "vertical_sizes": self.vertical_splitter.sizes(),
            }
            self._detail_maximized = True
            self.sidebar.setVisible(False)
            self.hosts_panel.setVisible(False)
            self.console_drawer.setVisible(False)
            if not self.detail_panel.isVisible():
                self.toggle_detail_btn.setChecked(True)
            self.detail_panel.set_maximized(True)
            self.sidebar_toggle_btn.setText("»")
        else:
            state = self._saved_layout_state or {}
            self._detail_maximized = False
            self.detail_panel.set_maximized(False)
            self.sidebar.setVisible(bool(state.get("sidebar_visible", True)))
            self.hosts_panel.setVisible(bool(state.get("hosts_visible", True)))
            self.console_drawer.setVisible(bool(state.get("console_visible", True)))
            self.sidebar_toggle_btn.setText("«" if self.sidebar.isVisible() else "»")
            top_sizes = state.get("top_sizes") or [640, 520]
            if top_sizes[0] < 500:
                top_sizes = [600, max(360, top_sizes[1])]
            self.top_splitter.setSizes(top_sizes)
            root_sizes = state.get("root_sizes") or [295, 1145]
            self.root_splitter.setSizes(root_sizes)
            v_sizes = state.get("vertical_sizes") or [580, 170]
            self.vertical_splitter.setSizes(v_sizes)

    def _toggle_console_minimize(self) -> None:
        if not self._console_minimized:
            self._saved_console_sizes = self.vertical_splitter.sizes()
            self._console_minimized = True
            self.console_text.setVisible(False)
            self.console_latest_lbl.setVisible(True)
            self.console_drawer.setMaximumHeight(44)
            self.minimize_log_btn.setText("▢")
            self.minimize_log_btn.setToolTip("Restore Console Log drawer")
        else:
            self._console_minimized = False
            self.console_drawer.setMaximumHeight(16777215)
            self.console_text.setVisible(True)
            self.console_latest_lbl.setVisible(False)
            self.minimize_log_btn.setText("−")
            self.minimize_log_btn.setToolTip("Minimize Console Log to its header bar")
            if self._saved_console_sizes and self._saved_console_sizes[1] >= 80:
                self.vertical_splitter.setSizes(self._saved_console_sizes)
            else:
                self.vertical_splitter.setSizes([580, 170])

    @staticmethod
    def _section_label(text: str) -> QLabel:
        lbl = QLabel(text)
        lbl.setObjectName("SectionTitle")
        return lbl

    def _copy_root_command(self) -> None:
        cmd = (
            'sudo -E env DISPLAY="$DISPLAY" XAUTHORITY="$XAUTHORITY" '
            'XDG_RUNTIME_DIR="/run/user/$(id -u)" python3 main.py'
        )
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(cmd)
        self._append_log("[Info] Copied privileged relaunch command to clipboard.")
        self.status_label.setText("Copied root relaunch command to clipboard.")

    @staticmethod
    def _is_warn_or_error(line: str) -> bool:
        upper = line.upper()
        return any(tag in upper for tag in ("[ERROR]", "[WARNING]", "[WARN]", "[CANCELLED]"))

    @staticmethod
    def _format_log_html(line: str) -> str:
        escaped = html.escape(line)
        upper = line.upper()
        if "[ERROR]" in upper:
            color = "#F87171"
        elif "[WARNING]" in upper or "[WARN]" in upper or "[CANCELLED]" in upper:
            color = "#FBBF24"
        elif "[EXPORT]" in upper:
            color = "#34D399"
        else:
            color = "#CBD5E1"
        return f'<span style="color:{color}; white-space:pre-wrap;">{escaped}</span>'

    def _clear_console_log(self) -> None:
        self._log_entries.clear()
        self.console_text.clear()

    def _rerender_console_log(self) -> None:
        warn_only = self.warn_only_cb.isChecked()
        self.console_text.clear()
        for entry in self._log_entries:
            if not warn_only or self._is_warn_or_error(entry):
                self.console_text.appendHtml(self._format_log_html(entry))
        self.console_text.moveCursor(QTextCursor.MoveOperation.End)

    def _append_log(self, message: str) -> None:
        clean_msg = strip_ansi(message)
        ts = datetime.now().strftime("%H:%M:%S")
        line = f"[{ts}] {clean_msg}"
        self._log_entries.append(line)
        log_message(self._logger, clean_msg)
        if hasattr(self, "console_latest_lbl"):
            short = clean_msg if len(clean_msg) <= 90 else f"{clean_msg[:87]}..."
            self.console_latest_lbl.setText(f"Latest: {short}")
        if not self.warn_only_cb.isChecked() or self._is_warn_or_error(line):
            self.console_text.appendHtml(self._format_log_html(line))
            self.console_text.moveCursor(QTextCursor.MoveOperation.End)

    def _load_custom_profiles(self) -> Dict[str, CustomScanProfile]:
        raw = str(self._settings.value("custom_profiles_json", "") or "")
        profiles: Dict[str, CustomScanProfile] = {}
        if not raw:
            return profiles
        try:
            items = json.loads(raw)
            for item in items:
                cp = CustomScanProfile.from_dict(item)
                profiles[cp.id] = cp
        except Exception:
            pass
        return profiles

    def _save_custom_profiles(self) -> None:
        payload = json.dumps([p.to_dict() for p in self._custom_profiles.values()])
        self._settings.setValue("custom_profiles_json", payload)

    def _on_custom_profile_added(self, cp: CustomScanProfile) -> None:
        self._custom_profiles[cp.id] = cp
        self._save_custom_profiles()
        self._append_log(f"[Profile] Added custom scan profile '{cp.name}' ({cp.timing_template}).")

    def _switch_view(self, index: int) -> None:
        self.view_stack.setCurrentIndex(index)
        for i, btn in enumerate(self._nav_buttons):
            btn.setChecked(i == index)
        self._refresh_active_views()

    def _jump_to_host(self, ip_address: str) -> None:
        host = self._current_session.hosts.get(ip_address)
        if host is None:
            return
        self._switch_view(1)
        if not self.detail_panel.isVisible():
            self.toggle_detail_btn.setChecked(True)
        self.detail_panel.display_host(host)

    def _on_triage_updated(self, fingerprint: str, triage_status: str, analyst_note: str) -> None:
        self._history_store.save_triage(fingerprint, triage_status, analyst_note)
        self._triage_map = self._history_store.load_all_triage()
        self.detail_panel.set_triage_map(self._triage_map)
        self.table_model.set_triage_map(self._triage_map)
        self._update_stats_strip()
        self._refresh_active_views()
        self._append_log(f"[Triage] Updated {fingerprint[:10]}… → {triage_status}")

    def _refresh_active_views(self) -> None:
        if not hasattr(self, "view_stack"):
            return
        cur = self.view_stack.currentIndex()
        if cur == 0:
            self.overview_view.refresh(self._current_session, self._history, self._triage_map)
            self.overview_view.set_activity(self.status_label.text(), self._log_entries)
        elif cur == 2:
            self.findings_view.refresh(self._current_session, self._triage_map)
        elif cur == 3:
            self.compare_view.refresh(self._history, self._triage_map)
        elif cur == 4:
            self.reports_view.refresh(self._current_session, self._triage_map)
        elif cur == 5:
            self.topology_view.refresh(self._current_session, self._triage_map)

    def _update_stats_strip(self) -> None:
        stats = self._current_session.compute_stats()
        acc = compute_accurate_metrics(self._current_session, triage_map=self._triage_map)
        sev = stats["cve_by_severity"]
        fsev = acc["severity_counts"]
        self.stat_hosts.setText(
            f"Hosts: {stats['total_hosts']} (Up: {stats['up_hosts']} | Down: {stats['down_hosts']})"
        )
        if hasattr(self, "hosts_count_lbl"):
            self.hosts_count_lbl.setText(f"{stats['total_hosts']} device(s)")
        self.stat_ports.setText(f"Open Ports: {stats['open_ports']}")
        self.stat_cves.setText(
            f"CVEs: {stats['total_cves']} "
            f"(C:{sev['CRITICAL']} H:{sev['HIGH']} M:{sev['MEDIUM']} L:{sev['LOW']})"
        )
        self.stat_findings.setText(
            f"Unique: {acc['unique_findings']} ({acc['alert_instances']} hits) | "
            f"C:{fsev.get('Critical', 0)} H:{fsev.get('High', 0)} "
            f"M:{fsev.get('Medium', 0)} L:{fsev.get('Low', 0)} I:{fsev.get('Info', 0)} | "
            f"Health: {acc['network_health_score']} ({acc['network_grade']})"
        )
        dur = stats["duration_sec"]
        self.stat_duration.setText(f"Last Scan: {dur:.1f}s" if dur is not None else "Last Scan: —")
        self._refresh_active_views()

    def _populate_history_list(self) -> None:
        self.history_list.clear()
        for sess in self._history:
            self.history_list.addItem(QListWidgetItem(sess.summary_label))

    def _open_compare_dialog(self) -> None:
        if len(self._history) < 2:
            QMessageBox.information(
                self, "Compare Sessions", "At least two saved scan sessions are needed to compare."
            )
            return
        dlg = CompareSessionsDialog(self._history, self)
        dlg.exec()

    def _open_topology_dialog(self) -> None:
        if not self._current_session.hosts:
            QMessageBox.information(
                self, "Network Topology", "Discover at least one host to render the topology graph."
            )
            return
        # Show as a non-modal, dismissible centered overlay with explicit close controls
        if hasattr(self, "_topology_dialog") and self._topology_dialog is not None:
            self._topology_dialog.close()
        self._topology_dialog = TopologyDialog(self._current_session, self)
        self._topology_dialog.show()
        self._topology_dialog.raise_()
        self._topology_dialog.activateWindow()

    def _can_elevate_with_pkexec(self) -> bool:
        return (not self._privileged) and self._pkexec_ok and (not self.non_root_cb.isChecked())

    def _update_privilege_banner(self) -> None:
        if self._privileged:
            self.priv_banner.setObjectName("StatusBannerOk")
            self.priv_banner.setText("● Root Mode — raw-socket sniffing, ARP, SYN/UDP & OS scans enabled")
            self.priv_banner.setToolTip("Running with elevated privileges.")
        elif is_linux() and self._pkexec_ok and not self.non_root_cb.isChecked():
            self.priv_banner.setObjectName("StatusBannerOk")
            self.priv_banner.setText(
                "● Unprivileged GUI Mode — pkexec will prompt only for raw-socket / SYN / OS scans"
            )
            self.priv_banner.setToolTip(
                "Wireshark-style privilege separation: the GUI always runs as a normal user; "
                "only scanner_worker.py requests elevation via pkexec when needed."
            )
        elif is_linux():
            self.priv_banner.setObjectName("StatusBannerWarn")
            reason = "pkexec not found" if not self._pkexec_ok else "Non-Root Mode enabled"
            self.priv_banner.setText(
                f"● Non-Root Mode ({reason}) — unprivileged Nmap (-sT / non-raw ping); passive & ARP disabled"
            )
            self.priv_banner.setToolTip("Disable Non-Root Mode (with pkexec/polkit installed) for raw-socket scans.")
        else:
            os_name = platform.system()
            elev_hint = "Administrator" if os_name == "Windows" else "sudo"
            self.priv_banner.setObjectName("StatusBannerWarn")
            self.priv_banner.setText(
                f"● Standard User Mode — run with {elev_hint} for passive/ARP, SYN/UDP & OS scans"
            )
            self.priv_banner.setToolTip(get_privilege_guidance())
        # Refresh QSS when objectName changes dynamically
        self.priv_banner.style().unpolish(self.priv_banner)
        self.priv_banner.style().polish(self.priv_banner)

    def _on_elevation_fallback(self, notice: str) -> None:
        self.priv_banner.setObjectName("StatusBannerWarn")
        self.priv_banner.setText(f"● Unprivileged Fallback — {notice}")
        self.priv_banner.style().unpolish(self.priv_banner)
        self.priv_banner.style().polish(self.priv_banner)
        self.status_label.setText(notice)

    def _log_startup_diagnostics(self) -> None:
        self._append_log(f"{__app_name__} v{__version__} initialized (unprivileged GUI).")
        self._append_log(f"Nmap status: {self._nmap_info}")
        if is_linux() and not self._privileged:
            if self._pkexec_ok:
                self._append_log("[Privilege] pkexec detected — privileged scans will prompt on demand.")
            else:
                self._append_log("[Warning] pkexec not found — running in Non-Root Mode (-sT / non-raw ping).")
        elif not self._privileged:
            self._append_log(f"[Warning] Privilege notice: {get_privilege_guidance()}")
        missing_tools = [name for name, (ok, _detail) in self._tool_availability.items() if not ok]
        if missing_tools:
            self._append_log(
                f"[Info] Optional scanners not installed: {', '.join(missing_tools)} "
                "(hover buttons for details or run ./install.sh)."
            )
        else:
            self._append_log("[Info] All optional scanners detected and ready.")

    def _refresh_interfaces(self) -> None:
        saved_iface = str(self._settings.value("last_interface", "") or "")
        saved_cidr = str(self._settings.value("last_cidr", "") or "")

        self._interfaces = list_network_interfaces(include_loopback=False)
        self.iface_combo.blockSignals(True)
        self.iface_combo.clear()
        restore_idx = 0
        for idx, iface in enumerate(self._interfaces):
            label = iface.display_label
            self.iface_combo.addItem(label, userData=iface)
            self.iface_combo.setItemData(idx, label, Qt.ItemDataRole.ToolTipRole)
            if saved_iface and iface.name == saved_iface:
                restore_idx = idx
        if not self._interfaces:
            self.iface_combo.addItem("No active network interfaces found", userData=None)
        else:
            self.iface_combo.setCurrentIndex(restore_idx)
        self.iface_combo.blockSignals(False)
        self._on_interface_changed()
        if saved_cidr and not self.use_ipv6_cb.isChecked():
            self.cidr_input.setText(saved_cidr)

    def _on_interface_changed(self) -> None:
        iface: Optional[NetworkInterfaceInfo] = self.iface_combo.currentData()
        if iface:
            self.iface_combo.setToolTip(iface.display_label)
            if self.use_ipv6_cb.isChecked() and iface.ipv6_cidr:
                self.cidr_input.setText(iface.ipv6_cidr)
            elif iface.cidr:
                self.cidr_input.setText(iface.cidr)
            elif iface.ipv6_cidr:
                self.cidr_input.setText(iface.ipv6_cidr)
            self._settings.setValue("last_interface", iface.name)

    def _on_mode_toggled(self) -> None:
        passive = self.radio_passive.isChecked()
        self.cidr_label.setVisible(not passive)
        self.cidr_input.setVisible(not passive)
        self.duration_label.setVisible(passive)
        self.duration_combo.setVisible(passive)

    def _toggle_detail_panel(self, checked: bool) -> None:
        self.detail_panel.setVisible(checked)
        if checked:
            total = max(self.top_splitter.width(), 1060)
            self.top_splitter.setSizes([int(total * 0.55), int(total * 0.45)])

    def _collapse_detail_panel(self) -> None:
        if self._detail_maximized:
            self._toggle_detail_maximize()
        self.toggle_detail_btn.setChecked(False)

    def _toggle_console_drawer(self, checked: bool) -> None:
        self.console_drawer.setVisible(checked)

    def _set_busy(self, busy: bool) -> None:
        self.start_btn.setEnabled(not busy)
        self.stop_btn.setEnabled(busy)
        self.iface_combo.setEnabled(not busy)
        self.radio_active.setEnabled(not busy)
        self.radio_passive.setEnabled(not busy)
        self.radio_arp.setEnabled(not busy)
        self.cidr_input.setEnabled(not busy)
        self.detail_panel.set_busy(busy)

    def _record_session_to_history(self, session: ScanSession) -> None:
        self._history.insert(0, session)
        self.history_list.insertItem(0, QListWidgetItem(session.summary_label))
        self._history_store.save_session(session)

    def _update_history_label_for_current(self) -> None:
        if self._history and self._history[0].session_id == self._current_session.session_id:
            item = self.history_list.item(0)
            if item:
                item.setText(self._current_session.summary_label)
        self._history_store.save_session(self._current_session)
        self._update_stats_strip()

    # ================= DISCOVERY WORKFLOWS =================
    def _start_discovery(self) -> None:
        if self._active_worker is not None and self._active_worker.isRunning():
            return

        iface: Optional[NetworkInterfaceInfo] = self.iface_combo.currentData()
        iface_name = iface.name if iface else ""

        if self.radio_passive.isChecked():
            if not iface_name:
                QMessageBox.warning(self, "No Interface", "Select a valid network interface for passive sniffing.")
                return
            use_pkexec = self._can_elevate_with_pkexec()
            if not self._privileged and not use_pkexec:
                if is_linux():
                    msg = (
                        "Passive packet sniffing requires elevated privileges. "
                        "Uncheck 'Non-Root Mode' (with pkexec installed) to elevate only the scanner worker."
                    )
                else:
                    msg = f"Passive packet sniffing requires elevated privileges.\n\n{get_privilege_guidance()}"
                QMessageBox.information(self, "Elevated Privileges Needed", msg)
                return

            duration = self.duration_combo.currentData()
            self._current_session = ScanSession(mode="Passive", interface=iface_name, target="Broadcast/Multicast")
            self.table_model.set_hosts({})
            self.detail_panel.display_host(None)
            self._record_session_to_history(self._current_session)

            worker = PassiveScanWorker(
                interface=iface_name,
                duration_sec=duration,
                use_pkexec=use_pkexec,
                parent=self,
            )
            worker.host_observed_signal.connect(self._on_passive_host_observed)
            worker.finished_hosts_signal.connect(self._on_passive_finished)
            self._launch_worker(worker)

        elif self.radio_arp.isChecked():
            use_pkexec = self._can_elevate_with_pkexec()
            if not self._privileged and not use_pkexec:
                if is_linux():
                    msg = (
                        "ARP Sweep requires raw-socket privileges. "
                        "Uncheck 'Non-Root Mode' (with pkexec installed) to elevate only the scanner worker."
                    )
                else:
                    msg = f"ARP Sweep requires raw-socket privileges.\n\n{get_privilege_guidance()}"
                QMessageBox.information(self, "Elevated Privileges Needed", msg)
                return
            cidr = self.cidr_input.text().strip()
            self._current_session = ScanSession(mode="ARP Sweep", interface=iface_name, target=cidr)
            self.table_model.set_hosts({})
            self.detail_panel.display_host(None)
            self._record_session_to_history(self._current_session)

            worker = ArpDiscoveryWorker(
                cidr=cidr,
                interface=iface_name,
                use_pkexec=use_pkexec,
                parent=self,
            )
            worker.finished_hosts_signal.connect(self._on_active_discovery_finished)
            self._launch_worker(worker)

        else:
            if not self._nmap_ok:
                QMessageBox.critical(self, "Nmap Not Installed", self._nmap_info)
                return
            cidr = self.cidr_input.text().strip()
            self._current_session = ScanSession(mode="Active", interface=iface_name, target=cidr)
            self.table_model.set_hosts({})
            self.detail_panel.display_host(None)
            self._record_session_to_history(self._current_session)

            use_pkexec = self._can_elevate_with_pkexec()
            worker = ActiveDiscoveryWorker(
                cidr=cidr,
                privileged=self._privileged,
                use_pkexec=use_pkexec,
                parent=self,
            )
            worker.fallback_signal.connect(self._on_elevation_fallback)
            worker.finished_hosts_signal.connect(self._on_active_discovery_finished)
            self._launch_worker(worker)

    def _launch_worker(self, worker: BaseScanWorker) -> None:
        self._active_worker = worker
        self._last_worker_failed = False
        self._scan_started_at = time.monotonic()
        self._set_busy(True)
        self.progress_bar.setValue(0)
        worker.log_signal.connect(self._append_log)
        worker.progress_signal.connect(self._on_worker_progress)
        worker.error_signal.connect(self._on_worker_error)
        worker.cancelled_signal.connect(self._on_worker_cancelled)
        worker.finished.connect(self._on_worker_thread_done)
        worker.start()

    def _stop_active_worker(self) -> None:
        self._audit_queue.clear()
        if self._active_worker is not None and self._active_worker.isRunning():
            self.status_label.setText("Stopping current task...")
            self._append_log("Stop requested by user...")
            self._active_worker.request_stop()
        for ip, w in list(self._audit_workers.items()):
            if w.isRunning():
                self._append_log(f"Stopping audit for {ip}...")
                w.request_stop()

    def _on_worker_progress(self, pct: int, message: str) -> None:
        self.progress_bar.setValue(pct)
        self.status_label.setText(message)

    @staticmethod
    def _summarize_error_popup(message: str, max_lines: int = 2, max_chars: int = 220) -> str:
        """Keep QMessageBox text concise (full tracebacks always go to Console & Audit Log)."""
        cleaned = strip_ansi(message or "").strip()
        if not cleaned:
            return "An error occurred. See the Console & Audit Log for details."
        lines = [ln.strip() for ln in cleaned.splitlines() if ln.strip()]
        summary = "\n".join(lines[:max_lines])
        truncated = len(lines) > max_lines
        if len(summary) > max_chars:
            summary = f"{summary[:max_chars - 1]}…"
            truncated = True
        if truncated:
            summary += "\n\nSee the Console & Audit Log for full details."
        return summary

    def _on_worker_error(self, title: str, message: str) -> None:
        self._last_worker_failed = True
        self._append_log(f"[ERROR] {title}: {message}")
        self.status_label.setText(f"Error: {title}")
        if not self._audit_workers:
            self.progress_bar.setValue(0)
        QMessageBox.warning(self, title, self._summarize_error_popup(message))

    def _on_worker_cancelled(self, message: str) -> None:
        self._last_worker_failed = True
        self._append_log(f"[Cancelled] {message}")
        self.status_label.setText("Scan cancelled.")
        if not self._audit_workers:
            self.progress_bar.setValue(0)

    def _on_worker_thread_done(self) -> None:
        if self._scan_started_at is not None:
            self._current_session.duration_sec = round(time.monotonic() - self._scan_started_at, 2)
            self._scan_started_at = None
        self._active_worker = None
        busy = bool(self._audit_workers or self._audit_queue)
        if not busy and self._last_worker_failed:
            self.progress_bar.setValue(0)
            self._last_worker_failed = False
        self._set_busy(busy)
        self._update_history_label_for_current()

    def _on_passive_host_observed(self, host: HostRecord) -> None:
        self._current_session.hosts[host.ip_address] = host
        self.table_model.upsert_host(host)
        self._update_history_label_for_current()
        if self._selected_host_ip() == host.ip_address:
            self.detail_panel.display_host(host)

    def _on_passive_finished(self, hosts: Dict[str, HostRecord]) -> None:
        self._current_session.hosts = hosts
        self.table_model.set_hosts(hosts)
        self._update_history_label_for_current()

    def _on_active_discovery_finished(self, hosts: Dict[str, HostRecord]) -> None:
        self._current_session.hosts = hosts
        self.table_model.set_hosts(hosts)
        self._update_history_label_for_current()

    # ================= DEVICE INSPECTION & CVE LOOKUP =================
    def _selected_host_ips(self) -> List[str]:
        sel = self.device_table.selectionModel().selectedRows()
        ips: List[str] = []
        for idx in sel:
            src_idx = self.proxy_model.mapToSource(idx)
            host = self.table_model.host_at(src_idx.row())
            if host and host.ip_address not in ips:
                ips.append(host.ip_address)
        return ips

    def _selected_host_ip(self) -> Optional[str]:
        ips = self._selected_host_ips()
        return ips[0] if ips else None

    def _on_device_selected(self) -> None:
        ip = self._selected_host_ip()
        host = self._current_session.hosts.get(ip) if ip else None
        if host is not None and not self.detail_panel.isVisible():
            self.toggle_detail_btn.setChecked(True)
        self.detail_panel.display_host(host)

    def _run_device_audit(self, ip_address: str, profile_id: str) -> None:
        if self._active_worker is not None and self._active_worker.isRunning():
            return
        if not self._nmap_ok:
            QMessageBox.critical(self, "Nmap Not Installed", self._nmap_info)
            return

        targets = self._selected_host_ips()
        if ip_address and ip_address not in targets:
            targets = [ip_address]
        if not targets:
            return

        if len(targets) > 1:
            self._append_log(
                f"[Pool] Queueing {len(targets)} selected hosts (max {self.MAX_CONCURRENT_AUDITS} concurrent audits)."
            )
        for target_ip in targets:
            if target_ip not in self._audit_workers and (target_ip, profile_id) not in self._audit_queue:
                self._audit_queue.append((target_ip, profile_id))
        self._drain_audit_queue()

    def _drain_audit_queue(self) -> None:
        if self._audit_queue and self._scan_started_at is None:
            self._scan_started_at = time.monotonic()
        while self._audit_queue and len(self._audit_workers) < self.MAX_CONCURRENT_AUDITS:
            target_ip, profile_id = self._audit_queue.pop(0)
            custom_profile = self.detail_panel.get_custom_profile(profile_id)
            needs_priv = (
                profile_id == "standard"
                or (custom_profile is not None and (custom_profile.enable_udp or custom_profile.enable_os_detect))
            )
            use_pkexec = needs_priv and self._can_elevate_with_pkexec()
            host_obj = self._current_session.hosts.get(target_ip)
            open_tcp_ports = (
                [
                    p.port
                    for p in host_obj.ports
                    if (p.protocol or "tcp").lower() == "tcp" and p.state in ("open", "open|filtered")
                ]
                if host_obj is not None
                else []
            )
            worker = DeviceAuditWorker(
                ip_address=target_ip,
                profile_id=profile_id,
                privileged=self._privileged,
                custom_profile=custom_profile,
                use_pkexec=use_pkexec,
                open_ports=open_tcp_ports,
                include_ssh_auth=self.detail_panel.include_ssh_auth(),
                parent=self,
            )
            worker.log_signal.connect(self._append_log)
            worker.progress_signal.connect(self._on_worker_progress)
            worker.error_signal.connect(self._on_worker_error)
            worker.cancelled_signal.connect(self._on_worker_cancelled)
            worker.fallback_signal.connect(self._on_elevation_fallback)
            worker.audit_finished_signal.connect(self._on_device_audit_finished)
            worker.finished.connect(lambda ip=target_ip: self._on_audit_worker_done(ip))
            self._audit_workers[target_ip] = worker
            self._set_busy(True)
            worker.start()

    def _on_audit_worker_done(self, ip_address: str) -> None:
        self._audit_workers.pop(ip_address, None)
        if self._audit_queue:
            self._drain_audit_queue()
            return
        if not self._audit_workers:
            if self._scan_started_at is not None:
                self._current_session.duration_sec = round(time.monotonic() - self._scan_started_at, 2)
                self._scan_started_at = None
            self._set_busy(False)
            self._update_history_label_for_current()

    def _on_device_audit_finished(self, result: dict) -> None:
        ip_addr = result["ip_address"]
        host = self._current_session.hosts.get(ip_addr)
        if host is None:
            return

        host.status = result.get("status", host.status)
        if result.get("mac_address") and not host.mac_address:
            host.mac_address = result["mac_address"]
        if result.get("vendor") and result["vendor"] != "Unknown" and host.vendor in ("", "Unknown"):
            host.vendor = result["vendor"]
        hostnames = result.get("hostnames", [])
        if hostnames:
            if not host.hostname:
                host.hostname = hostnames[0]
            for extra in hostnames:
                if extra != host.hostname and extra not in host.hostnames_extra:
                    host.hostnames_extra.append(extra)
        if result.get("latency_ms") is not None:
            host.latency_ms = result["latency_ms"]
        if not result.get("preserve_ports"):
            host.ports = result.get("ports", [])
        if result.get("os_matches"):
            host.os_matches = result["os_matches"]
        if "nse_findings" in result:
            preserved = [f for f in host.findings if f.source_tool != "Nmap NSE"]
            host.findings = preserved + list(result.get("nse_findings") or [])
        host.last_audit_profile = result.get("profile", "")

        self.table_model.upsert_host(host)
        self._update_history_label_for_current()
        if self._selected_host_ip() == ip_addr:
            self.detail_panel.display_host(host)

    def _run_cve_lookup(self, ip_address: str) -> None:
        if self._active_worker is not None and self._active_worker.isRunning():
            return
        host = self._current_session.hosts.get(ip_address)
        if host is None:
            return
        cpes = host.collect_cpes()
        if not cpes:
            QMessageBox.information(
                self,
                "No CPEs Available",
                "Run a Standard Audit (-sV / -O) on this device first to extract service/OS CPE strings.",
            )
            return

        worker = CVELookupWorker(
            ip_address=ip_address,
            cpes=cpes,
            nvd_client=self._nvd_client,
            parent=self,
        )
        worker.cves_finished_signal.connect(self._on_cve_lookup_finished)
        self._launch_worker(worker)

    def _on_cve_lookup_finished(self, ip_address: str, entries: List[CVEEntry]) -> None:
        host = self._current_session.hosts.get(ip_address)
        if host is None:
            return
        host.cves = entries
        self.table_model.upsert_host(host)
        self._update_history_label_for_current()
        if self._selected_host_ip() == ip_address:
            self.detail_panel.display_host(host)

    # ================= MULTI-TOOL PER-HOST CHECKS (ADDITIVE) =================
    def _launch_tool_worker(self, worker) -> None:
        if self._active_worker is not None and self._active_worker.isRunning():
            return
        worker.tool_finished_signal.connect(self._on_tool_scan_finished)
        self._launch_worker(worker)

    def _run_nuclei_scan(self, ip_address: str) -> None:
        self._launch_tool_worker(NucleiScanWorker(ip_address=ip_address, parent=self))

    def _run_testssl_scan(self, ip_address: str, port: int) -> None:
        self._launch_tool_worker(TestSSLScanWorker(ip_address=ip_address, port=port, parent=self))

    def _run_nikto_scan(self, ip_address: str) -> None:
        self._launch_tool_worker(NiktoScanWorker(ip_address=ip_address, parent=self))

    def _run_zap_scan(self, ip_address: str) -> None:
        self._launch_tool_worker(
            ZapScanWorker(ip_address=ip_address, daemon_manager=self._zap_daemon, parent=self)
        )

    @staticmethod
    def _select_web_endpoint(host: Optional[HostRecord]) -> tuple[Optional[int], bool]:
        """Pick an explicit (port, use_ssl) from audited open ports so WhatWeb avoids blind HTTPS."""
        if host is None or not host.ports:
            return None, False
        open_tcp = {
            p.port: (p.service or "").lower()
            for p in host.ports
            if (p.protocol or "tcp").lower() == "tcp" and (p.state or "") in ("open", "open|filtered")
        }
        if 80 in open_tcp:
            return 80, False
        for port in (8080, 8000, 8081, 3000, 5000, 8888, 9000):
            if port in open_tcp:
                return port, False
        if 443 in open_tcp:
            return 443, True
        for port in (8443, 9443):
            if port in open_tcp:
                return port, True
        for port, svc in sorted(open_tcp.items()):
            if "https" in svc or "ssl/http" in svc:
                return port, True
            if "http" in svc:
                return port, False
        return None, False

    def _run_whatweb_scan(self, ip_address: str) -> None:
        host = self._current_session.hosts.get(ip_address)
        port, use_ssl = self._select_web_endpoint(host)
        self._launch_tool_worker(
            WhatWebScanWorker(ip_address=ip_address, port=port, use_ssl=use_ssl, parent=self)
        )

    def _on_tool_scan_finished(self, ip_address: str, result: ToolRunResult) -> None:
        host = self._current_session.hosts.get(ip_address)
        if host is None:
            return

        host.tool_statuses[result.tool_name] = {
            "status": result.status.value,
            "message": result.message,
            "raw_error": result.raw_error,
            "count": len(result.tech_fingerprints) if result.tool_name == "WhatWeb" else len(result.findings),
            "updated_at": utc_now_iso(),
        }

        if result.status == ScanOutcomeStatus.OK:
            if result.tool_name == "WhatWeb":
                host.tech_fingerprints = list(result.tech_fingerprints)
            else:
                preserved = [f for f in host.findings if f.source_tool != result.tool_name]
                host.findings = preserved + list(result.findings)

        self.table_model.upsert_host(host)
        self._update_history_label_for_current()
        if self._selected_host_ip() == ip_address:
            self.detail_panel.display_host(host)

    # ================= HISTORY & EXPORT =================
    def _on_history_selected(self, item: QListWidgetItem) -> None:
        row = self.history_list.row(item)
        if 0 <= row < len(self._history):
            self._current_session = self._history[row]
            self.table_model.set_hosts(self._current_session.hosts)
            self.detail_panel.display_host(None)
            self._update_stats_strip()
            self._append_log(f"Loaded historical session: {self._current_session.summary_label}")

    def _export_report(self, fmt: str, options: Optional[dict] = None) -> None:
        if not self._current_session.hosts:
            QMessageBox.information(self, "Nothing to Export", "Discover at least one host before exporting.")
            return

        ext_map = {
            "html": ("HTML Audit Report (*.html)", "netscope_audit_report.html"),
            "pdf": ("PDF Audit Report (*.pdf)", "netscope_audit_report.pdf"),
            "json": ("JSON Audit Data (*.json)", "netscope_audit_report.json"),
            "csv": ("CSV Inventory (*.csv)", "netscope_audit_report.csv"),
        }
        file_filter, default_name = ext_map[fmt]
        out_path, _ = QFileDialog.getSaveFileName(self, "Export Audit Report", default_name, file_filter)
        if not out_path:
            return

        opts = dict(options or {})
        try:
            if fmt == "html":
                saved = ReportExporter.export_html(self._current_session, out_path, triage_map=self._triage_map, **opts)
            elif fmt == "pdf":
                saved = ReportExporter.export_pdf(self._current_session, out_path, triage_map=self._triage_map, **opts)
            elif fmt == "json":
                saved = ReportExporter.export_json(self._current_session, out_path, triage_map=self._triage_map)
            else:
                saved = ReportExporter.export_csv(self._current_session, out_path)
            self._append_log(f"[Export] Saved {fmt.upper()} report to: {saved}")
            QMessageBox.information(self, "Report Exported", f"Successfully exported report to:\n{saved}")
        except Exception as exc:
            QMessageBox.critical(self, "Export Failed", str(exc))

    def closeEvent(self, event) -> None:
        iface: Optional[NetworkInterfaceInfo] = self.iface_combo.currentData()
        if iface:
            self._settings.setValue("last_interface", iface.name)
        cidr = self.cidr_input.text().strip()
        if cidr:
            self._settings.setValue("last_cidr", cidr)
        if self._active_worker is not None and self._active_worker.isRunning():
            self._active_worker.request_stop()
            self._active_worker.wait(2500)
        for worker in list(self._audit_workers.values()):
            if worker.isRunning():
                worker.request_stop()
                worker.wait(1500)
        self._zap_daemon.shutdown()
        super().closeEvent(event)
