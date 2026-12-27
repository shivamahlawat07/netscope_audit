"""Structured 5-question Finding Detail & Raw Evidence Viewer + pop-out dialog (P5)."""

from __future__ import annotations

import html
from typing import Optional

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QKeySequence, QShortcut, QTextCursor
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QTabWidget,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from netscope.core.findings import TRIAGE_STATUSES, UniqueFinding
from netscope.gui.theme import SEVERITY_COLORS


class EvidenceViewerWidget(QWidget):
    """Tabbed 5-question Finding Detail & Raw Request/Response Evidence viewer."""

    triage_updated = pyqtSignal(str, str, str)  # (fingerprint, triage_status, analyst_note)

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._finding: Optional[UniqueFinding] = None
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)

        self.tabs = QTabWidget()

        # Tab 1: Structured 5-Question Summary + inline Triage Controls
        summary_tab = QWidget()
        s_layout = QVBoxLayout(summary_tab)
        s_layout.setContentsMargins(6, 6, 6, 6)
        s_layout.setSpacing(6)

        # Inline Triage bar (P2)
        triage_row = QHBoxLayout()
        triage_row.setSpacing(6)
        triage_row.addWidget(QLabel("Triage:"))
        self.triage_combo = QComboBox()
        self.triage_combo.addItems(list(TRIAGE_STATUSES))
        triage_row.addWidget(self.triage_combo)

        self.note_input = QLineEdit()
        self.note_input.setPlaceholderText("Analyst note (persisted across rescans)...")
        triage_row.addWidget(self.note_input, stretch=1)

        self.save_triage_btn = QPushButton("Save Triage")
        self.save_triage_btn.setObjectName("PrimaryBtn")
        self.save_triage_btn.setStyleSheet("padding: 4px 10px; font-size: 12px;")
        self.save_triage_btn.clicked.connect(self._on_save_triage)
        triage_row.addWidget(self.save_triage_btn)
        s_layout.addLayout(triage_row)

        self.summary_browser = QTextBrowser()
        self.summary_browser.setOpenExternalLinks(True)
        self.summary_browser.setLineWrapMode(QTextBrowser.LineWrapMode.WidgetWidth)
        self.summary_browser.setPlaceholderText(
            "Select a finding to inspect What, Where, Why, Confidence, Remediation & Verification."
        )
        s_layout.addWidget(self.summary_browser, stretch=1)
        self.tabs.addTab(summary_tab, "5-Question Summary")

        # Tab 2: Dedicated Raw Evidence (Request / Response / TLS / Banner)
        ev_tab = QWidget()
        ev_layout = QVBoxLayout(ev_tab)
        ev_layout.setContentsMargins(6, 6, 6, 6)
        ev_layout.setSpacing(6)

        ev_ctrl = QHBoxLayout()
        ev_ctrl.setSpacing(6)
        self.instance_combo = QComboBox()
        self.instance_combo.setMinimumWidth(140)
        self.instance_combo.currentIndexChanged.connect(self._render_selected_instance)
        ev_ctrl.addWidget(self.instance_combo, stretch=1)

        self.ev_search_input = QLineEdit()
        self.ev_search_input.setPlaceholderText("Find in evidence...")
        self.ev_search_input.setMaximumWidth(170)
        self.ev_search_input.returnPressed.connect(self._find_in_evidence)
        ev_ctrl.addWidget(self.ev_search_input)

        self.wrap_cb = QCheckBox("Wrap")
        self.wrap_cb.setChecked(True)
        self.wrap_cb.toggled.connect(self._toggle_wrap)
        ev_ctrl.addWidget(self.wrap_cb)

        self.copy_ev_btn = QPushButton("Copy")
        self.copy_ev_btn.setStyleSheet("padding: 3px 10px; font-size: 11px;")
        self.copy_ev_btn.clicked.connect(self._copy_evidence)
        ev_ctrl.addWidget(self.copy_ev_btn)
        ev_layout.addLayout(ev_ctrl)

        self.evidence_text = QPlainTextEdit()
        self.evidence_text.setReadOnly(True)
        self.evidence_text.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        self.evidence_text.setStyleSheet(
            "font-family: 'JetBrains Mono', 'Consolas', monospace; font-size: 12px;"
        )
        ev_layout.addWidget(self.evidence_text, stretch=1)
        self.tabs.addTab(ev_tab, "Evidence (0)")

        layout.addWidget(self.tabs)
        self._set_controls_enabled(False)

    def _set_controls_enabled(self, enabled: bool) -> None:
        self.triage_combo.setEnabled(enabled)
        self.note_input.setEnabled(enabled)
        self.save_triage_btn.setEnabled(enabled)
        self.instance_combo.setEnabled(enabled)
        self.copy_ev_btn.setEnabled(enabled)

    def clear(self) -> None:
        self._finding = None
        self.summary_browser.clear()
        self.evidence_text.clear()
        self.instance_combo.clear()
        self.note_input.clear()
        self.tabs.setTabText(1, "Evidence (0)")
        self._set_controls_enabled(False)

    def display_finding(self, finding: Optional[UniqueFinding]) -> None:
        self._finding = finding
        if finding is None:
            self.clear()
            return

        self._set_controls_enabled(True)
        self.triage_combo.blockSignals(True)
        idx = self.triage_combo.findText(finding.triage_status)
        if idx >= 0:
            self.triage_combo.setCurrentIndex(idx)
        self.triage_combo.blockSignals(False)
        self.note_input.setText(finding.analyst_note or "")

        esc = html.escape
        sev_bg, sev_fg = SEVERITY_COLORS.get(finding.severity, SEVERITY_COLORS["Informational"])
        cve_str = (
            ", ".join(f"<code>{esc(c)}</code>" for c in finding.cve_ids)
            if finding.cve_ids
            else "<span style='color:#94A3B8'>None (non-CVE findings can still be real weaknesses)</span>"
        )
        cwe_str = ", ".join(f"<code>{esc(c)}</code>" for c in finding.cwe_ids) if finding.cwe_ids else "—"
        generic_note = (
            " <i style='color:#94A3B8;'>(Generic playbook guidance)</i>"
            if finding.remediation_is_generic
            else " <i style='color:#34D399;'>(Scanner-provided)</i>"
        )
        refs_html = "".join(
            f'<li><a href="{esc(u)}">{esc(u)}</a></li>' for u in finding.references
        ) or "<li>None provided.</li>"

        endpoints_list = []
        seen = set()
        for inst in finding.instances:
            if inst.endpoint and inst.endpoint not in seen:
                seen.add(inst.endpoint)
                method_tag = f"[{esc(inst.method)}] " if inst.method else ""
                param_tag = f" (param: <code>{esc(inst.param)}</code>)" if inst.param else ""
                endpoints_list.append(f"<li>{method_tag}<code>{esc(inst.endpoint)}</code>{param_tag}</li>")
        ep_html = "".join(endpoints_list[:20])
        if len(endpoints_list) > 20:
            ep_html += f"<li style='color:#94A3B8;'>… and {len(endpoints_list) - 20} more endpoint(s)</li>"

        self.summary_browser.setHtml(
            f"""
            <p style="margin-top:0;">
              <span style="background:{sev_bg};color:{sev_fg};padding:2px 8px;border-radius:10px;font-weight:700;">{esc(finding.severity)}</span>
              &nbsp;<b>Confidence:</b> {esc(finding.confidence)}
              &nbsp;|&nbsp;<b>Source:</b> {esc(finding.source)}
              &nbsp;|&nbsp;<b>Category:</b> {esc(finding.category)}
              &nbsp;|&nbsp;<b>Hits:</b> {finding.occurrence_count}
            </p>
            <p><b>1. What did we discover?</b><br>
              {esc(finding.what_discovered)}<br>
              <b>CVE(s):</b> {cve_str} &nbsp;|&nbsp; <b>CWE(s):</b> {cwe_str}
            </p>
            <p><b>2. Where did we discover it?</b><br>
              {esc(finding.where_discovered)}
              <ul style="margin:4px 0;">{ep_html or '<li>—</li>'}</ul>
            </p>
            <p><b>3. Why is it a security concern?</b><br>
              <span style="white-space:pre-wrap;">{esc(finding.why_concern)}</span>
            </p>
            <p><b>4. How confident are we?</b><br>
              <b>{esc(finding.confidence)}</b> — {esc(finding.match_basis)}
            </p>
            <p><b>5. How can it be fixed and verified?</b>{generic_note}<br>
              <b>Remediation:</b> {esc(finding.remediation)}<br>
              <b>Safe Verification:</b> {esc(finding.verification_steps)}
            </p>
            <p><b>References:</b></p>
            <ul style="margin:2px 0;">{refs_html}</ul>
            """
        )

        # Populate raw evidence selector
        self.instance_combo.blockSignals(True)
        self.instance_combo.clear()
        for idx, inst in enumerate(finding.instances, start=1):
            label = f"#{idx}: {inst.endpoint or finding.host_ip}"
            if inst.param:
                label += f" ({inst.param})"
            self.instance_combo.addItem(label, userData=inst)
        self.instance_combo.blockSignals(False)
        self.tabs.setTabText(1, f"Evidence ({len(finding.instances)})")
        self._render_selected_instance()

    def _render_selected_instance(self) -> None:
        inst = self.instance_combo.currentData()
        if inst is None:
            self.evidence_text.setPlainText("Not captured by scanner")
            return
        header = (
            f"Endpoint: {inst.endpoint or '—'}\n"
            f"Method: {inst.method or '—'} | Param: {inst.param or '—'}\n"
            f"Matched Evidence: {inst.evidence or '—'}\n"
            f"{'-' * 60}\n"
        )
        raw_snip = inst.raw_snippet or "Not captured by scanner"
        self.evidence_text.setPlainText(header + raw_snip)

    def _toggle_wrap(self, wrap: bool) -> None:
        mode = QPlainTextEdit.LineWrapMode.WidgetWidth if wrap else QPlainTextEdit.LineWrapMode.NoWrap
        self.evidence_text.setLineWrapMode(mode)

    def _find_in_evidence(self) -> None:
        query = self.ev_search_input.text().strip()
        if not query:
            return
        if not self.evidence_text.find(query):
            self.evidence_text.moveCursor(QTextCursor.MoveOperation.Start)
            self.evidence_text.find(query)

    def _copy_evidence(self) -> None:
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(self.evidence_text.toPlainText())

    def _on_save_triage(self) -> None:
        if self._finding is None:
            return
        status = self.triage_combo.currentText()
        note = self.note_input.text().strip()
        self._finding.triage_status = status
        self._finding.analyst_note = note
        self.triage_updated.emit(self._finding.fingerprint, status, note)

    def to_plain_text(self) -> str:
        f = self._finding
        if not f:
            return ""
        return "\n".join(
            [
                f"ID: {f.rule_id} ({f.source})",
                f"Title: {f.title}",
                f"Severity: {f.severity} | Confidence: {f.confidence} | Triage: {f.triage_status}",
                f"Fingerprint: {f.fingerprint}",
                f"CVEs: {', '.join(f.cve_ids) or 'None'}",
                f"Where: {f.where_discovered}",
                "",
                "Why it is a concern:",
                f.why_concern,
                "",
                "Remediation:",
                f.remediation,
                "",
                "Safe Verification:",
                f.verification_steps,
                "",
                "References:",
                *(f.references or ["None"]),
            ]
        )


class StructuredFindingDialog(QDialog):
    """Spacious pop-out dialog wrapping EvidenceViewerWidget with Copy Details & Esc."""

    triage_updated = pyqtSignal(str, str, str)

    def __init__(self, finding: UniqueFinding, parent=None) -> None:
        super().__init__(parent)
        self.setWindowFlags(
            Qt.WindowType.Dialog
            | Qt.WindowType.WindowTitleHint
            | Qt.WindowType.WindowMinimizeButtonHint
            | Qt.WindowType.WindowMaximizeButtonHint
            | Qt.WindowType.WindowCloseButtonHint
        )
        self.setWindowTitle(f"Finding Details — {finding.rule_id} ({finding.source})")
        self.resize(860, 680)
        self.setMinimumSize(560, 420)

        self._esc = QShortcut(QKeySequence(Qt.Key.Key_Escape), self)
        self._esc.activated.connect(self.close)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(8)

        hdr = QHBoxLayout()
        title_lbl = QLabel(f"{finding.rule_id} — {finding.title}")
        title_lbl.setWordWrap(True)
        title_lbl.setStyleSheet("font-size: 15px; font-weight: 700; color: #F8FAFC;")
        hdr.addWidget(title_lbl, stretch=1)
        close_top = QPushButton("× Close")
        close_top.setFixedHeight(28)
        close_top.clicked.connect(self.close)
        hdr.addWidget(close_top)
        layout.addLayout(hdr)

        self.viewer = EvidenceViewerWidget(self)
        self.viewer.triage_updated.connect(self.triage_updated.emit)
        self.viewer.display_finding(finding)
        layout.addWidget(self.viewer, stretch=1)

        footer = QHBoxLayout()
        self.status_lbl = QLabel("Press Esc to close")
        self.status_lbl.setStyleSheet("color: #64748B; font-size: 11px;")
        footer.addWidget(self.status_lbl, stretch=1)
        copy_btn = QPushButton("Copy Details")
        copy_btn.setObjectName("PrimaryBtn")
        copy_btn.clicked.connect(self._copy_all)
        footer.addWidget(copy_btn)
        close_btn = QPushButton("Close")
        close_btn.clicked.connect(self.close)
        footer.addWidget(close_btn)
        layout.addLayout(footer)

    def _copy_all(self) -> None:
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(self.viewer.to_plain_text())
        self.status_lbl.setText("Copied finding details to clipboard.")
