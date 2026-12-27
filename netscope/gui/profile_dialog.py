"""Dialog for creating custom Nmap scan profiles (ports, -sV/-O/-sU, timing template)."""

from __future__ import annotations

import uuid
from typing import Optional

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QKeySequence, QShortcut
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
)

from netscope.config import CustomScanProfile, VALID_TIMING_TEMPLATES, validate_port_spec


class CustomProfileDialog(QDialog):
    """Lets the user build and validate a custom scan profile."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setWindowFlags(
            Qt.WindowType.Dialog
            | Qt.WindowType.WindowTitleHint
            | Qt.WindowType.WindowCloseButtonHint
        )
        self.setWindowTitle("Custom Scan Profile Builder")
        self.setMinimumWidth(440)
        self.created_profile: Optional[CustomScanProfile] = None

        self._esc_shortcut = QShortcut(QKeySequence(Qt.Key.Key_Escape), self)
        self._esc_shortcut.activated.connect(self.reject)

        layout = QVBoxLayout(self)
        hdr = QHBoxLayout()
        hdr_title = QLabel("Custom Scan Profile Builder")
        hdr_title.setStyleSheet("font-size: 14px; font-weight: 700; color: #F8FAFC;")
        hdr.addWidget(hdr_title, stretch=1)
        close_top_btn = QPushButton("× Close")
        close_top_btn.setToolTip("Close dialog (Esc)")
        close_top_btn.setFixedHeight(26)
        close_top_btn.clicked.connect(self.reject)
        hdr.addWidget(close_top_btn)
        layout.addLayout(hdr)
        form = QFormLayout()

        self.name_input = QLineEdit()
        self.name_input.setPlaceholderText("e.g., Web & SSH Check")
        form.addRow("Profile Name:", self.name_input)

        self.ports_input = QLineEdit()
        self.ports_input.setPlaceholderText("Empty = top 100 | e.g., 22,80,443,8000-8090 or T:22,U:53,161")
        form.addRow("Ports:", self.ports_input)

        self.timing_combo = QComboBox()
        for t in VALID_TIMING_TEMPLATES:
            self.timing_combo.addItem(t)
        self.timing_combo.setCurrentText("T3")
        form.addRow("Timing Template:", self.timing_combo)

        self.cb_sv = QCheckBox("Service & Version Detection (-sV)")
        self.cb_sv.setChecked(True)
        self.cb_os = QCheckBox("OS Fingerprinting (-O, requires root)")
        self.cb_udp = QCheckBox("Include UDP Scan (-sU, requires root)")
        form.addRow("", self.cb_sv)
        form.addRow("", self.cb_os)
        form.addRow("", self.cb_udp)

        layout.addLayout(form)

        note = QLabel("All port strings are strictly validated and passed as argument lists (never shell).")
        note.setStyleSheet("color: #94A3B8; font-size: 11px;")
        note.setWordWrap(True)
        layout.addWidget(note)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._on_accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _on_accept(self) -> None:
        name = self.name_input.text().strip()
        if not name:
            QMessageBox.warning(self, "Missing Name", "Please enter a name for the custom profile.")
            return
        try:
            ports = validate_port_spec(self.ports_input.text())
        except ValueError as exc:
            QMessageBox.warning(self, "Invalid Ports", str(exc))
            return

        self.created_profile = CustomScanProfile(
            id=f"custom_{str(uuid.uuid4())[:6]}",
            name=name,
            ports=ports,
            enable_udp=self.cb_udp.isChecked(),
            enable_service_version=self.cb_sv.isChecked(),
            enable_os_detect=self.cb_os.isChecked(),
            timing_template=self.timing_combo.currentText(),
            timeout_sec=300,
        )
        self.accept()
