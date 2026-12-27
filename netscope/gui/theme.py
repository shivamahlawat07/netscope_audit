"""Modern dark-mode stylesheet and severity color tokens for NetScope Audit."""

SEVERITY_COLORS = {
    "CRITICAL": ("#7F1D1D", "#FECACA"),
    "HIGH": ("#7C2D12", "#FED7AA"),
    "MEDIUM": ("#78350F", "#FDE68A"),
    "LOW": ("#1E3A8A", "#BFDBFE"),
    "NONE": ("#334155", "#CBD5E1"),
    "UNKNOWN": ("#334155", "#CBD5E1"),
    "Critical": ("#7F1D1D", "#FECACA"),
    "High": ("#7C2D12", "#FED7AA"),
    "Medium": ("#78350F", "#FDE68A"),
    "Low": ("#1E3A8A", "#BFDBFE"),
    "Informational": ("#334155", "#CBD5E1"),
    "Unknown": ("#334155", "#CBD5E1"),
}

DARK_STYLESHEET = """
QMainWindow, QWidget {
    background-color: #0F172A;
    color: #E2E8F0;
    font-family: "Segoe UI", "Inter", "Ubuntu", sans-serif;
    font-size: 13px;
}

QFrame#Sidebar {
    background-color: #111827;
    border-right: 1px solid #1E293B;
}

QFrame#Card, QGroupBox {
    background-color: #1E293B;
    border: 1px solid #334155;
    border-radius: 8px;
}

QGroupBox {
    margin-top: 10px;
    padding-top: 12px;
    font-weight: 600;
    color: #93C5FD;
}

QGroupBox::title {
    subcontrol-origin: margin;
    left: 12px;
    padding: 0 6px;
}

QLabel#SectionTitle {
    color: #94A3B8;
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.8px;
    text-transform: uppercase;
}

QLabel#AppTitle {
    color: #F8FAFC;
    font-size: 17px;
    font-weight: 700;
}

QLabel#StatusBannerWarn {
    background-color: #451A03;
    border: 1px solid #B45309;
    border-radius: 6px;
    color: #FDE68A;
    padding: 6px 10px;
}

QLabel#StatusBannerOk {
    background-color: #064E3B;
    border: 1px solid #059669;
    border-radius: 6px;
    color: #A7F3D0;
    padding: 6px 10px;
}

QLabel#StatusBannerError {
    background-color: #450A0A;
    border: 1px solid #DC2626;
    border-radius: 6px;
    color: #FECACA;
    padding: 6px 10px;
}

QLineEdit, QComboBox, QSpinBox {
    background-color: #0B1220;
    border: 1px solid #334155;
    border-radius: 6px;
    padding: 6px 10px;
    color: #F1F5F9;
    selection-background-color: #0284C7;
}

QLineEdit:focus, QComboBox:focus, QSpinBox:focus {
    border: 1px solid #38BDF8;
}

QComboBox::drop-down {
    border: none;
    width: 24px;
}

QComboBox QAbstractItemView {
    background-color: #1E293B;
    color: #F1F5F9;
    border: 1px solid #334155;
    selection-background-color: #0284C7;
}

QPushButton {
    background-color: #1E293B;
    border: 1px solid #334155;
    border-radius: 6px;
    padding: 7px 14px;
    color: #E2E8F0;
    font-weight: 600;
}

QPushButton:hover {
    background-color: #334155;
    border-color: #475569;
}

QPushButton:disabled {
    background-color: #0F172A;
    color: #475569;
    border-color: #1E293B;
}

QPushButton#PrimaryBtn {
    background-color: #0284C7;
    border: 1px solid #0369A1;
    color: #FFFFFF;
}

QPushButton#PrimaryBtn:hover {
    background-color: #0369A1;
}

QPushButton#PrimaryBtn:disabled {
    background-color: #1E3A5F;
    color: #64748B;
    border-color: #1E3A5F;
}

QPushButton#DangerBtn {
    background-color: #991B1B;
    border: 1px solid #DC2626;
    color: #FEF2F2;
}

QPushButton#DangerBtn:hover {
    background-color: #B91C1C;
}

QPushButton#DangerBtn:disabled {
    background-color: #2B1414;
    color: #64748B;
    border-color: #3F1D1D;
}

QTableView, QTableWidget, QListWidget {
    background-color: #0B1220;
    alternate-background-color: #111A2E;
    border: 1px solid #1E293B;
    border-radius: 6px;
    gridline-color: #1E293B;
    color: #E2E8F0;
    selection-background-color: #0C4A6E;
    selection-color: #F8FAFC;
}

QHeaderView::section {
    background-color: #1E293B;
    color: #CBD5E1;
    padding: 7px 10px;
    border: none;
    border-right: 1px solid #334155;
    border-bottom: 1px solid #334155;
    font-weight: 600;
}

QTabWidget::pane {
    border: 1px solid #334155;
    background-color: #111827;
    border-radius: 6px;
}

QTabBar::tab {
    background-color: #1E293B;
    color: #94A3B8;
    padding: 7px 14px;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
    margin-right: 3px;
}

QTabBar::tab:selected {
    background-color: #0284C7;
    color: #FFFFFF;
    font-weight: 600;
}

QPlainTextEdit#ConsoleLog, QTextBrowser {
    background-color: #070B14;
    border: 1px solid #1E293B;
    border-radius: 6px;
    color: #CBD5E1;
    font-family: "JetBrains Mono", "Consolas", "DejaVu Sans Mono", monospace;
    font-size: 12px;
    padding: 6px;
}

QProgressBar {
    background-color: #0B1220;
    border: 1px solid #334155;
    border-radius: 6px;
    text-align: center;
    color: #F8FAFC;
    height: 18px;
}

QProgressBar::chunk {
    background-color: #0EA5E9;
    border-radius: 5px;
}

QSplitter::handle {
    background-color: #1E293B;
}

QScrollBar:vertical {
    background: #0B1220;
    width: 10px;
    border-radius: 5px;
}

QScrollBar::handle:vertical {
    background: #334155;
    border-radius: 5px;
    min-height: 24px;
}
"""
