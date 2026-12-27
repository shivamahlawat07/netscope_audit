"""Entry point for the NetScope Audit desktop application."""

from __future__ import annotations

import sys

from PyQt6.QtWidgets import QApplication

from netscope import __app_name__
from netscope.gui.main_window import MainWindow


def run_app() -> int:
    """Launch the NetScope Audit PyQt6 GUI as an unprivileged desktop application."""
    app = QApplication(sys.argv)
    app.setApplicationName(__app_name__)
    window = MainWindow()
    window.show()
    return app.exec()


def main() -> int:
    return run_app()


if __name__ == "__main__":
    sys.exit(run_app())
