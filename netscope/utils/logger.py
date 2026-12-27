"""Rotating file logger for NetScope Audit alongside the GUI console log."""

from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Optional

DEFAULT_LOG_DIR = Path.home() / ".local" / "share" / "netscope_audit"
DEFAULT_LOG_PATH = DEFAULT_LOG_DIR / "netscope.log"

_LOGGER_NAME = "netscope_audit"


def get_app_logger(log_path: Optional[Path | str] = None) -> logging.Logger:
    """Return a configured logger with a RotatingFileHandler (2 MB x 3 backups)."""
    logger = logging.getLogger(_LOGGER_NAME)
    if logger.handlers and log_path is None:
        return logger

    target_path = Path(log_path) if log_path is not None else DEFAULT_LOG_PATH
    target_path.parent.mkdir(parents=True, exist_ok=True)

    if log_path is not None:
        for existing in list(logger.handlers):
            logger.removeHandler(existing)
            try:
                existing.close()
            except Exception:
                pass

    if not logger.handlers:
        handler = RotatingFileHandler(
            str(target_path),
            maxBytes=2 * 1024 * 1024,
            backupCount=3,
            encoding="utf-8",
        )
        formatter = logging.Formatter(
            fmt="%(asctime)s [%(levelname)s] %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        logger.propagate = False

    return logger


def log_message(logger: logging.Logger, message: str) -> None:
    """Route tagged GUI console messages to the appropriate logging level."""
    upper = (message or "").upper()
    if "[ERROR]" in upper:
        logger.error(message)
    elif "[WARNING]" in upper or "[WARN]" in upper or "[CANCELLED]" in upper:
        logger.warning(message)
    else:
        logger.info(message)
