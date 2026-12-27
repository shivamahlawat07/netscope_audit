"""Backward-compatible wrapper delegating scan history & triage persistence to NetScopeDB."""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional

from netscope.models import ScanSession
from netscope.services.db_store import DEFAULT_HISTORY_DB, NetScopeDB
from netscope.services.diff_engine import diff_scans


class HistoryStore:
    """Preserves the existing HistoryStore API while using the normalized NetScopeDB schema."""

    def __init__(self, db_path: Optional[Path | str] = None) -> None:
        self.db = NetScopeDB(db_path or DEFAULT_HISTORY_DB)
        self.db_path = self.db.db_path

    def save_session(self, session: ScanSession) -> None:
        self.db.save_session(session)

    def load_all(self, limit: int = 100) -> List[ScanSession]:
        return self.db.load_all_sessions(limit=limit)

    def delete_session(self, session_id: str) -> None:
        self.db.delete_session(session_id)

    def save_triage(self, fingerprint: str, triage_status: str, analyst_note: str = "") -> None:
        self.db.save_triage(fingerprint, triage_status, analyst_note)

    def load_all_triage(self) -> Dict[str, dict]:
        return self.db.load_all_triage()


def compare_sessions(older: ScanSession, newer: ScanSession, triage_map: Optional[Dict[str, dict]] = None) -> dict:
    """Compute host, port, and unique finding differences between two ScanSession snapshots."""
    return diff_scans(older, newer, triage_map=triage_map)
