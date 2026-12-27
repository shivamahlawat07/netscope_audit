"""Upgraded SQLite persistence layer with normalized tables, safe migration, triage memory, and CVE cache."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Dict, List, Optional

from netscope.core.findings import build_network_findings
from netscope.models import CVEEntry, ScanSession, utc_now_iso

DEFAULT_HISTORY_DB = Path.home() / ".local" / "share" / "netscope_audit" / "history.db"


class NetScopeDB:
    """SQLite store managing scans, hosts, ports, alert_instances, findings, triage_states, and cve_cache."""

    def __init__(self, db_path: Optional[Path | str] = None) -> None:
        self.db_path = Path(db_path) if db_path is not None else DEFAULT_HISTORY_DB
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(str(self.db_path))

    def _init_schema(self) -> None:
        with closing(self._connect()) as conn:
            with conn:
                # Legacy table preserved for seamless backward-compatible migration
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS sessions (
                        session_id TEXT PRIMARY KEY,
                        timestamp TEXT NOT NULL,
                        mode TEXT NOT NULL,
                        interface TEXT,
                        target TEXT,
                        duration_sec REAL,
                        data_json TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS scans (
                        session_id TEXT PRIMARY KEY,
                        timestamp TEXT NOT NULL,
                        mode TEXT NOT NULL,
                        interface TEXT,
                        target TEXT,
                        duration_sec REAL,
                        host_count INTEGER DEFAULT 0
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS hosts (
                        session_id TEXT NOT NULL,
                        ip_address TEXT NOT NULL,
                        mac_address TEXT,
                        vendor TEXT,
                        hostname TEXT,
                        status TEXT,
                        discovery_method TEXT,
                        PRIMARY KEY (session_id, ip_address)
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS ports (
                        session_id TEXT NOT NULL,
                        ip_address TEXT NOT NULL,
                        port INTEGER NOT NULL,
                        protocol TEXT NOT NULL,
                        state TEXT,
                        service TEXT,
                        banner TEXT,
                        cpe TEXT,
                        PRIMARY KEY (session_id, ip_address, port, protocol)
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS findings (
                        session_id TEXT NOT NULL,
                        fingerprint TEXT NOT NULL,
                        host_ip TEXT NOT NULL,
                        source TEXT NOT NULL,
                        rule_id TEXT,
                        title TEXT,
                        severity TEXT,
                        confidence TEXT,
                        triage_status TEXT,
                        occurrence_count INTEGER DEFAULT 1,
                        cve_ids_json TEXT,
                        data_json TEXT,
                        PRIMARY KEY (session_id, fingerprint)
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS alert_instances (
                        instance_id TEXT NOT NULL,
                        session_id TEXT NOT NULL,
                        fingerprint TEXT NOT NULL,
                        host_ip TEXT NOT NULL,
                        source TEXT,
                        endpoint TEXT,
                        method TEXT,
                        param TEXT,
                        evidence TEXT,
                        PRIMARY KEY (session_id, instance_id)
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS triage_states (
                        fingerprint TEXT PRIMARY KEY,
                        triage_status TEXT NOT NULL,
                        analyst_note TEXT DEFAULT '',
                        updated_at TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS cve_cache (
                        cache_key TEXT PRIMARY KEY,
                        payload_json TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    )
                    """
                )

    def save_session(self, session: ScanSession) -> None:
        triage_map = self.load_all_triage()
        unique_findings = build_network_findings(session, triage_map=triage_map)
        raw_json = json.dumps(session.to_dict())

        with closing(self._connect()) as conn:
            with conn:
                conn.execute(
                    """
                    INSERT INTO sessions (session_id, timestamp, mode, interface, target, duration_sec, data_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(session_id) DO UPDATE SET
                        timestamp=excluded.timestamp,
                        mode=excluded.mode,
                        interface=excluded.interface,
                        target=excluded.target,
                        duration_sec=excluded.duration_sec,
                        data_json=excluded.data_json
                    """,
                    (
                        session.session_id,
                        session.timestamp,
                        session.mode,
                        session.interface,
                        session.target,
                        session.duration_sec,
                        raw_json,
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO scans (session_id, timestamp, mode, interface, target, duration_sec, host_count)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(session_id) DO UPDATE SET
                        timestamp=excluded.timestamp,
                        mode=excluded.mode,
                        interface=excluded.interface,
                        target=excluded.target,
                        duration_sec=excluded.duration_sec,
                        host_count=excluded.host_count
                    """,
                    (
                        session.session_id,
                        session.timestamp,
                        session.mode,
                        session.interface,
                        session.target,
                        session.duration_sec,
                        len(session.hosts),
                    ),
                )

                conn.execute("DELETE FROM hosts WHERE session_id = ?", (session.session_id,))
                conn.execute("DELETE FROM ports WHERE session_id = ?", (session.session_id,))
                conn.execute("DELETE FROM findings WHERE session_id = ?", (session.session_id,))
                conn.execute("DELETE FROM alert_instances WHERE session_id = ?", (session.session_id,))

                for h in session.hosts.values():
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO hosts
                        (session_id, ip_address, mac_address, vendor, hostname, status, discovery_method)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            session.session_id,
                            h.ip_address,
                            h.mac_address,
                            h.vendor,
                            h.hostname,
                            h.status,
                            h.discovery_method,
                        ),
                    )
                    for p in h.ports:
                        conn.execute(
                            """
                            INSERT OR REPLACE INTO ports
                            (session_id, ip_address, port, protocol, state, service, banner, cpe)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                session.session_id,
                                h.ip_address,
                                p.port,
                                p.protocol,
                                p.state,
                                p.service,
                                p.banner,
                                p.cpe,
                            ),
                        )

                for uf in unique_findings:
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO findings
                        (session_id, fingerprint, host_ip, source, rule_id, title, severity, confidence,
                         triage_status, occurrence_count, cve_ids_json, data_json)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            session.session_id,
                            uf.fingerprint,
                            uf.host_ip,
                            uf.source,
                            uf.rule_id,
                            uf.title,
                            uf.severity,
                            uf.confidence,
                            uf.triage_status,
                            uf.occurrence_count,
                            json.dumps(uf.cve_ids),
                            json.dumps(uf.to_dict()),
                        ),
                    )
                    for inst in uf.instances:
                        conn.execute(
                            """
                            INSERT OR REPLACE INTO alert_instances
                            (instance_id, session_id, fingerprint, host_ip, source, endpoint, method, param, evidence)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                inst.instance_id,
                                session.session_id,
                                uf.fingerprint,
                                inst.host_ip,
                                inst.source,
                                inst.endpoint,
                                inst.method,
                                inst.param,
                                inst.evidence,
                            ),
                        )

    def load_all_sessions(self, limit: int = 100) -> List[ScanSession]:
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT data_json FROM sessions ORDER BY timestamp DESC LIMIT ?",
                (limit,),
            ).fetchall()
        sessions: List[ScanSession] = []
        for (raw_json,) in rows:
            try:
                sessions.append(ScanSession.from_dict(json.loads(raw_json)))
            except Exception:
                continue
        return sessions

    def delete_session(self, session_id: str) -> None:
        with closing(self._connect()) as conn:
            with conn:
                for tbl in ("sessions", "scans", "hosts", "ports", "findings", "alert_instances"):
                    conn.execute(f"DELETE FROM {tbl} WHERE session_id = ?", (session_id,))

    # ---------------- Persistent Triage Decisions ----------------
    def save_triage(self, fingerprint: str, triage_status: str, analyst_note: str = "") -> None:
        now = utc_now_iso()
        with closing(self._connect()) as conn:
            with conn:
                conn.execute(
                    """
                    INSERT INTO triage_states (fingerprint, triage_status, analyst_note, updated_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(fingerprint) DO UPDATE SET
                        triage_status=excluded.triage_status,
                        analyst_note=excluded.analyst_note,
                        updated_at=excluded.updated_at
                    """,
                    (fingerprint, triage_status, analyst_note, now),
                )
                conn.execute(
                    "UPDATE findings SET triage_status = ? WHERE fingerprint = ?",
                    (triage_status, fingerprint),
                )

    def load_all_triage(self) -> Dict[str, dict]:
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT fingerprint, triage_status, analyst_note, updated_at FROM triage_states"
            ).fetchall()
        return {
            fp: {"triage_status": st, "analyst_note": note or "", "updated_at": ts}
            for fp, st, note, ts in rows
        }

    # ---------------- NVD CVE Cache ----------------
    def get_cached_cves(self, cache_key: str) -> Optional[List[CVEEntry]]:
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT payload_json FROM cve_cache WHERE cache_key = ?",
                (cache_key,),
            ).fetchone()
        if not row:
            return None
        try:
            items = json.loads(row[0])
            return [
                CVEEntry(
                    cve_id=c.get("cve_id", ""),
                    cpe_matched=c.get("cpe_matched", ""),
                    severity=c.get("severity", "UNKNOWN"),
                    cvss_score=c.get("cvss_score"),
                    cvss_vector=c.get("cvss_vector", ""),
                    description=c.get("description", ""),
                    published=c.get("published", ""),
                    remediation_urls=list(c.get("remediation_urls", [])),
                )
                for c in items
            ]
        except Exception:
            return None

    def put_cached_cves(self, cache_key: str, entries: List[CVEEntry]) -> None:
        payload = json.dumps([e.to_dict() for e in entries])
        with closing(self._connect()) as conn:
            with conn:
                conn.execute(
                    """
                    INSERT INTO cve_cache (cache_key, payload_json, updated_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(cache_key) DO UPDATE SET
                        payload_json=excluded.payload_json,
                        updated_at=excluded.updated_at
                    """,
                    (cache_key, payload, utc_now_iso()),
                )
