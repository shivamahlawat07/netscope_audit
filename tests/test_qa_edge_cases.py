"""Pass 2 QA stress, edge-case, migration, error-guard, and safe 127.0.0.1 loopback tests."""

from __future__ import annotations

import http.server
import json
import os
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import requests

from netscope.core.findings import compute_accurate_metrics, deduplicate_host_findings
from netscope.engines.active_scanner import ActiveScanner
from netscope.engines.testssl_scanner import TestSSLScanner
from netscope.engines.whatweb_scanner import WhatWebScanner
from netscope.models import HostRecord, ScanSession, SecurityFinding
from netscope.services.db_store import NetScopeDB
from netscope.services.nvd_client import NVDClient
from netscope.services.report_exporter import ReportExporter
from netscope.utils.tool_checks import resolve_tool_path


class _QuietHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        body = b"<html><head><title>NetScope Loopback Test</title></head><body>ok</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Server", "NetScopeLoopback/1.0")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return


class TestQAEdgeCases(unittest.TestCase):
    def test_empty_db_all_6_views_and_exports(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtWidgets import QApplication
        from netscope.gui.main_window import MainWindow

        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            win = MainWindow(
                history_db_path=str(tmp_dir / "empty.db"),
                log_path=str(tmp_dir / "empty.log"),
            )
            win.show()
            app.processEvents()
            for idx in range(6):
                win._switch_view(idx)
                app.processEvents()
                self.assertEqual(win.view_stack.currentIndex(), idx)

            empty_session = ScanSession(mode="Active", target="127.0.0.1/32")
            h_path = ReportExporter.export_html(empty_session, tmp_dir / "empty.html")
            p_path = ReportExporter.export_pdf(empty_session, tmp_dir / "empty.pdf")
            c_path = ReportExporter.export_csv(empty_session, tmp_dir / "empty.csv")
            j_path = ReportExporter.export_json(empty_session, tmp_dir / "empty.json")
            self.assertIn("No hosts recorded", h_path.read_text(encoding="utf-8"))
            self.assertTrue(p_path.read_bytes().startswith(b"%PDF-"))
            self.assertTrue(c_path.exists())
            self.assertEqual(json.loads(j_path.read_text(encoding="utf-8"))["metrics"]["unique_findings"], 0)
            win.close()
            app.processEvents()

    def test_stress_500_duplicate_findings_deduplication_and_filtering(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtWidgets import QApplication
        from netscope.gui.device_detail import DeviceDetailPanel

        _app = QApplication.instance() or QApplication([])
        findings = [
            SecurityFinding(
                source_tool="ZAP",
                finding_id="10020",
                title="Missing Anti-clickjacking Header",
                severity="Medium",
                cwe_id="1021",
                evidence=f"URL: http://127.0.0.1/page/{i}",
                raw={"pluginId": "10020", "url": f"http://127.0.0.1/page/{i}", "method": "GET"},
            )
            for i in range(520)
        ]
        host = HostRecord(ip_address="127.0.0.1", findings=findings)
        unique = deduplicate_host_findings(host)
        self.assertEqual(len(unique), 1)
        self.assertEqual(unique[0].occurrence_count, 520)

        panel = DeviceDetailPanel()
        panel.display_host(host)
        self.assertEqual(panel.vuln_count_lbl.text(), "Showing 1 of 1")
        panel.vuln_instances_cb.setChecked(True)
        self.assertEqual(panel.vuln_count_lbl.text(), "Showing 520 of 520")
        panel.vuln_instances_cb.setChecked(False)
        self.assertEqual(panel.vuln_count_lbl.text(), "Showing 1 of 1")

    def test_legacy_sqlite_migration_with_only_sessions_table(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "legacy.db"
            legacy_session = ScanSession(
                session_id="leg1",
                timestamp="2026-01-01 00:00:00 UTC",
                mode="Active",
                target="192.168.1.0/24",
                hosts={"192.168.1.1": HostRecord(ip_address="192.168.1.1")},
            )
            conn = sqlite3.connect(str(db_path))
            conn.execute(
                "CREATE TABLE sessions (session_id TEXT PRIMARY KEY, timestamp TEXT NOT NULL, "
                "mode TEXT NOT NULL, interface TEXT, target TEXT, duration_sec REAL, data_json TEXT NOT NULL)"
            )
            conn.execute(
                "INSERT INTO sessions VALUES (?, ?, ?, ?, ?, ?, ?)",
                ("leg1", legacy_session.timestamp, "Active", "eth0", "192.168.1.0/24", 1.2, json.dumps(legacy_session.to_dict())),
            )
            # Also insert a corrupted JSON row to verify resilient skipping
            conn.execute(
                "INSERT INTO sessions VALUES (?, ?, ?, ?, ?, ?, ?)",
                ("bad1", "2026-01-02 00:00:00 UTC", "Active", "eth0", "bad", 0.0, "{corrupt json"),
            )
            conn.commit()
            conn.close()

            db = NetScopeDB(db_path)
            loaded = db.load_all_sessions()
            self.assertEqual(len(loaded), 1)
            self.assertEqual(loaded[0].session_id, "leg1")
            db.save_session(loaded[0])
            self.assertEqual(compute_accurate_metrics(loaded[0])["total_hosts"], 1)

    def test_nvd_offline_fallback_and_429_rate_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = NetScopeDB(Path(tmp) / "nvd.db")
            client = NVDClient(api_key="", db_store=db)

            # Offline RequestException returns gracefully without crashing
            with patch.object(client._session, "get", side_effect=requests.ConnectionError("offline")):
                res = client.lookup_cpes(["cpe:/a:apache:http_server:2.4.49"])
            self.assertEqual(res, [])

            # HTTP 429 raises explicit rate-limit RuntimeError
            resp_429 = MagicMock(status_code=429)
            client2 = NVDClient(api_key="")
            with patch.object(client2._session, "get", return_value=resp_429):
                with self.assertRaises(RuntimeError) as ctx:
                    client2._query_nvd({"cpeName": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"}, None)
            self.assertIn("429", str(ctx.exception))

    def test_testssl_exit_246_concise_error_and_whatweb_partial_json(self) -> None:
        # testssl.sh exit 246 must NOT dump huge OpenSSL banner
        with patch("netscope.engines.testssl_scanner.check_tool_installed", return_value=(True, "ok")), \
             patch("netscope.engines.testssl_scanner.resolve_tool_path", return_value="/usr/bin/testssl.sh"), \
             patch("netscope.engines.testssl_scanner.run_tool_subprocess", return_value=(246, "HUGE OPENSSL BANNER\n" * 50, "")):
            with self.assertRaises(RuntimeError) as ctx:
                TestSSLScanner().scan_host("127.0.0.1", threading.Event(), lambda *_: None, lambda *_: None, port=80)
        self.assertIn("No TLS/SSL service", str(ctx.exception))
        self.assertNotIn("HUGE OPENSSL BANNER", str(ctx.exception))

        # WhatWeb partial JSON on non-zero exit returns parsed fingerprints + warning
        def _fake_whatweb_run(cmd, **_kw):
            log_arg = next(a for a in cmd if a.startswith("--log-json="))
            out_path = Path(log_arg.split("=", 1)[1])
            out_path.write_text(
                json.dumps([{"target": "http://127.0.0.1", "plugins": {"Apache": {"version": ["2.4.57"]}}}]),
                encoding="utf-8",
            )
            return 1, "", "Partial HTTPS error\ntraceback line"

        ww = WhatWebScanner()
        logs = []
        with patch("netscope.engines.whatweb_scanner.check_tool_installed", return_value=(True, "ok")), \
             patch("netscope.engines.whatweb_scanner.resolve_tool_path", return_value="/usr/bin/whatweb"), \
             patch("netscope.engines.whatweb_scanner.run_tool_subprocess", side_effect=_fake_whatweb_run):
            techs = ww.scan_host("127.0.0.1", threading.Event(), lambda *_: None, logs.append, port=80)
        self.assertEqual(len(techs), 1)
        self.assertEqual(techs[0].plugin_name, "Apache")
        self.assertTrue(bool(ww.last_warning))

    def test_popup_error_summary_helper_truncates_tracebacks(self) -> None:
        from netscope.gui.main_window import MainWindow

        long_err = "\n".join([f"traceback line {i}" for i in range(25)])
        summary = MainWindow._summarize_error_popup(long_err)
        self.assertLess(len(summary.splitlines()), 6)
        self.assertIn("Console & Audit Log", summary)

    def test_safe_loopback_cli_scanners(self) -> None:
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _QuietHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            # 1. Nmap unprivileged -sT loopback check
            if resolve_tool_path("nmap"):
                audit = ActiveScanner().scan_host(
                    "127.0.0.1",
                    "quick",
                    privileged=False,
                    stop_event=threading.Event(),
                    on_progress=lambda *_: None,
                    on_log=lambda *_: None,
                )
                self.assertEqual(audit["ip_address"], "127.0.0.1")

            # 2. WhatWeb temp-file JSON check against ephemeral 127.0.0.1:<port>
            if resolve_tool_path("whatweb"):
                ww_logs = []
                techs = WhatWebScanner().scan_host(
                    "127.0.0.1",
                    threading.Event(),
                    lambda *_: None,
                    ww_logs.append,
                    port=port,
                    use_ssl=False,
                    timeout_sec=20,
                )
                self.assertIsInstance(techs, list)
                self.assertTrue(any(t.plugin_name == "HTTPServer" for t in techs))

            # 3. testssl.sh --color 0 against plain HTTP should fail concisely (exit 246 or clean timeout) without ANSI codes
            if resolve_tool_path("testssl.sh", aliases=("testssl",)):
                with self.assertRaises((RuntimeError, TimeoutError)) as ctx:
                    TestSSLScanner().scan_host(
                        "127.0.0.1",
                        threading.Event(),
                        lambda *_: None,
                        lambda *_: None,
                        port=port,
                        timeout_sec=12,
                    )
                self.assertNotIn("\x1b[", str(ctx.exception))

            # 4. Nikto quick check (if installed) — run -Version to confirm wrapper executes cleanly without hanging
            nikto_bin = resolve_tool_path("nikto")
            if nikto_bin:
                import subprocess
                proc = subprocess.run([nikto_bin, "-Version"], capture_output=True, text=True, timeout=10, check=False)
                self.assertEqual(proc.returncode, 0)
                self.assertIn("Nikto", (proc.stdout or "") + (proc.stderr or ""))
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
