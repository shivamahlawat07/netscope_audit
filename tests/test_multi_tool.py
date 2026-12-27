"""Unit tests and fixtures for multi-tool vulnerability integration (Nuclei, testssl.sh, Nikto, ZAP, WhatWeb, ARP)."""

from __future__ import annotations

import csv
import json
import os
import tempfile
import threading
import types
import unittest
from pathlib import Path
from unittest.mock import patch

from netscope.engines.arp_scanner import ArpScanner, parse_arp_responses
from netscope.engines.nikto_scanner import NIKTO_SEVERITY_NOTE, parse_nikto_json
from netscope.engines.nuclei_scanner import parse_nuclei_jsonl
from netscope.engines.testssl_scanner import parse_testssl_json
from netscope.engines.whatweb_scanner import parse_whatweb_json
from netscope.gui.workers import (
    NiktoScanWorker,
    NucleiScanWorker,
    TestSSLScanWorker,
    WhatWebScanWorker,
    ZapScanWorker,
)
from netscope.models import (
    CVEEntry,
    HostRecord,
    ScanOutcomeStatus,
    ScanSession,
    SecurityFinding,
    TechFingerprint,
    ToolRunResult,
)
from netscope.services.report_exporter import ReportExporter
from netscope.services.zap_scanner import ZapScanner, parse_zap_alerts
from netscope.utils.tool_checks import check_tool_installed

SAMPLE_NUCLEI_JSONL = "\n".join(
    [
        json.dumps(
            {
                "template-id": "CVE-2023-12345",
                "info": {
                    "name": "Example Critical Service RCE",
                    "severity": "critical",
                    "classification": {"cve-id": ["CVE-2023-12345"]},
                    "reference": ["https://example.com/cve-2023-12345"],
                },
                "matched-at": "http://192.168.1.10:8080/admin",
                "extracted-results": ["v1.2.3"],
            }
        ),
        json.dumps(
            {
                "template-id": "http-missing-security-headers",
                "info": {
                    "name": "Missing HTTP Security Headers",
                    "severity": "info",
                },
                "matched-at": "http://192.168.1.10:8080/",
            }
        ),
    ]
)

SAMPLE_TESTSSL_JSON = json.dumps(
    {
        "scanResult": [
            {
                "targetHost": "192.168.1.10",
                "protocols": [
                    {"id": "TLS1_3", "ip": "192.168.1.10", "port": "443", "severity": "OK", "finding": "offered"},
                    {"id": "TLS1", "ip": "192.168.1.10", "port": "443", "severity": "LOW", "finding": "offered (deprecated)"},
                ],
                "vulnerabilities": [
                    {
                        "id": "heartbleed",
                        "ip": "192.168.1.10",
                        "port": "443",
                        "severity": "CRITICAL",
                        "cve": "CVE-2014-0160",
                        "finding": "VULNERABLE, uses OpenSSL 1.0.1e",
                    },
                    {
                        "id": "cert_expiration",
                        "ip": "192.168.1.10",
                        "port": "443",
                        "severity": "INFO",
                        "finding": "Certificate valid for 90 days",
                    },
                ],
            }
        ]
    }
)

SAMPLE_NIKTO_JSON = json.dumps(
    {
        "host": "192.168.1.10",
        "ip": "192.168.1.10",
        "port": "80",
        "vulnerabilities": [
            {
                "id": "999100",
                "OSVDB": "3092",
                "method": "GET",
                "url": "/admin/",
                "msg": "/admin/: This might be interesting.",
            },
            {
                "id": "999101",
                "OSVDB": "0",
                "method": "GET",
                "url": "/",
                "msg": "Server leaks inodes via ETags.",
            },
        ],
    }
)

SAMPLE_ZAP_ALERTS = [
    {
        "pluginId": "40012",
        "alert": "Cross Site Scripting (Reflected)",
        "risk": "High",
        "cweid": "79",
        "url": "http://192.168.1.10/search?q=test",
        "param": "q",
        "evidence": "<script>alert(1)</script>",
        "description": "Reflected XSS detected.",
        "reference": "https://owasp.org/www-community/attacks/xss/\nhttps://cwe.mitre.org/data/definitions/79.html",
    },
    {
        "pluginId": "10021",
        "alert": "X-Content-Type-Options Header Missing",
        "risk": "Low",
        "cweid": "693",
        "url": "http://192.168.1.10/",
        "description": "Header missing.",
        "reference": "",
    },
    {
        "pluginId": "10096",
        "alert": "Timestamp Disclosure",
        "risk": "Informational",
        "cweid": "-1",
        "url": "http://192.168.1.10/",
        "description": "Unix timestamp exposed.",
        "reference": "",
    },
]

SAMPLE_WHATWEB_JSON = json.dumps(
    [
        {
            "target": "http://192.168.1.10",
            "http_status": 200,
            "plugins": {
                "Apache": {"version": ["2.4.57"]},
                "OpenSSL": {"version": ["3.0.8"]},
                "HTML5": {},
            },
        }
    ]
)


class _FakeZapCore:
    def __init__(self, alerts, fail_connect: bool = False):
        self._alerts = alerts
        self._fail_connect = fail_connect

    @property
    def version(self):
        if self._fail_connect:
            raise ConnectionRefusedError("Connection refused")
        return "2.15.0"

    def alerts(self, baseurl=""):
        return self._alerts


class _FakeZapScanModule:
    def __init__(self):
        self.calls = 0
        self.stopped = False

    def scan(self, target):
        return "1"

    def status(self, scan_id):
        self.calls += 1
        return "100" if self.calls >= 2 else "50"

    def stop(self, scan_id):
        self.stopped = True


class _FakeZapClient:
    def __init__(self, alerts=None, fail_connect: bool = False):
        self.core = _FakeZapCore(alerts or [], fail_connect=fail_connect)
        self.spider = _FakeZapScanModule()
        self.ascan = _FakeZapScanModule()


class TestMultiToolIntegration(unittest.TestCase):
    def test_check_tool_installed_missing_and_override(self) -> None:
        ok, msg = check_tool_installed("definitely-nonexistent-binary-xyz", install_hint="Install hint.")
        self.assertFalse(ok)
        self.assertIn("not found", msg.lower())
        self.assertIn("Install hint.", msg)

        ok2, msg2 = check_tool_installed("testssl.sh", override_path="/no/such/path/testssl.sh")
        self.assertFalse(ok2)
        self.assertIn("/no/such/path/testssl.sh", msg2)

    def test_nuclei_jsonl_parser_and_errors(self) -> None:
        nf_list, findings = parse_nuclei_jsonl(SAMPLE_NUCLEI_JSONL)
        self.assertEqual(len(nf_list), 2)
        self.assertEqual(len(findings), 2)

        f0 = findings[0]
        self.assertEqual(f0.source_tool, "Nuclei")
        self.assertEqual(f0.severity, "Critical")
        self.assertEqual(f0.cve_ids, ["CVE-2023-12345"])
        self.assertIn("http://192.168.1.10:8080/admin", f0.evidence)
        self.assertIn("v1.2.3", f0.evidence)
        self.assertIn("_raw_line", f0.raw)

        f1 = findings[1]
        self.assertEqual(f1.severity, "Informational")
        self.assertEqual(f1.cve_ids, [])

        # Valid empty output → 0 findings
        self.assertEqual(parse_nuclei_jsonl(""), ([], []))

        # Corrupt JSONL → ValueError (never silently empty)
        with self.assertRaises(ValueError):
            parse_nuclei_jsonl("{not valid json")

    def test_testssl_json_parser_and_errors(self) -> None:
        findings = parse_testssl_json(SAMPLE_TESTSSL_JSON)
        # OK entry must be dropped → 3 findings remain
        self.assertEqual(len(findings), 3)
        by_id = {f.finding_id: f for f in findings}
        self.assertNotIn("TLS1_3", by_id)
        self.assertEqual(by_id["heartbleed"].severity, "Critical")
        self.assertEqual(by_id["heartbleed"].cve_ids, ["CVE-2014-0160"])
        self.assertEqual(by_id["TLS1"].severity, "Low")
        self.assertEqual(by_id["cert_expiration"].severity, "Informational")

        # Empty or invalid JSON raises ValueError
        with self.assertRaises(ValueError):
            parse_testssl_json("")
        with self.assertRaises(ValueError):
            parse_testssl_json("{broken")

    def test_nikto_json_parser_and_no_fabricated_severity(self) -> None:
        findings = parse_nikto_json(SAMPLE_NIKTO_JSON)
        self.assertEqual(len(findings), 2)
        for f in findings:
            self.assertEqual(f.source_tool, "Nikto")
            self.assertEqual(f.severity, "Informational")
            self.assertEqual(f.cve_ids, [])
            self.assertIn(NIKTO_SEVERITY_NOTE, f.evidence)
        self.assertEqual(findings[0].osvdb_id, "3092")
        self.assertEqual(findings[1].osvdb_id, "")

        # Valid empty vulns list → []
        self.assertEqual(parse_nikto_json('{"host": "192.168.1.10", "vulnerabilities": []}'), [])

        # Corrupt JSON → ValueError
        with self.assertRaises(ValueError):
            parse_nikto_json("<html>not json</html>")

    def test_zap_alerts_parser_and_scanner_flow(self) -> None:
        findings = parse_zap_alerts(SAMPLE_ZAP_ALERTS)
        self.assertEqual(len(findings), 3)
        self.assertEqual(findings[0].severity, "High")
        self.assertEqual(findings[0].cwe_id, "79")
        self.assertEqual(findings[0].cve_ids, [])
        self.assertEqual(len(findings[0].reference_urls), 2)
        self.assertEqual(findings[1].severity, "Low")
        self.assertEqual(findings[2].severity, "Informational")
        self.assertEqual(findings[2].cwe_id, "")

        # No Critical synthesized even if unexpected risk appears
        unexpected = parse_zap_alerts([{"pluginId": "1", "alert": "Odd", "risk": "Unknown"}])
        self.assertEqual(unexpected[0].severity, "Informational")

        # Full mocked spider -> ascan -> alerts flow
        fake_client = _FakeZapClient(alerts=SAMPLE_ZAP_ALERTS)
        scanner = ZapScanner()
        res = scanner.scan_host(
            ip_addr="192.168.1.10",
            stop_event=threading.Event(),
            on_progress=lambda *_: None,
            on_log=lambda *_: None,
            poll_interval_sec=0.0,
            client_factory=lambda *_: fake_client,
        )
        self.assertEqual(len(res), 3)
        self.assertGreaterEqual(fake_client.spider.calls, 2)
        self.assertGreaterEqual(fake_client.ascan.calls, 2)

        # Unreachable daemon raises ConnectionError explicitly
        with self.assertRaises(ConnectionError) as ctx:
            scanner.scan_host(
                ip_addr="192.168.1.10",
                stop_event=threading.Event(),
                on_progress=lambda *_: None,
                on_log=lambda *_: None,
                zap_url="http://127.0.0.1:8080",
                client_factory=lambda *_: _FakeZapClient(fail_connect=True),
            )
        self.assertIn("ZAP not running at http://127.0.0.1:8080", str(ctx.exception))

    def test_whatweb_json_parser_and_errors(self) -> None:
        techs = parse_whatweb_json(SAMPLE_WHATWEB_JSON)
        self.assertEqual(len(techs), 3)
        by_name = {t.plugin_name: t for t in techs}
        self.assertEqual(by_name["Apache"].version, "2.4.57")
        self.assertEqual(by_name["OpenSSL"].version, "3.0.8")
        self.assertEqual(by_name["HTML5"].version, "")

        # JSONL fallback
        jsonl = "\n".join(json.loads(SAMPLE_WHATWEB_JSON)[0:1] and [json.dumps(json.loads(SAMPLE_WHATWEB_JSON)[0])])
        self.assertEqual(len(parse_whatweb_json(jsonl)), 3)

        # Empty valid output
        self.assertEqual(parse_whatweb_json("[]"), [])

        # Corrupt JSON raises ValueError
        with self.assertRaises(ValueError):
            parse_whatweb_json("not-json-at-all")

    def test_arp_scanner_responses_and_validation(self) -> None:
        fake_pkt = types.SimpleNamespace(psrc="192.168.1.42", hwsrc="b8:27:eb:11:22:33")
        hosts = parse_arp_responses([(None, fake_pkt)])
        self.assertIn("192.168.1.42", hosts)
        h = hosts["192.168.1.42"]
        self.assertEqual(h.mac_address, "B8:27:EB:11:22:33")
        self.assertIn("Raspberry", h.vendor)
        self.assertEqual(h.discovery_method, "ARP Sweep")

        scanner = ArpScanner()
        with self.assertRaises(ValueError):
            scanner.discover_hosts(
                cidr="192.168.1.0/24; id",
                interface="eth0",
                stop_event=threading.Event(),
                on_progress=lambda *_: None,
                on_log=lambda *_: None,
            )

        with self.assertRaises(ValueError):
            scanner.discover_hosts(
                cidr="fe80::/120",
                interface="eth0",
                stop_event=threading.Event(),
                on_progress=lambda *_: None,
                on_log=lambda *_: None,
            )

        res = scanner.discover_hosts(
            cidr="192.168.1.0/24",
            interface="eth0",
            stop_event=threading.Event(),
            on_progress=lambda *_: None,
            on_log=lambda *_: None,
            srp_func=lambda _pkt, **_kw: ([(None, fake_pkt)], []),
        )
        self.assertIn("192.168.1.42", res)

    def test_worker_four_distinct_outcomes(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtWidgets import QApplication

        _app = QApplication.instance() or QApplication([])

        cases = [
            (NucleiScanWorker, FileNotFoundError("nuclei missing"), ScanOutcomeStatus.MISSING, "not installed"),
            (NiktoScanWorker, ValueError("bad json"), ScanOutcomeStatus.PARSE_ERROR, "could not be parsed"),
            (TestSSLScanWorker, RuntimeError("exit code 2"), ScanOutcomeStatus.FAILED, "Scan failed"),
            (WhatWebScanWorker, TimeoutError("timeout"), ScanOutcomeStatus.FAILED, "Scan failed"),
            (ZapScanWorker, ConnectionError("ZAP not running at http://127.0.0.1:8080"), ScanOutcomeStatus.FAILED, "ZAP not running"),
        ]
        for worker_cls, exc, expected_status, expected_substr in cases:
            worker = worker_cls("192.168.1.10")
            captured = []
            worker.tool_finished_signal.connect(lambda ip, res, cap=captured: cap.append((ip, res)))
            with patch.object(worker.scanner, "scan_host", side_effect=exc):
                worker.run()
            self.assertEqual(len(captured), 1)
            ip, result = captured[0]
            self.assertEqual(ip, "192.168.1.10")
            self.assertEqual(result.status, expected_status)
            self.assertIn(expected_substr, result.message)

        # Genuine empty result → OK with 0 findings
        worker_ok = NucleiScanWorker("192.168.1.10")
        captured_ok = []
        worker_ok.tool_finished_signal.connect(lambda ip, res: captured_ok.append((ip, res)))
        with patch.object(worker_ok.scanner, "scan_host", return_value=[]):
            worker_ok.run()
        self.assertEqual(captured_ok[0][1].status, ScanOutcomeStatus.OK)
        self.assertEqual(captured_ok[0][1].message, "0 findings")

    def test_serialization_and_report_exporter_include_findings_and_techs(self) -> None:
        host = HostRecord(
            ip_address="192.168.1.10",
            cves=[CVEEntry(cve_id="CVE-2023-38408", cpe_matched="cpe:/a:openbsd:openssh:8.9p1", severity="CRITICAL", cvss_score=9.8)],
            findings=[
                SecurityFinding(
                    source_tool="Nuclei",
                    finding_id="CVE-2023-12345",
                    title="Example Critical",
                    severity="Critical",
                    cve_ids=["CVE-2023-12345"],
                    evidence="Matched at http://192.168.1.10",
                    reference_urls=["https://example.com/advisory"],
                    raw={"template-id": "CVE-2023-12345"},
                ),
                SecurityFinding(
                    source_tool="Nikto",
                    finding_id="999100",
                    title="/admin/: interesting",
                    severity="Informational",
                    evidence="/admin/: interesting | Nikto does not rate severity",
                    osvdb_id="3092",
                ),
            ],
            tech_fingerprints=[TechFingerprint(plugin_name="Apache", version="2.4.57", raw={"version": ["2.4.57"]})],
            tool_statuses={"Nikto": {"status": "ok", "message": "1 findings", "count": 1}},
        )
        session = ScanSession(mode="ARP Sweep", interface="eth0", target="192.168.1.0/24", hosts={"192.168.1.10": host})

        # Round-trip serialization
        restored = ScanSession.from_dict(session.to_dict())
        rh = restored.hosts["192.168.1.10"]
        self.assertEqual(len(rh.cves), 1)
        self.assertEqual(len(rh.findings), 2)
        self.assertEqual(rh.findings[1].osvdb_id, "3092")
        self.assertEqual(rh.tech_fingerprints[0].plugin_name, "Apache")
        self.assertEqual(rh.tool_statuses["Nikto"]["status"], "ok")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            csv_path = ReportExporter.export_csv(session, tmp_dir / "out.csv")
            json_path = ReportExporter.export_json(session, tmp_dir / "out.json")
            html_path = ReportExporter.export_html(session, tmp_dir / "out.html")

            with csv_path.open("r", encoding="utf-8") as fh:
                rows = list(csv.DictReader(fh))
                self.assertEqual(rows[0]["finding_count"], "2")
                self.assertIn("Nuclei", rows[0]["findings_summary"])
                self.assertIn("Apache 2.4.57", rows[0]["tech_fingerprints"])

            data = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(len(data["session"]["hosts"][0]["findings"]), 2)
            self.assertEqual(len(data["session"]["hosts"][0]["tech_fingerprints"]), 1)

            html_text = html_path.read_text(encoding="utf-8")
            self.assertIn("Detailed Findings", html_text)
            self.assertIn("CVE-2023-12345", html_text)
            self.assertIn("Nikto does not rate severity", html_text)
            self.assertIn("Detected Technologies (WhatWeb)", html_text)
            self.assertIn("Apache", html_text)

    def test_gui_multi_tool_display_and_zap_confirmation(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtWidgets import QApplication, QMessageBox
        from netscope.gui.main_window import MainWindow

        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as tmp:
            win = MainWindow(
                history_db_path=str(Path(tmp) / "history.db"),
                log_path=str(Path(tmp) / "netscope.log"),
            )
            # Three discovery mode radios exist
            self.assertIn("ARP Sweep", win.radio_arp.text())

            from netscope.models import PortInfo
            host = HostRecord(
                ip_address="192.168.1.10",
                ports=[PortInfo(port=80, protocol="tcp", state="open", service="http")],
                cves=[CVEEntry(cve_id="CVE-2024-0001", cpe_matched="cpe:2.3:a:test:app:1.0", severity="MEDIUM", cvss_score=5.5)],
                findings=[
                    SecurityFinding(source_tool="Nuclei", finding_id="crit-1", title="Crit Issue", severity="Critical"),
                    SecurityFinding(source_tool="Nikto", finding_id="999100", title="Nikto Note", severity="Informational"),
                ],
                tech_fingerprints=[TechFingerprint(plugin_name="nginx", version="1.24.0")],
                tool_statuses={
                    "Nikto": {"status": "missing", "message": "Nikto: not installed"},
                    "Nuclei": {"status": "ok", "message": "0 findings"},
                    "testssl.sh": {"status": "failed", "message": "Scan failed: boom"},
                    "WhatWeb": {"status": "parse_error", "message": "Scan completed but output could not be parsed"},
                },
            )
            win._current_session.hosts = {"192.168.1.10": host}
            win.table_model.set_hosts(win._current_session.hosts)
            win.detail_panel.display_host(host)

            # Merged table: 7 columns (Source, ID, Severity, Confidence, Triage, Hits, Target), sorted Critical -> MEDIUM -> Info
            dp = win.detail_panel
            self.assertEqual(dp.cve_table.columnCount(), 7)
            self.assertEqual(dp.cve_table.horizontalHeaderItem(0).text(), "Source")
            self.assertEqual(dp.cve_table.rowCount(), 3)
            self.assertEqual(dp.cve_table.item(0, 0).text(), "Nuclei")
            self.assertEqual(dp.cve_table.item(1, 0).text(), "NVD")
            self.assertEqual(dp.cve_table.item(2, 0).text(), "Nikto")
            self.assertEqual(dp.tabs.tabText(1), "Vulnerabilities (3)")

            # WhatWeb tech shown in Metadata & Notes tab
            self.assertIn("nginx", dp.notes_browser.toPlainText())
            self.assertIn("1.24.0", dp.notes_browser.toPlainText())

            # All 4 status pills rendered with distinct text
            self.assertIn("not installed", dp.tool_status_widgets["Nikto"].text())
            self.assertIn("0 findings", dp.tool_status_widgets["Nuclei"].text())
            self.assertIn("Scan failed", dp.tool_status_widgets["testssl.sh"].text())
            self.assertIn("could not be parsed", dp.tool_status_widgets["WhatWeb"].text())

            # ZAP confirmation dialog blocks emission when user clicks No;
            # patch _run_zap_scan so clicking Yes verifies emission without spawning a background thread.
            emitted = []
            dp.run_zap_requested.disconnect(win._run_zap_scan)
            dp.run_zap_requested.connect(lambda ip: emitted.append(ip))
            with patch.object(QMessageBox, "warning", return_value=QMessageBox.StandardButton.No):
                dp._on_run_zap_clicked()
            self.assertEqual(emitted, [])

            with patch.object(QMessageBox, "warning", return_value=QMessageBox.StandardButton.Yes):
                dp._on_run_zap_clicked()
            self.assertEqual(emitted, ["192.168.1.10"])

            # Verify UX fixes: empty state, collapsible detail panel, 500px hosts min width,
            # interactive scrollable headers, and TopologyDialog close controls / Escape shortcut.
            dp.display_host(None)
            self.assertEqual(dp.content_stack.currentIndex(), 0)
            self.assertGreaterEqual(win.hosts_panel.minimumWidth(), 500)
            from PyQt6.QtWidgets import QHeaderView
            self.assertEqual(
                win.device_table.horizontalHeader().sectionResizeMode(0),
                QHeaderView.ResizeMode.Interactive,
            )
            self.assertTrue(win.device_table.horizontalHeader().stretchLastSection())

            dp.close_btn.click()
            self.assertTrue(dp.isHidden())
            self.assertFalse(win.toggle_detail_btn.isChecked())
            win.toggle_detail_btn.setChecked(True)
            self.assertFalse(dp.isHidden())

            from PyQt6.QtCore import Qt
            from netscope.gui.topology_dialog import CompareSessionsDialog, TopologyDialog
            topo = TopologyDialog(win._current_session, win)
            self.assertTrue(bool(topo.windowFlags() & Qt.WindowType.WindowCloseButtonHint))
            self.assertFalse(topo.isModal())
            self.assertIsNotNone(topo._esc_shortcut)
            topo.close()
            cmp_dlg = CompareSessionsDialog([win._current_session, ScanSession(mode="Active")], win)
            self.assertTrue(bool(cmp_dlg.windowFlags() & Qt.WindowType.WindowCloseButtonHint))
            cmp_dlg.close()

            # Verify _on_tool_scan_finished preserves host.cves and updates per-tool findings
            win._on_tool_scan_finished(
                "192.168.1.10",
                ToolRunResult(
                    tool_name="Nuclei",
                    status=ScanOutcomeStatus.OK,
                    findings=[SecurityFinding(source_tool="Nuclei", finding_id="new-1", title="New", severity="High")],
                    message="1 findings",
                ),
            )
            self.assertEqual(len(host.cves), 1)
            nuclei_ids = [f.finding_id for f in host.findings if f.source_tool == "Nuclei"]
            self.assertEqual(nuclei_ids, ["new-1"])
            # Nikto finding preserved
            self.assertTrue(any(f.source_tool == "Nikto" for f in host.findings))

            win.close()
            app.processEvents()

    def test_local_bin_discovery_and_zap_daemon_manager(self) -> None:
        from netscope.services.zap_scanner import ZapDaemonManager
        from netscope.utils import tool_checks

        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = Path(tmp) / "testssl"
            fake_bin.write_text("#!/bin/sh\necho testssl 3.2\n", encoding="utf-8")
            fake_bin.chmod(0o755)
            with patch.object(tool_checks, "LOCAL_BIN_DIR", Path(tmp)):
                with patch("shutil.which", return_value=None):
                    resolved = tool_checks.resolve_tool_path("testssl.sh", aliases=("testssl",))
                    self.assertEqual(resolved, str(fake_bin))

        # Test ZapDaemonManager auto-start, readiness polling, and shutdown
        mgr = ZapDaemonManager()
        ready_states = iter([False, False, True])

        class _DummyProc:
            def __init__(self):
                self.returncode = None
                self.terminated = False

            def poll(self):
                return self.returncode

            def terminate(self):
                self.terminated = True
                self.returncode = 0

            def wait(self, timeout=3):
                return 0

        dummy = _DummyProc()
        logs = []
        with patch.object(mgr, "is_daemon_ready", side_effect=lambda *a, **kw: next(ready_states)):
            with patch.object(mgr, "build_daemon_command", return_value=["/usr/bin/zap.sh", "-daemon"]):
                ok = mgr.ensure_running(
                    "http://127.0.0.1:8080",
                    threading.Event(),
                    on_log=logs.append,
                    wait_timeout_sec=5,
                    poll_interval_sec=0.0,
                    popen_func=lambda *a, **kw: dummy,
                )
        self.assertTrue(ok)
        self.assertTrue(any("auto-starting" in m for m in logs))
        mgr.shutdown()
        self.assertTrue(dummy.terminated)

    def test_vuln_filters_popout_and_panel_maximize_restore(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtCore import Qt
        from PyQt6.QtWidgets import QApplication
        from netscope.gui.device_detail import FindingDetailDialog
        from netscope.gui.main_window import MainWindow

        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as tmp:
            win = MainWindow(
                history_db_path=str(Path(tmp) / "history.db"),
                log_path=str(Path(tmp) / "netscope.log"),
            )
            win.show()
            app.processEvents()

            # Explicit window hints on MainWindow
            flags = win.windowFlags()
            self.assertTrue(bool(flags & Qt.WindowType.WindowMinimizeButtonHint))
            self.assertTrue(bool(flags & Qt.WindowType.WindowMaximizeButtonHint))
            self.assertTrue(bool(flags & Qt.WindowType.WindowCloseButtonHint))

            # Populate 145+ findings (e.g., 145 testssl.sh + 1 Nuclei Critical)
            findings = [
                SecurityFinding(
                    source_tool="testssl.sh",
                    finding_id=f"tls-item-{i}",
                    title=f"Cipher suite check {i}",
                    severity="Medium" if i % 2 == 0 else "Informational",
                    evidence=f"TLS evidence line {i}",
                )
                for i in range(145)
            ]
            findings.append(
                SecurityFinding(
                    source_tool="Nuclei",
                    finding_id="nuclei-crit-1",
                    title="Critical Exposure",
                    severity="Critical",
                    evidence="Matched /admin",
                )
            )
            host = HostRecord(ip_address="192.168.1.10", findings=findings)
            win._current_session.hosts = {"192.168.1.10": host}
            win.table_model.set_hosts(win._current_session.hosts)
            win.detail_panel.display_host(host)
            win._update_stats_strip()

            dp = win.detail_panel
            self.assertEqual(dp.vuln_count_lbl.text(), "Showing 146 of 146")
            self.assertIn("Unique: 146 (146 hits)", win.stat_findings.text())
            self.assertIn("C:1", win.stat_findings.text())

            # Filter by severity = Critical
            dp.vuln_sev_filter.setCurrentText("Critical")
            self.assertEqual(dp.vuln_count_lbl.text(), "Showing 1 of 146")
            dp.vuln_sev_filter.setCurrentText("All")

            # Filter by source = testssl.sh + search text
            dp.vuln_source_filter.setCurrentText("testssl.sh")
            dp.vuln_search_input.setText("check 100")
            self.assertEqual(dp.vuln_count_lbl.text(), "Showing 1 of 146")

            # Reset filters & test collapsible Host Info & Scanners
            dp.vuln_source_filter.setCurrentText("All")
            dp.vuln_search_input.setText("")
            dp.info_toggle_btn.setChecked(False)
            self.assertTrue(dp.info_section.isHidden())
            self.assertIn("▸", dp.info_toggle_btn.text())
            dp.info_toggle_btn.setChecked(True)
            self.assertFalse(dp.info_section.isHidden())

            # Test FindingDetailDialog pop-out + Copy Details
            dlg = FindingDetailDialog("Nuclei", findings[-1], win)
            dlg._copy_details()
            self.assertIn("Copied", dlg.copy_status_lbl.text())
            dlg.close()

            # Test Device Inspection Maximize / Restore + non-zero table dimensions
            dp.maximize_btn.click()
            app.processEvents()
            self.assertTrue(win._detail_maximized)
            self.assertTrue(win.sidebar.isHidden())
            self.assertTrue(win.hosts_panel.isHidden())
            self.assertTrue(win.console_drawer.isHidden())
            self.assertEqual(dp.maximize_btn.text(), "❐")

            win._on_escape_pressed()
            app.processEvents()
            self.assertFalse(win._detail_maximized)
            self.assertFalse(win.sidebar.isHidden())
            self.assertFalse(win.hosts_panel.isHidden())
            self.assertFalse(win.console_drawer.isHidden())
            self.assertGreaterEqual(win.hosts_panel.width(), 500)
            self.assertGreater(dp.cve_table.height(), 0)

            # Test Console Log minimize / restore
            win.minimize_log_btn.click()
            app.processEvents()
            self.assertTrue(win.console_text.isHidden())
            self.assertFalse(win.console_drawer.isHidden())
            win.minimize_log_btn.click()
            app.processEvents()
            self.assertFalse(win.console_text.isHidden())

            # Test Sidebar collapse / expand
            win.sidebar_toggle_btn.click()
            self.assertTrue(win.sidebar.isHidden())
            win.sidebar_toggle_btn.click()
            self.assertFalse(win.sidebar.isHidden())

            # Sidebar buttons must have comfortable non-clipped minimum sizes
            self.assertGreaterEqual(win.sidebar.minimumWidth(), 280)
            self.assertGreaterEqual(win.start_btn.minimumHeight(), 34)
            self.assertGreaterEqual(win.compare_btn.minimumHeight(), 26)

            win.close()
            app.processEvents()

    def test_zap_non_numeric_scan_id_and_ansi_strip(self) -> None:
        from netscope.engines.subprocess_runner import strip_ansi

        # ANSI escape stripping
        self.assertEqual(strip_ansi("\x1b[1;31mVULNERABLE\x1b[0m"), "VULNERABLE")

        # Non-numeric ZAP spider/ascan status must raise a friendly ConnectionError, never ValueError
        bad_spider = _FakeZapClient(alerts=[])
        bad_spider.spider.scan = lambda _target: "url_not_found"
        scanner = ZapScanner()
        with self.assertRaises(ConnectionError) as ctx1:
            scanner.scan_host(
                ip_addr="192.168.1.10",
                stop_event=threading.Event(),
                on_progress=lambda *_: None,
                on_log=lambda *_: None,
                poll_interval_sec=0.0,
                client_factory=lambda *_: bad_spider,
            )
        self.assertIn("No HTTP/HTTPS service reachable", str(ctx1.exception))

        bad_ascan_status = _FakeZapClient(alerts=[])
        bad_ascan_status.ascan.status = lambda _id: "does_not_exist"
        with self.assertRaises(ConnectionError) as ctx2:
            scanner.scan_host(
                ip_addr="192.168.1.10",
                stop_event=threading.Event(),
                on_progress=lambda *_: None,
                on_log=lambda *_: None,
                poll_interval_sec=0.0,
                client_factory=lambda *_: bad_ascan_status,
            )
        self.assertIn("No HTTP/HTTPS service reachable", str(ctx2.exception))

    def test_whatweb_error_capture_and_smart_port_guard(self) -> None:
        from netscope.engines.whatweb_scanner import WhatWebScanner

        logs = []
        with patch("netscope.engines.whatweb_scanner.check_tool_installed", return_value=(True, "ok")):
            with patch("netscope.engines.whatweb_scanner.resolve_tool_path", return_value="/usr/bin/whatweb"):
                with patch(
                    "netscope.engines.whatweb_scanner.run_tool_subprocess",
                    return_value=(1, "Missing gem addressable", ""),
                ):
                    with self.assertRaises(RuntimeError) as ctx:
                        WhatWebScanner().scan_host(
                            "192.168.1.10",
                            threading.Event(),
                            lambda *_: None,
                            logs.append,
                        )
        self.assertIn("Missing gem addressable", str(ctx.exception))
        self.assertTrue(any("Missing gem addressable" in m for m in logs))

        # Smart port guard blocks testssl/nikto when host has 0 open ports and user clicks No
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtWidgets import QApplication, QMessageBox
        from netscope.gui.device_detail import DeviceDetailPanel

        _app = QApplication.instance() or QApplication([])
        panel = DeviceDetailPanel()
        panel.display_host(HostRecord(ip_address="192.168.1.50"))
        emitted = []
        panel.run_nikto_requested.connect(emitted.append)
        panel.run_testssl_requested.connect(lambda ip, p: emitted.append((ip, p)))
        with patch.object(QMessageBox, "warning", return_value=QMessageBox.StandardButton.No):
            panel._on_run_nikto_clicked()
            panel._on_run_testssl_clicked()
        self.assertEqual(emitted, [])


if __name__ == "__main__":
    unittest.main()
