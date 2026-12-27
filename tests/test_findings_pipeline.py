"""Unit tests for the unified findings pipeline (deduplication, counting, risk, triage DB, reports, diff, 6-view UI)."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from netscope.core.findings import (
    build_network_findings,
    compute_accurate_metrics,
    compute_host_risk,
    deduplicate_host_findings,
)
from netscope.models import CVEEntry, HostRecord, PortInfo, ScanSession, SecurityFinding
from netscope.services.db_store import NetScopeDB
from netscope.services.diff_engine import diff_scans
from netscope.services.report_exporter import ReportExporter


def _make_duplicate_zap_host(ip: str = "192.168.1.200", count: int = 12) -> HostRecord:
    findings = [
        SecurityFinding(
            source_tool="ZAP",
            finding_id="10020",
            title="Missing Anti-clickjacking Header",
            severity="Medium",
            cwe_id="1021",
            evidence=f"URL: http://{ip}/static/img_{i}.png",
            raw={
                "pluginId": "10020",
                "alert": "Missing Anti-clickjacking Header",
                "url": f"http://{ip}/static/img_{i}.png",
                "method": "GET",
                "responseHeader": "HTTP/1.1 200 OK\nContent-Type: image/png\n",
            },
        )
        for i in range(count)
    ]
    findings.append(
        SecurityFinding(
            source_tool="testssl.sh",
            finding_id="TLS1_2_info",
            title="TLS 1.2 offered",
            severity="Informational",
            evidence="TLS 1.2 supported",
            raw={"id": "TLS1_2_info", "port": "443"},
        )
    )
    findings.append(
        SecurityFinding(
            source_tool="Nuclei",
            finding_id="CVE-2023-99999",
            title="Critical Admin Exposure",
            severity="Critical",
            cve_ids=["CVE-2023-99999"],
            evidence="Matched at http://192.168.1.200/admin",
            raw={"template-id": "CVE-2023-99999", "matched-at": f"http://{ip}/admin"},
        )
    )
    return HostRecord(
        ip_address=ip,
        hostname="router.local",
        ports=[PortInfo(port=80, protocol="tcp", state="open", service="http")],
        cves=[
            CVEEntry(
                cve_id="CVE-2021-41773",
                cpe_matched="cpe:/a:apache:http_server:2.4.49",
                severity="HIGH",
                cvss_score=7.5,
                description="Path traversal.",
            )
        ],
        findings=findings,
    )


class TestFindingsPipeline(unittest.TestCase):
    def test_deduplication_12_duplicates_to_1_unique_finding(self) -> None:
        host = _make_duplicate_zap_host(count=12)
        unique = deduplicate_host_findings(host)
        zap_items = [u for u in unique if u.rule_id == "10020"]
        self.assertEqual(len(zap_items), 1)
        self.assertEqual(zap_items[0].occurrence_count, 12)
        self.assertEqual(len(zap_items[0].instances), 12)
        self.assertEqual(zap_items[0].category, "Security Headers")
        self.assertIn("X-Frame-Options", zap_items[0].remediation)
        self.assertIn("RESPONSE", zap_items[0].instances[0].raw_snippet)

    def test_accurate_counting_and_false_positive_exclusion_from_risk(self) -> None:
        host = _make_duplicate_zap_host(count=12)
        session = ScanSession(mode="Active", target="192.168.1.0/24", hosts={host.ip_address: host})

        m_before = compute_accurate_metrics(session)
        self.assertEqual(m_before["alert_instances"], 15)  # 12 ZAP + 1 testssl + 1 Nuclei + 1 NVD
        self.assertEqual(m_before["unique_findings"], 4)
        self.assertEqual(m_before["informational"], 1)
        self.assertEqual(m_before["false_positives"], 0)
        self.assertEqual(m_before["cve_matches"], 2)  # Nuclei CVE + NVD CVE

        # Dismiss the Critical Nuclei finding as False Positive & confirm ZAP finding
        crit_fp = next(f.fingerprint for f in m_before["findings"] if f.rule_id == "CVE-2023-99999")
        zap_fp = next(f.fingerprint for f in m_before["findings"] if f.rule_id == "10020")
        triage = {
            crit_fp: {"triage_status": "False Positive", "analyst_note": "Not reachable from LAN"},
            zap_fp: {"triage_status": "Confirmed", "analyst_note": "Verified with curl -I"},
        }
        m_after = compute_accurate_metrics(session, triage_map=triage)
        self.assertEqual(m_after["false_positives"], 1)
        self.assertEqual(m_after["confirmed"], 1)
        self.assertEqual(m_after["cve_matches"], 1)  # False positive CVE excluded
        self.assertLess(
            m_after["host_risks"][host.ip_address]["risk_score"],
            m_before["host_risks"][host.ip_address]["risk_score"],
        )

    def test_risk_score_separates_severity_and_confidence(self) -> None:
        host = _make_duplicate_zap_host(count=1)
        unique = deduplicate_host_findings(host)
        nvd_f = next(f for f in unique if f.source == "NVD")
        self.assertEqual(nvd_f.confidence, "Tentative")
        self.assertIn("unverified", nvd_f.match_basis.lower())
        r = compute_host_risk(unique)
        self.assertGreater(r["risk_score"], 0)
        self.assertEqual(r["risk_score"] + r["security_score"], 100)
        self.assertIn(r["grade"], ("A", "B", "C", "D", "F"))
        self.assertIn("SeverityWeight", r["formula"])

    def test_sqlite_triage_persistence_across_rescans_and_cve_cache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = NetScopeDB(Path(tmp) / "history.db")
            h1 = _make_duplicate_zap_host(count=3)
            s1 = ScanSession(session_id="scan1", mode="Active", hosts={h1.ip_address: h1})
            db.save_session(s1)

            f_list = build_network_findings(s1)
            zap_fp = next(f.fingerprint for f in f_list if f.rule_id == "10020")
            db.save_triage(zap_fp, "False Positive", "Mitigated at reverse proxy")

            # Simulated rescan producing the same alert
            h2 = _make_duplicate_zap_host(count=3)
            s2 = ScanSession(session_id="scan2", mode="Active", hosts={h2.ip_address: h2})
            db.save_session(s2)

            reloaded_triage = db.load_all_triage()
            rescan_findings = build_network_findings(s2, triage_map=reloaded_triage)
            zap_after = next(f for f in rescan_findings if f.rule_id == "10020")
            self.assertEqual(zap_after.triage_status, "False Positive")
            self.assertEqual(zap_after.analyst_note, "Mitigated at reverse proxy")

            # CVE cache round-trip
            sample_cves = [CVEEntry(cve_id="CVE-2024-1111", cpe_matched="cpe:2.3:a:x:y:1.0", severity="HIGH", cvss_score=8.1)]
            db.put_cached_cves("cpe:2.3:a:x:y:1.0", sample_cves)
            cached = db.get_cached_cves("cpe:2.3:a:x:y:1.0")
            self.assertIsNotNone(cached)
            assert cached is not None
            self.assertEqual(cached[0].cve_id, "CVE-2024-1111")

    def test_scan_diff_engine_new_resolved_changed_persisting(self) -> None:
        h_old = HostRecord(
            ip_address="192.168.1.10",
            findings=[
                SecurityFinding(source_tool="Nuclei", finding_id="old-only", title="Old Issue", severity="High"),
                SecurityFinding(source_tool="Nikto", finding_id="keep-same", title="Same", severity="Informational"),
                SecurityFinding(source_tool="testssl.sh", finding_id="sev-chg", title="Cipher", severity="Low"),
            ],
        )
        h_new = HostRecord(
            ip_address="192.168.1.10",
            findings=[
                SecurityFinding(source_tool="Nuclei", finding_id="new-only", title="New Issue", severity="Critical"),
                SecurityFinding(source_tool="Nikto", finding_id="keep-same", title="Same", severity="Informational"),
                SecurityFinding(source_tool="testssl.sh", finding_id="sev-chg", title="Cipher", severity="High"),
            ],
        )
        s_old = ScanSession(session_id="s1", hosts={"192.168.1.10": h_old})
        s_new = ScanSession(session_id="s2", hosts={"192.168.1.10": h_new})
        diff = diff_scans(s_old, s_new)
        self.assertEqual([f.rule_id for f in diff["new_findings"]], ["new-only"])
        self.assertEqual([f.rule_id for f in diff["resolved_findings"]], ["old-only"])
        self.assertEqual([f.rule_id for f in diff["persisting_findings"]], ["keep-same"])
        self.assertEqual(len(diff["changed_findings"]), 1)
        self.assertIn("Low → High", diff["changed_findings"][0]["changes"][0])

    def test_html_svg_and_qt_pdf_export_and_6view_gui(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtWidgets import QApplication
        from netscope.gui.main_window import MainWindow

        app = QApplication.instance() or QApplication([])
        host = _make_duplicate_zap_host(count=4)
        session = ScanSession(mode="Active", target="192.168.1.0/24", hosts={host.ip_address: host})

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            html_out = ReportExporter.export_html(session, tmp_dir / "report.html", include_evidence=True)
            html_txt = html_out.read_text(encoding="utf-8")
            self.assertIn("<svg", html_txt)
            self.assertIn("Alert Instances", html_txt)
            self.assertIn("Unique Findings", html_txt)
            self.assertIn("1. What did we discover?", html_txt)

            pdf_out = ReportExporter.export_pdf(session, tmp_dir / "report.pdf", scope="Executive Summary")
            self.assertTrue(pdf_out.exists())
            self.assertGreater(pdf_out.stat().st_size, 500)
            self.assertTrue(pdf_out.read_bytes().startswith(b"%PDF-"))

            win = MainWindow(
                history_db_path=str(tmp_dir / "h.db"),
                log_path=str(tmp_dir / "n.log"),
            )
            win._current_session = session
            win._history = [session]
            win.table_model.set_hosts(session.hosts)
            win.detail_panel.display_host(host)
            win._update_stats_strip()

            # Switch cleanly through all 6 views
            for idx in range(6):
                win._switch_view(idx)
                app.processEvents()
                self.assertEqual(win.view_stack.currentIndex(), idx)

            win.close()
            app.processEvents()


if __name__ == "__main__":
    unittest.main()
