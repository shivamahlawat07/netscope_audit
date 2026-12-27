"""Unit tests for NetScope Audit core engines, models, NVD parser, OUI lookup, and report exporter."""

import csv
import json
import tempfile
import unittest
from pathlib import Path

from netscope.engines.active_scanner import ActiveScanner, validate_cidr, validate_ip
from netscope.models import CVEEntry, HostRecord, OSInfo, PortInfo, ScanSession
from netscope.services.nvd_client import NVDClient, cpe22_to_cpe23
from netscope.services.report_exporter import ReportExporter
from netscope.utils.oui_lookup import oui_service


SAMPLE_DISCOVERY_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap">
  <host starttime="1700000000" endtime="1700000001">
    <status state="up" reason="arp-response"/>
    <address addr="192.168.1.10" addrtype="ipv4"/>
    <address addr="B8:27:EB:11:22:33" addrtype="mac" vendor="Raspberry Pi Foundation"/>
    <hostnames><hostname name="pi-sensor.local" type="PTR"/></hostnames>
    <times srtt="1420" rttvar="500" to="100000"/>
  </host>
</nmaprun>
"""

SAMPLE_AUDIT_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap">
  <host starttime="1700000000" endtime="1700000010">
    <status state="up" reason="syn-ack"/>
    <address addr="192.168.1.10" addrtype="ipv4"/>
    <address addr="B8:27:EB:11:22:33" addrtype="mac"/>
    <hostnames><hostname name="pi-sensor.local" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="8.9p1" extrainfo="Ubuntu Linux" method="probed" conf="10">
          <cpe>cpe:/a:openbsd:openssh:8.9p1</cpe>
        </service>
      </port>
      <port protocol="udp" portid="5353">
        <state state="open" reason="udp-response"/>
        <service name="mdns" product="Avahi" version="0.8"/>
      </port>
    </ports>
    <os>
      <osmatch name="Linux 5.15" accuracy="96" line="123">
        <osclass type="general purpose" vendor="Linux" osfamily="Linux" osgen="5.X" accuracy="96">
          <cpe>cpe:/o:linux:linux_kernel:5.15</cpe>
        </osclass>
      </osmatch>
    </os>
    <times srtt="2350" rttvar="400" to="100000"/>
  </host>
</nmaprun>
"""


class TestNetScopeCore(unittest.TestCase):
    def test_cidr_and_ip_validation(self) -> None:
        self.assertEqual(validate_cidr("192.168.1.15/24"), "192.168.1.0/24")
        self.assertEqual(validate_ip("10.0.0.5"), "10.0.0.5")
        with self.assertRaises(ValueError):
            validate_cidr("192.168.1.0/24; rm -rf /")
        with self.assertRaises(ValueError):
            validate_cidr("10.0.0.0/8")

    def test_oui_lookup_fallback(self) -> None:
        self.assertEqual(oui_service.normalize_mac("b8-27-eb-aa-bb-cc"), "B8:27:EB:AA:BB:CC")
        vendor = oui_service.lookup("B8:27:EB:11:22:33")
        self.assertIn("Raspberry", vendor)

    def test_nmap_discovery_and_audit_xml_parsing(self) -> None:
        hosts = ActiveScanner.parse_discovery_xml(SAMPLE_DISCOVERY_XML)
        self.assertIn("192.168.1.10", hosts)
        h = hosts["192.168.1.10"]
        self.assertEqual(h.mac_address, "B8:27:EB:11:22:33")
        self.assertEqual(h.hostname, "pi-sensor.local")
        self.assertAlmostEqual(h.latency_ms or 0.0, 1.42, places=2)

        audit = ActiveScanner.parse_host_audit_xml(SAMPLE_AUDIT_XML, "192.168.1.10", "standard")
        self.assertEqual(len(audit["ports"]), 2)
        self.assertEqual(audit["ports"][0].cpe, "cpe:/a:openbsd:openssh:8.9p1")
        self.assertEqual(audit["os_matches"][0].name, "Linux 5.15")
        self.assertEqual(audit["os_matches"][0].accuracy, 96)
        self.assertAlmostEqual(audit["latency_ms"], 2.35, places=2)

    def test_cpe_conversion_and_nvd_parsing(self) -> None:
        cpe23 = cpe22_to_cpe23("cpe:/a:openbsd:openssh:8.9p1")
        self.assertEqual(cpe23, "cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*")

        sample_nvd_json = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2023-38408",
                        "published": "2023-07-20T00:00:00.000",
                        "descriptions": [{"lang": "en", "value": "Example OpenSSH vulnerability."}],
                        "metrics": {
                            "cvssMetricV31": [
                                {
                                    "cvssData": {
                                        "baseScore": 9.8,
                                        "baseSeverity": "CRITICAL",
                                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                    }
                                }
                            ]
                        },
                        "references": [
                            {"url": "https://example.com/advisory", "tags": ["Vendor Advisory"]},
                            {"url": "https://example.com/patch", "tags": ["Patch"]},
                        ],
                    }
                }
            ]
        }
        entries = NVDClient.parse_nvd_response(sample_nvd_json, "cpe:/a:openbsd:openssh:8.9p1")
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].cve_id, "CVE-2023-38408")
        self.assertEqual(entries[0].severity, "CRITICAL")
        self.assertEqual(entries[0].cvss_score, 9.8)
        self.assertEqual(len(entries[0].remediation_urls), 2)

    def test_report_exporter_csv_json_html(self) -> None:
        host = HostRecord(
            ip_address="192.168.1.10",
            mac_address="B8:27:EB:11:22:33",
            vendor="Raspberry Pi Foundation",
            hostname="pi-sensor.local",
            discovery_method="Active",
            latency_ms=1.5,
            ports=[PortInfo(port=22, protocol="tcp", service="ssh", product="OpenSSH", version="8.9p1", cpe="cpe:/a:openbsd:openssh:8.9p1")],
            os_matches=[OSInfo(name="Linux 5.15", accuracy=96, cpe="cpe:/o:linux:linux_kernel:5.15")],
            cves=[CVEEntry(cve_id="CVE-2023-38408", cpe_matched="cpe:/a:openbsd:openssh:8.9p1", severity="CRITICAL", cvss_score=9.8, description="Test CVE")],
        )
        session = ScanSession(mode="Active", interface="eth0", target="192.168.1.0/24", hosts={"192.168.1.10": host})

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            csv_path = ReportExporter.export_csv(session, tmp_dir / "out.csv")
            json_path = ReportExporter.export_json(session, tmp_dir / "out.json")
            html_path = ReportExporter.export_html(session, tmp_dir / "out.html")

            with csv_path.open("r", encoding="utf-8") as fh:
                rows = list(csv.DictReader(fh))
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]["ip_address"], "192.168.1.10")

            data = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(data["session"]["host_count"], 1)

            html_text = html_path.read_text(encoding="utf-8")
            self.assertIn("CVE-2023-38408", html_text)
            self.assertIn("pi-sensor.local", html_text)

    def test_passive_packet_parsing(self) -> None:
        from scapy.all import ARP, BOOTP, DHCP, DNS, DNSQR, Ether, IP, Raw, UDP  # type: ignore
        from netscope.engines.passive_scanner import PassiveScanner

        scanner = PassiveScanner()
        layers = scanner._import_scapy()

        # ARP observation
        arp_pkt = Ether(src="00:0c:29:11:22:33") / ARP(psrc="192.168.1.50", hwsrc="00:0c:29:11:22:33")
        h1 = scanner.parse_packet_observation(arp_pkt, layers)
        self.assertIsNotNone(h1)
        assert h1 is not None
        self.assertEqual(h1.ip_address, "192.168.1.50")
        self.assertEqual(h1.vendor, "VMware, Inc.")
        self.assertIn("ARP", h1.passive_protocols)

        # mDNS observation
        mdns_pkt = (
            Ether(src="b8:27:eb:aa:bb:cc")
            / IP(src="192.168.1.60", dst="224.0.0.251")
            / UDP(sport=5353, dport=5353)
            / DNS(rd=1, qd=DNSQR(qname="printer.local."))
        )
        h2 = scanner.parse_packet_observation(mdns_pkt, layers)
        self.assertIsNotNone(h2)
        assert h2 is not None
        self.assertEqual(h2.hostname, "printer.local")
        self.assertIn("mDNS", h2.passive_protocols)

        # SSDP observation
        ssdp_pkt = (
            Ether(src="18:e8:29:01:02:03")
            / IP(src="192.168.1.70", dst="239.255.255.250")
            / UDP(sport=1900, dport=1900)
            / Raw(load=b"NOTIFY * HTTP/1.1\r\nSERVER: Linux/5.4 UPnP/1.0\r\nUSN: uuid:1234\r\n\r\n")
        )
        h3 = scanner.parse_packet_observation(ssdp_pkt, layers)
        self.assertIsNotNone(h3)
        assert h3 is not None
        self.assertIn("SSDP", h3.passive_protocols)
        self.assertTrue(any("UPnP" in n for n in h3.notes))

        # DHCP observation
        dhcp_pkt = (
            Ether(src="08:00:27:44:55:66")
            / IP(src="0.0.0.0", dst="255.255.255.255")
            / UDP(sport=68, dport=67)
            / BOOTP(chaddr=bytes.fromhex("080027445566") + b"\x00" * 10)
            / DHCP(options=[("message-type", "request"), ("requested_addr", "192.168.1.80"), ("hostname", b"ubuntu-vm"), "end"])
        )
        h4 = scanner.parse_packet_observation(dhcp_pkt, layers)
        self.assertIsNotNone(h4)
        assert h4 is not None
        self.assertEqual(h4.ip_address, "192.168.1.80")
        self.assertEqual(h4.hostname, "ubuntu-vm")
        self.assertIn("DHCP", h4.passive_protocols)

    def test_gui_offscreen_smoke(self) -> None:
        import os
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtWidgets import QApplication
        from netscope.gui.main_window import MainWindow
        from netscope.gui.topology_dialog import CompareSessionsDialog, TopologyDialog

        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as tmp:
            win = MainWindow(
                history_db_path=str(Path(tmp) / "history.db"),
                log_path=str(Path(tmp) / "netscope.log"),
            )
            host = HostRecord(
                ip_address="192.168.1.10",
                mac_address="B8:27:EB:11:22:33",
                vendor="Raspberry Pi Foundation",
                ports=[PortInfo(port=22, protocol="tcp", state="open", service="ssh")],
                cves=[CVEEntry(cve_id="CVE-2024-0001", cpe_matched="cpe:2.3:a:test:app:1.0", severity="HIGH")],
            )
            win._current_session.hosts = {"192.168.1.10": host}
            win.table_model.set_hosts(win._current_session.hosts)
            win.detail_panel.display_host(host)
            win._update_stats_strip()
            self.assertEqual(win.table_model.rowCount(), 1)
            self.assertEqual(win.table_model.columnCount(), 8)
            self.assertIn("IoT", str(win.table_model.data(win.table_model.index(0, 5))))
            self.assertIn("Open Ports: 1", win.stat_ports.text())
            self.assertIn("H:1", win.stat_cves.text())

            # Smoke test TopologyDialog and CompareSessionsDialog
            topo = TopologyDialog(win._current_session, win)
            topo.close()
            cmp_dlg = CompareSessionsDialog([win._current_session, ScanSession(mode="Active")], win)
            cmp_dlg.close()

            win.close()
            app.processEvents()

    def test_session_compute_stats(self) -> None:
        h1 = HostRecord(
            ip_address="192.168.1.10",
            status="Up",
            ports=[PortInfo(port=22, state="open"), PortInfo(port=80, state="open"), PortInfo(port=443, state="closed")],
            cves=[
                CVEEntry(cve_id="CVE-1", cpe_matched="c1", severity="CRITICAL"),
                CVEEntry(cve_id="CVE-2", cpe_matched="c1", severity="HIGH"),
            ],
        )
        h2 = HostRecord(ip_address="192.168.1.11", status="Down")
        sess = ScanSession(mode="Active", duration_sec=4.2, hosts={h1.ip_address: h1, h2.ip_address: h2})
        stats = sess.compute_stats()
        self.assertEqual(stats["total_hosts"], 2)
        self.assertEqual(stats["up_hosts"], 1)
        self.assertEqual(stats["down_hosts"], 1)
        self.assertEqual(stats["open_ports"], 2)
        self.assertEqual(stats["cve_by_severity"]["CRITICAL"], 1)
        self.assertEqual(stats["cve_by_severity"]["HIGH"], 1)
        self.assertAlmostEqual(stats["duration_sec"], 4.2)

    def test_sqlite_history_store_and_compare(self) -> None:
        from netscope.services.history_store import HistoryStore, compare_sessions

        s1 = ScanSession(
            session_id="sess1",
            timestamp="2026-12-27 10:00:00 UTC",
            target="192.168.1.0/24",
            hosts={
                "192.168.1.1": HostRecord(ip_address="192.168.1.1", ports=[PortInfo(port=80, protocol="tcp", state="open")]),
                "192.168.1.2": HostRecord(ip_address="192.168.1.2"),
            },
        )
        s2 = ScanSession(
            session_id="sess2",
            timestamp="2026-12-27 11:00:00 UTC",
            target="192.168.1.0/24",
            hosts={
                "192.168.1.1": HostRecord(
                    ip_address="192.168.1.1",
                    ports=[PortInfo(port=80, protocol="tcp", state="open"), PortInfo(port=443, protocol="tcp", state="open")],
                ),
                "192.168.1.3": HostRecord(ip_address="192.168.1.3"),
            },
        )

        with tempfile.TemporaryDirectory() as tmp:
            store = HistoryStore(Path(tmp) / "history.db")
            store.save_session(s1)
            store.save_session(s2)

            reloaded = HistoryStore(Path(tmp) / "history.db").load_all()
            self.assertEqual(len(reloaded), 2)
            self.assertEqual(reloaded[0].session_id, "sess2")

            diff = compare_sessions(s1, s2)
            self.assertEqual(diff["added_hosts"], ["192.168.1.3"])
            self.assertEqual(diff["removed_hosts"], ["192.168.1.2"])
            self.assertEqual(diff["changed_ports"]["192.168.1.1"]["added"], ["443/tcp"])

    def test_device_classifier(self) -> None:
        from netscope.utils.device_classifier import classify_device

        self.assertEqual(classify_device(HostRecord(ip_address="1.1.1.1", vendor="TP-Link Corporation")), "Router / AP")
        self.assertEqual(classify_device(HostRecord(ip_address="1.1.1.2", vendor="Synology Incorporated")), "NAS / Storage")
        self.assertEqual(classify_device(HostRecord(ip_address="1.1.1.3", ports=[PortInfo(port=554, state="open")])), "Camera / NVR")
        self.assertEqual(classify_device(HostRecord(ip_address="1.1.1.4", ports=[PortInfo(port=9100, state="open")])), "Printer")
        self.assertEqual(classify_device(HostRecord(ip_address="1.1.1.5", vendor="Proxmox Server Solutions GmbH")), "Server / VM")
        self.assertEqual(classify_device(HostRecord(ip_address="1.1.1.6", vendor="Apple, Inc.")), "Computer")
        self.assertEqual(classify_device(HostRecord(ip_address="1.1.1.7", vendor="Unknown")), "Unknown")

    def test_custom_scan_profile_and_ipv6_fields(self) -> None:
        from netscope.config import CustomScanProfile, validate_port_spec
        from netscope.utils.privileges import list_network_interfaces

        self.assertEqual(validate_port_spec("22, 80, 8000-8010"), "22,80,8000-8010")
        self.assertEqual(validate_port_spec("T:22,80,U:53,161"), "T:22,80,U:53,161")
        with self.assertRaises(ValueError):
            validate_port_spec("22; whoami")

        cp = CustomScanProfile.from_dict(
            {"id": "c1", "name": "Web", "ports": "80,443", "enable_service_version": True, "timing_template": "T4"}
        )
        self.assertEqual(cp.ports, "80,443")
        self.assertEqual(cp.timing_template, "T4")

        # Verify list_network_interfaces returns NetworkInterfaceInfo with ipv6 attributes
        for iface in list_network_interfaces(include_loopback=True):
            self.assertTrue(hasattr(iface, "ipv6_address"))
            self.assertTrue(hasattr(iface, "ipv6_cidr"))

    def test_rotating_file_logger(self) -> None:
        from netscope.utils.logger import get_app_logger, log_message

        with tempfile.TemporaryDirectory() as tmp:
            log_file = Path(tmp) / "test.log"
            logger = get_app_logger(log_file)
            log_message(logger, "[ERROR] Something failed")
            log_message(logger, "[Warning] Low privs")
            log_message(logger, "Scan started")
            text = log_file.read_text(encoding="utf-8")
            self.assertIn("Something failed", text)
            self.assertIn("[WARNING]", text)
            self.assertIn("Scan started", text)

    def test_active_scanner_ipv6_and_custom_profile_args(self) -> None:
        import threading
        from unittest.mock import patch

        scanner = ActiveScanner()
        captured = {}

        def fake_run(args, **_kwargs):
            captured["args"] = args
            return '<nmaprun scanner="nmap"></nmaprun>'

        from netscope.config import CustomScanProfile
        cp = CustomScanProfile(
            id="c1",
            name="TestCustom",
            ports="22,443",
            enable_udp=True,
            enable_service_version=True,
            enable_os_detect=True,
            timing_template="T4",
        )
        with patch.object(scanner, "_run_nmap_xml", side_effect=fake_run):
            scanner.scan_host(
                ip_addr="fe80::1",
                profile_id="c1",
                privileged=True,
                stop_event=threading.Event(),
                on_progress=lambda *_: None,
                on_log=lambda *_: None,
                custom_profile=cp,
            )
        self.assertIn("-6", captured["args"])
        self.assertIn("-sS", captured["args"])
        self.assertIn("-sU", captured["args"])
        self.assertIn("-sV", captured["args"])
        self.assertIn("-O", captured["args"])
        self.assertIn("-T4", captured["args"])
        self.assertIn("22,443", captured["args"])

    def test_privileged_local_discovery_rate_and_gateway_fallback(self) -> None:
        import threading
        from unittest.mock import patch

        scanner = ActiveScanner()
        calls = []

        def fake_run(args, **_kwargs):
            calls.append(args)
            if "192.168.1.0/24" in args:
                # Simulate missing default gateway 192.168.1.200 during initial sweep
                return '<nmaprun scanner="nmap"><host><status state="up"/><address addr="192.168.1.10" addrtype="ipv4"/></host></nmaprun>'
            if "192.168.1.200" in args:
                return '<nmaprun scanner="nmap"><host><status state="up"/><address addr="192.168.1.200" addrtype="ipv4"/></host></nmaprun>'
            return '<nmaprun scanner="nmap"></nmaprun>'

        with (
            patch("netscope.engines.active_scanner._is_local_subnet", return_value=True),
            patch("netscope.engines.active_scanner._get_default_gateway_ip", return_value="192.168.1.200"),
            patch.object(scanner, "_run_nmap_xml", side_effect=fake_run),
        ):
            hosts = scanner.discover_hosts(
                cidr="192.168.1.0/24",
                privileged=True,
                stop_event=threading.Event(),
                on_progress=lambda *_: None,
                on_log=lambda *_: None,
            )

        self.assertEqual(len(calls), 2)
        sweep_args = calls[0]
        self.assertIn("-T3", sweep_args)
        self.assertIn("--max-rate", sweep_args)
        self.assertIn("40", sweep_args)
        self.assertNotIn("-PE", sweep_args)
        self.assertNotIn("-PP", sweep_args)
        self.assertNotIn("-PS22,80,443", sweep_args)
        self.assertIn("192.168.1.10", hosts)
        self.assertIn("192.168.1.200", hosts)

        # Routed/non-local privileged discovery keeps -PE -PP -PS22,80,443
        calls.clear()
        with (
            patch("netscope.engines.active_scanner._is_local_subnet", return_value=False),
            patch.object(scanner, "_run_nmap_xml", side_effect=fake_run),
        ):
            scanner.discover_hosts(
                cidr="10.20.30.0/24",
                privileged=True,
                stop_event=threading.Event(),
                on_progress=lambda *_: None,
                on_log=lambda *_: None,
            )
        self.assertIn("-PE", calls[0])
        self.assertIn("-PP", calls[0])
        self.assertIn("-PS22,80,443", calls[0])


if __name__ == "__main__":
    unittest.main()
