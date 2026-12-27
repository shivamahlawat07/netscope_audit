"""Unit tests for the Windows & macOS Exposed-Service Audit ('service_config') profile."""

from __future__ import annotations

import os
import tempfile
import unittest

from netscope.config import SCAN_PROFILES
from netscope.core.findings import deduplicate_host_findings
from netscope.engines.active_scanner import (
    build_service_config_nmap_args,
    parse_nse_script_findings,
)
from netscope.models import HostRecord, OSInfo, PortInfo

SAMPLE_NSE_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap">
  <host>
    <status state="up"/>
    <address addr="192.168.1.50" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh"/>
        <script id="ssh-auth-methods" output="Supported authentication methods:&#10;  publickey&#10;  password"/>
      </port>
      <port protocol="tcp" portid="445">
        <state state="open"/>
        <service name="microsoft-ds"/>
      </port>
      <port protocol="tcp" portid="5900">
        <state state="open"/>
        <service name="vnc"/>
        <script id="vnc-info" output="VNC version: 3.889&#10;Security types:&#10;  VNC Authentication (2)&#10;  Apple Remote Desktop (30)"/>
      </port>
    </ports>
    <hostscript>
      <script id="smb2-security-mode" output="&#10;  3:1:1:&#10;    Message signing enabled but not required"/>
      <script id="smb-security-mode" output="&#10;  message_signing: disabled (dangerous, but default)"/>
    </hostscript>
  </host>
</nmaprun>
"""

SAMPLE_VNC_NONE_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap">
  <host>
    <ports>
      <port protocol="tcp" portid="5900">
        <state state="open"/>
        <script id="vnc-info" output="VNC version: 3.8&#10;Security types:&#10;  None (1)"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


class TestServiceConfigAudit(unittest.TestCase):
    def test_profile_registered(self) -> None:
        self.assertIn("service_config", SCAN_PROFILES)
        self.assertFalse(SCAN_PROFILES["service_config"].requires_privileges)

    def test_args_never_include_intrusive_scripts_by_default(self) -> None:
        args, ports, scripts = build_service_config_nmap_args(
            "192.168.1.50",
            open_ports=[22, 445, 5900],
            include_ssh_auth=False,
        )
        self.assertEqual(ports, [445, 5900])
        self.assertIn("smb2-security-mode", scripts)
        self.assertIn("smb-security-mode", scripts)
        self.assertIn("vnc-info", scripts)
        self.assertNotIn("ssh-auth-methods", scripts)
        joined = " ".join(args)
        for forbidden in ("vuln", "exploit", "dos", "brute", "ssh-auth-methods"):
            self.assertNotIn(forbidden, joined)

        # Opting into SSH explicitly adds ssh-auth-methods on TCP 22
        args2, ports2, scripts2 = build_service_config_nmap_args(
            "192.168.1.50",
            open_ports=[22, 445, 5900],
            include_ssh_auth=True,
        )
        self.assertIn(22, ports2)
        self.assertIn("ssh-auth-methods", scripts2)
        self.assertIn("ssh-auth-methods", " ".join(args2))

        # No relevant open ports → returns empty (never runs blindly)
        args3, ports3, scripts3 = build_service_config_nmap_args("192.168.1.50", open_ports=[80, 443])
        self.assertEqual((args3, ports3, scripts3), ([], [], []))

    def test_parse_nse_script_findings_and_5q_pipeline(self) -> None:
        findings = parse_nse_script_findings(SAMPLE_NSE_XML, "192.168.1.50")
        by_id = {f.finding_id: f for f in findings}
        self.assertEqual(by_id["smb2-security-mode"].severity, "Medium")
        self.assertEqual(by_id["smb-security-mode"].severity, "Medium")
        self.assertEqual(by_id["vnc-info"].severity, "Medium")
        self.assertEqual(by_id["ssh-auth-methods"].severity, "Low")

        # Unauthenticated VNC flagged High
        vnc_none = parse_nse_script_findings(SAMPLE_VNC_NONE_XML, "192.168.1.50")
        self.assertEqual(vnc_none[0].severity, "High")

        # Flows cleanly into deduplicated 5-question findings pipeline
        host = HostRecord(ip_address="192.168.1.50", findings=findings)
        unique = deduplicate_host_findings(host)
        smb_u = next(u for u in unique if u.rule_id == "smb2-security-mode")
        self.assertIn("Group Policy", smb_u.remediation)
        self.assertTrue(bool(smb_u.verification_steps))
        ssh_u = next(u for u in unique if u.rule_id == "ssh-auth-methods")
        self.assertIn("Banner/Config Observation", ssh_u.match_basis)

    def test_gui_ssh_toggle_default_and_coverage_banner(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtWidgets import QApplication
        from netscope.gui.device_detail import DeviceDetailPanel

        _app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory():
            dp = DeviceDetailPanel()
            # SSH intrusive toggle must be unchecked by default
            self.assertFalse(dp.ssh_auth_cb.isChecked())
            self.assertIn("intrusive", dp.ssh_auth_cb.toolTip().lower())

            # Coverage banner visible for Windows, macOS, and 0-open-port hosts
            dp.display_host(HostRecord(ip_address="192.168.1.20"))
            self.assertFalse(dp.coverage_banner.isHidden())

            dp.display_host(
                HostRecord(
                    ip_address="192.168.1.21",
                    ports=[PortInfo(port=445, state="open")],
                    os_matches=[OSInfo(name="Microsoft Windows 11", accuracy=95)],
                )
            )
            self.assertFalse(dp.coverage_banner.isHidden())

            dp.display_host(
                HostRecord(
                    ip_address="192.168.1.22",
                    ports=[PortInfo(port=5900, state="open")],
                    os_matches=[OSInfo(name="Apple macOS 14", accuracy=92)],
                )
            )
            self.assertFalse(dp.coverage_banner.isHidden())

            # Hidden for a Linux host with open ports
            dp.display_host(
                HostRecord(
                    ip_address="192.168.1.23",
                    ports=[PortInfo(port=22, state="open")],
                    os_matches=[OSInfo(name="Linux 6.6", accuracy=96)],
                )
            )
            self.assertTrue(dp.coverage_banner.isHidden())


if __name__ == "__main__":
    unittest.main()
