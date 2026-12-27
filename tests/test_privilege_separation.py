"""Tests for Wireshark-style privilege separation (scanner_worker, privileged_runner, GUI fallback)."""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from netscope.engines.privileged_runner import (
    PrivilegeElevationCancelled,
    build_pkexec_worker_cmd,
    run_privileged_worker,
)
from netscope.engines.scanner_worker import execute_scan_request
from netscope.gui.workers import ActiveDiscoveryWorker, DeviceAuditWorker
from netscope.models import HostRecord, PortInfo


class _FakeProc:
    def __init__(self, stdout_lines: list[str], stderr_lines: list[str] | None = None, returncode: int = 0) -> None:
        self.stdin = io.StringIO()
        self.stdout = io.StringIO("".join(line + "\n" for line in stdout_lines))
        self.stderr = io.StringIO("".join(line + "\n" for line in (stderr_lines or [])))
        self.returncode = returncode
        self.terminated = False
        self.killed = False

    def poll(self):
        return self.returncode

    def terminate(self):
        self.terminated = True
        self.returncode = -15

    def kill(self):
        self.killed = True
        self.returncode = -9


class TestPrivilegeSeparation(unittest.TestCase):
    def test_build_pkexec_cmd_uses_sys_executable(self) -> None:
        with patch("shutil.which", return_value="/usr/bin/pkexec"):
            cmd = build_pkexec_worker_cmd({"mode": "arp_sweep", "cidr": "192.168.1.0/24"})
        self.assertEqual(cmd[0], "/usr/bin/pkexec")
        self.assertEqual(cmd[1], sys.executable)
        self.assertTrue(cmd[2].endswith("scanner_worker.py"))
        self.assertEqual(cmd[3], "--stdin-json")

    def test_pkexec_cancel_exit_126_and_127(self) -> None:
        for code in (126, 127):
            fake = _FakeProc([], stderr_lines=["Not authorized"], returncode=code)
            with patch("shutil.which", return_value="/usr/bin/pkexec"):
                with self.assertRaises(PrivilegeElevationCancelled):
                    run_privileged_worker(
                        payload={"mode": "arp_sweep", "cidr": "192.168.1.0/24"},
                        stop_event=threading.Event(),
                        on_progress=lambda *_: None,
                        on_log=lambda *_: None,
                        popen_func=lambda *a, f=fake, **kw: f,
                    )

    def test_run_privileged_worker_streams_jsonl_events(self) -> None:
        host_dict = HostRecord(ip_address="192.168.1.50", mac_address="AA:BB:CC:DD:EE:FF", discovery_method="ARP Sweep").to_dict()
        lines = [
            json.dumps({"type": "progress", "percent": 50, "message": "Scanning..."}),
            json.dumps({"type": "log", "message": "Sent ARP probe"}),
            json.dumps({"type": "host", "host": host_dict}),
            json.dumps({"type": "result_hosts", "hosts": [host_dict]}),
        ]
        fake = _FakeProc(lines, returncode=0)
        prog, logs, live_hosts = [], [], []
        with patch("shutil.which", return_value="/usr/bin/pkexec"):
            res = run_privileged_worker(
                payload={"mode": "arp_sweep", "cidr": "192.168.1.0/24"},
                stop_event=threading.Event(),
                on_progress=lambda p, m: prog.append((p, m)),
                on_log=lambda m: logs.append(m),
                on_host=lambda h: live_hosts.append(h),
                popen_func=lambda *a, **kw: fake,
            )
        self.assertEqual(prog, [(50, "Scanning...")])
        self.assertTrue(any("Sent ARP probe" in m for m in logs))
        self.assertEqual(len(live_hosts), 1)
        self.assertIn("192.168.1.50", res["hosts"])

    def test_stop_event_terminates_elevated_worker(self) -> None:
        stop_event = threading.Event()
        stop_event.set()
        fake = _FakeProc([json.dumps({"type": "log", "message": "hi"})], returncode=0)
        with patch("shutil.which", return_value="/usr/bin/pkexec"):
            with self.assertRaises(InterruptedError):
                run_privileged_worker(
                    payload={"mode": "passive", "interface": "eth0"},
                    stop_event=stop_event,
                    on_progress=lambda *_: None,
                    on_log=lambda *_: None,
                    popen_func=lambda *a, **kw: fake,
                )
        self.assertTrue(fake.terminated)

    def test_scanner_worker_execute_emits_jsonl(self) -> None:
        buf = io.StringIO()
        sample_host = {"192.168.1.9": HostRecord(ip_address="192.168.1.9", discovery_method="ARP Sweep")}
        with patch("netscope.engines.scanner_worker.ArpScanner.discover_hosts", return_value=sample_host):
            with patch("sys.stdout", buf):
                rc = execute_scan_request(
                    {"mode": "arp_sweep", "cidr": "192.168.1.0/24", "interface": "eth0"},
                    threading.Event(),
                )
        self.assertEqual(rc, 0)
        events = [json.loads(line) for line in buf.getvalue().splitlines() if line.strip()]
        self.assertEqual(events[-1]["type"], "result_hosts")
        self.assertEqual(events[-1]["hosts"][0]["ip_address"], "192.168.1.9")

    def test_workers_graceful_fallback_on_pkexec_cancel(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtWidgets import QApplication

        _app = QApplication.instance() or QApplication([])

        # ActiveDiscoveryWorker falls back to privileged=False
        w1 = ActiveDiscoveryWorker("192.168.1.0/24", privileged=False, use_pkexec=True)
        fallbacks, hosts_out = [], []
        w1.fallback_signal.connect(lambda m: fallbacks.append(m))
        w1.finished_hosts_signal.connect(lambda h: hosts_out.append(h))
        with patch("netscope.gui.workers.run_privileged_worker", side_effect=PrivilegeElevationCancelled("cancelled")):
            with patch.object(w1.scanner, "discover_hosts", return_value={"192.168.1.1": HostRecord(ip_address="192.168.1.1")}) as mock_disc:
                w1.run()
        self.assertEqual(len(fallbacks), 1)
        self.assertIn("192.168.1.1", hosts_out[0])
        self.assertFalse(mock_disc.call_args.kwargs["privileged"])

        # DeviceAuditWorker falls back to privileged=False (-sT / -sV)
        w2 = DeviceAuditWorker("192.168.1.1", "standard", privileged=False, use_pkexec=True)
        fallbacks2, audits_out = [], []
        w2.fallback_signal.connect(lambda m: fallbacks2.append(m))
        w2.audit_finished_signal.connect(lambda r: audits_out.append(r))
        fake_audit = {"ip_address": "192.168.1.1", "ports": [PortInfo(port=22, state="open")]}
        with patch("netscope.gui.workers.run_privileged_worker", side_effect=PrivilegeElevationCancelled("cancelled")):
            with patch.object(w2.scanner, "scan_host", return_value=fake_audit) as mock_scan:
                w2.run()
        self.assertEqual(len(fallbacks2), 1)
        self.assertEqual(audits_out[0]["ip_address"], "192.168.1.1")
        self.assertFalse(mock_scan.call_args.kwargs["privileged"])

    def test_gui_non_root_mode_toggle(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtWidgets import QApplication
        from netscope.gui.main_window import MainWindow

        _app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as tmp:
            with patch("netscope.gui.main_window.is_privileged", return_value=False):
                with patch("netscope.gui.main_window.is_pkexec_available", return_value=True):
                    win = MainWindow(
                        history_db_path=str(Path(tmp) / "history.db"),
                        log_path=str(Path(tmp) / "netscope.log"),
                    )
                    self.assertIn("pkexec", win.priv_banner.text())
                    self.assertTrue(win._can_elevate_with_pkexec())
                    win.non_root_cb.setChecked(True)
                    self.assertFalse(win._can_elevate_with_pkexec())
                    self.assertIn("Non-Root Mode", win.priv_banner.text())
                    win.close()


if __name__ == "__main__":
    unittest.main()
