"""Background QThread worker classes for non-blocking sniffing, Nmap scans, and NVD lookups."""

from __future__ import annotations

import threading
from typing import Dict, List, Optional

from PyQt6.QtCore import QThread, pyqtSignal

from netscope.engines.active_scanner import ActiveScanner
from netscope.engines.arp_scanner import ArpScanner
from netscope.engines.nikto_scanner import NiktoScanner
from netscope.engines.nuclei_scanner import NucleiScanner
from netscope.engines.passive_scanner import PassiveScanner
from netscope.engines.privileged_runner import (
    PrivilegeElevationCancelled,
    run_privileged_worker,
)
from netscope.engines.testssl_scanner import TestSSLScanner
from netscope.engines.whatweb_scanner import WhatWebScanner
from netscope.models import CVEEntry, HostRecord, ScanOutcomeStatus, ToolRunResult
from netscope.services.nvd_client import NVDClient
from netscope.services.zap_scanner import ZapScanner


class BaseScanWorker(QThread):
    """Base worker with cooperative threading.Event cancellation and unified error signals."""

    log_signal = pyqtSignal(str)
    progress_signal = pyqtSignal(int, str)
    error_signal = pyqtSignal(str, str)  # (title, message)
    cancelled_signal = pyqtSignal(str)

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.stop_event = threading.Event()

    def request_stop(self) -> None:
        self.stop_event.set()


class PassiveScanWorker(BaseScanWorker):
    """Runs Scapy passive traffic capture on a background thread (or via pkexec)."""

    host_observed_signal = pyqtSignal(object)  # HostRecord
    finished_hosts_signal = pyqtSignal(dict)  # Dict[str, HostRecord]

    def __init__(
        self,
        interface: str,
        duration_sec: Optional[int] = None,
        use_pkexec: bool = False,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.interface = interface
        self.duration_sec = duration_sec
        self.use_pkexec = use_pkexec
        self.scanner = PassiveScanner()

    def run(self) -> None:
        try:
            if self.use_pkexec:
                result = run_privileged_worker(
                    payload={
                        "mode": "passive",
                        "interface": self.interface,
                        "duration_sec": self.duration_sec,
                    },
                    stop_event=self.stop_event,
                    on_progress=lambda pct, msg: self.progress_signal.emit(pct, msg),
                    on_log=lambda msg: self.log_signal.emit(msg),
                    on_host=lambda h: self.host_observed_signal.emit(h),
                )
                self.finished_hosts_signal.emit(result.get("hosts", {}))
                return

            hosts = self.scanner.start_capture(
                interface=self.interface,
                duration_sec=self.duration_sec,
                stop_event=self.stop_event,
                on_host=lambda h: self.host_observed_signal.emit(h),
                on_log=lambda msg: self.log_signal.emit(msg),
                on_progress=lambda pct, msg: self.progress_signal.emit(pct, msg),
            )
            self.finished_hosts_signal.emit(hosts)
        except (InterruptedError, PrivilegeElevationCancelled) as exc:
            self.cancelled_signal.emit(str(exc))
        except PermissionError as exc:
            self.error_signal.emit("Administrator / Root Privileges Required", str(exc))
        except Exception as exc:
            self.error_signal.emit("Passive Capture Error", str(exc))


class ActiveDiscoveryWorker(BaseScanWorker):
    """Runs Nmap subnet host discovery on a background thread (pkexec with graceful -sT fallback)."""

    finished_hosts_signal = pyqtSignal(dict)  # Dict[str, HostRecord]
    fallback_signal = pyqtSignal(str)

    def __init__(
        self,
        cidr: str,
        privileged: bool,
        use_pkexec: bool = False,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.cidr = cidr
        self.privileged = privileged
        self.use_pkexec = use_pkexec
        self.scanner = ActiveScanner()

    def run(self) -> None:
        try:
            if self.use_pkexec:
                try:
                    result = run_privileged_worker(
                        payload={"mode": "active_discovery", "cidr": self.cidr},
                        stop_event=self.stop_event,
                        on_progress=lambda pct, msg: self.progress_signal.emit(pct, msg),
                        on_log=lambda msg: self.log_signal.emit(msg),
                    )
                    self.finished_hosts_signal.emit(result.get("hosts", {}))
                    return
                except PrivilegeElevationCancelled as exc:
                    notice = f"Elevation unavailable/cancelled ({exc}). Falling back to unprivileged discovery."
                    self.log_signal.emit(f"[Warning] {notice}")
                    self.fallback_signal.emit(notice)
                    hosts = self.scanner.discover_hosts(
                        cidr=self.cidr,
                        privileged=False,
                        stop_event=self.stop_event,
                        on_progress=lambda pct, msg: self.progress_signal.emit(pct, msg),
                        on_log=lambda msg: self.log_signal.emit(msg),
                    )
                    self.finished_hosts_signal.emit(hosts)
                    return

            hosts: Dict[str, HostRecord] = self.scanner.discover_hosts(
                cidr=self.cidr,
                privileged=self.privileged,
                stop_event=self.stop_event,
                on_progress=lambda pct, msg: self.progress_signal.emit(pct, msg),
                on_log=lambda msg: self.log_signal.emit(msg),
            )
            self.finished_hosts_signal.emit(hosts)
        except InterruptedError as exc:
            self.cancelled_signal.emit(str(exc))
        except FileNotFoundError as exc:
            self.error_signal.emit("Nmap Not Found", str(exc))
        except PermissionError as exc:
            self.error_signal.emit("Privilege Error", str(exc))
        except Exception as exc:
            self.error_signal.emit("Active Discovery Error", str(exc))


class DeviceAuditWorker(BaseScanWorker):
    """Runs a targeted Quick, Standard, or Custom Audit scan (pkexec with graceful -sT fallback)."""

    audit_finished_signal = pyqtSignal(dict)
    fallback_signal = pyqtSignal(str)

    def __init__(
        self,
        ip_address: str,
        profile_id: str,
        privileged: bool,
        custom_profile=None,
        use_pkexec: bool = False,
        open_ports: Optional[List[int]] = None,
        include_ssh_auth: bool = False,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.ip_address = ip_address
        self.profile_id = profile_id
        self.privileged = privileged
        self.custom_profile = custom_profile
        self.use_pkexec = use_pkexec
        self.open_ports = open_ports
        self.include_ssh_auth = include_ssh_auth
        self.scanner = ActiveScanner()

    def run(self) -> None:
        try:
            if self.use_pkexec:
                payload = {
                    "mode": "host_audit",
                    "ip_address": self.ip_address,
                    "profile_id": self.profile_id,
                    "custom_profile": (
                        self.custom_profile.to_dict() if self.custom_profile is not None else None
                    ),
                }
                try:
                    result = run_privileged_worker(
                        payload=payload,
                        stop_event=self.stop_event,
                        on_progress=lambda pct, msg: self.progress_signal.emit(pct, msg),
                        on_log=lambda msg: self.log_signal.emit(msg),
                    )
                    self.audit_finished_signal.emit(result.get("audit", {}))
                    return
                except PrivilegeElevationCancelled as exc:
                    notice = (
                        f"Elevation unavailable/cancelled ({exc}). "
                        "Falling back to unprivileged Nmap (-sT / -sV)."
                    )
                    self.log_signal.emit(f"[Warning] {notice}")
                    self.fallback_signal.emit(notice)
                    result = self.scanner.scan_host(
                        ip_addr=self.ip_address,
                        profile_id=self.profile_id,
                        privileged=False,
                        custom_profile=self.custom_profile,
                        stop_event=self.stop_event,
                        on_progress=lambda pct, msg: self.progress_signal.emit(pct, msg),
                        on_log=lambda msg: self.log_signal.emit(msg),
                    )
                    self.audit_finished_signal.emit(result)
                    return

            result = self.scanner.scan_host(
                ip_addr=self.ip_address,
                profile_id=self.profile_id,
                privileged=self.privileged,
                custom_profile=self.custom_profile,
                open_ports=self.open_ports,
                include_ssh_auth=self.include_ssh_auth,
                stop_event=self.stop_event,
                on_progress=lambda pct, msg: self.progress_signal.emit(pct, msg),
                on_log=lambda msg: self.log_signal.emit(msg),
            )
            self.audit_finished_signal.emit(result)
        except InterruptedError as exc:
            self.cancelled_signal.emit(str(exc))
        except FileNotFoundError as exc:
            self.error_signal.emit("Nmap Not Found", str(exc))
        except PermissionError as exc:
            self.error_signal.emit("Privilege Error", str(exc))
        except Exception as exc:
            self.error_signal.emit("Device Audit Error", str(exc))


class CVELookupWorker(BaseScanWorker):
    """Queries the NVD REST API v2.0 for CPE strings detected on a host."""

    cves_finished_signal = pyqtSignal(str, list)  # (ip_address, List[CVEEntry])

    def __init__(self, ip_address: str, cpes: List[str], nvd_client: NVDClient, parent=None) -> None:
        super().__init__(parent)
        self.ip_address = ip_address
        self.cpes = cpes
        self.nvd_client = nvd_client

    def run(self) -> None:
        try:
            entries: List[CVEEntry] = self.nvd_client.lookup_cpes(
                cpes=self.cpes,
                stop_event=self.stop_event,
                on_log=lambda msg: self.log_signal.emit(msg),
                on_progress=lambda pct, msg: self.progress_signal.emit(pct, msg),
            )
            self.cves_finished_signal.emit(self.ip_address, entries)
        except InterruptedError as exc:
            self.cancelled_signal.emit(str(exc))
        except Exception as exc:
            self.error_signal.emit("NVD CVE Lookup Error", str(exc))


# ================= Multi-Tool Workers (Additive) =================
class _BaseToolAuditWorker(BaseScanWorker):
    """Shared BaseScanWorker wrapper that preserves the 4 explicit scan outcome states."""

    tool_finished_signal = pyqtSignal(str, object)  # (ip_address, ToolRunResult)
    TOOL_NAME: str = ""

    def __init__(self, ip_address: str, parent=None) -> None:
        super().__init__(parent)
        self.ip_address = ip_address

    def _execute(self) -> ToolRunResult:
        raise NotImplementedError

    def run(self) -> None:
        try:
            result = self._execute()
            self.tool_finished_signal.emit(self.ip_address, result)
        except InterruptedError as exc:
            self.cancelled_signal.emit(str(exc))
        except FileNotFoundError as exc:
            msg = f"{self.TOOL_NAME}: not installed"
            self.log_signal.emit(f"[ERROR] {msg} — {exc}")
            self.tool_finished_signal.emit(
                self.ip_address,
                ToolRunResult(
                    tool_name=self.TOOL_NAME,
                    status=ScanOutcomeStatus.MISSING,
                    message=msg,
                    raw_error=str(exc),
                ),
            )
            self.error_signal.emit(f"{self.TOOL_NAME} Not Installed", str(exc))
        except ValueError as exc:
            msg = "Scan completed but output could not be parsed"
            self.log_signal.emit(f"[WARNING] [{self.TOOL_NAME}] {msg}: {exc}")
            self.tool_finished_signal.emit(
                self.ip_address,
                ToolRunResult(
                    tool_name=self.TOOL_NAME,
                    status=ScanOutcomeStatus.PARSE_ERROR,
                    message=msg,
                    raw_error=str(exc),
                ),
            )
            self.error_signal.emit(f"{self.TOOL_NAME} Parse Error", f"{msg}\n\n{exc}")
        except ConnectionError as exc:
            msg = str(exc)
            self.log_signal.emit(f"[ERROR] [{self.TOOL_NAME}] {msg}")
            self.tool_finished_signal.emit(
                self.ip_address,
                ToolRunResult(
                    tool_name=self.TOOL_NAME,
                    status=ScanOutcomeStatus.FAILED,
                    message=msg,
                    raw_error=msg,
                ),
            )
            self.error_signal.emit(f"{self.TOOL_NAME} Connection Error", msg)
        except Exception as exc:
            full_err = str(exc)
            first_line = next((ln.strip() for ln in full_err.splitlines() if ln.strip()), full_err)
            short_line = first_line if len(first_line) <= 140 else f"{first_line[:137]}..."
            msg = f"Scan failed: {short_line}"
            self.log_signal.emit(f"[ERROR] [{self.TOOL_NAME}] Scan failed: {full_err}")
            self.tool_finished_signal.emit(
                self.ip_address,
                ToolRunResult(
                    tool_name=self.TOOL_NAME,
                    status=ScanOutcomeStatus.FAILED,
                    message=msg,
                    raw_error=full_err,
                ),
            )
            self.error_signal.emit(f"{self.TOOL_NAME} Error", short_line)


class NucleiScanWorker(_BaseToolAuditWorker):
    """Runs Nuclei against a single host on a background QThread."""

    TOOL_NAME = "Nuclei"

    def __init__(self, ip_address: str, parent=None) -> None:
        super().__init__(ip_address, parent)
        self.scanner = NucleiScanner()

    def _execute(self) -> ToolRunResult:
        findings = self.scanner.scan_host(
            ip_addr=self.ip_address,
            stop_event=self.stop_event,
            on_progress=lambda pct, msg: self.progress_signal.emit(pct, msg),
            on_log=lambda msg: self.log_signal.emit(msg),
        )
        return ToolRunResult(
            tool_name=self.TOOL_NAME,
            status=ScanOutcomeStatus.OK,
            findings=findings,
            message=f"{len(findings)} findings",
        )


class TestSSLScanWorker(_BaseToolAuditWorker):
    """Runs testssl.sh against a single host:port on a background QThread."""

    TOOL_NAME = "testssl.sh"

    def __init__(self, ip_address: str, port: int = 443, parent=None) -> None:
        super().__init__(ip_address, parent)
        self.port = port
        self.scanner = TestSSLScanner()

    def _execute(self) -> ToolRunResult:
        findings = self.scanner.scan_host(
            ip_addr=self.ip_address,
            port=self.port,
            stop_event=self.stop_event,
            on_progress=lambda pct, msg: self.progress_signal.emit(pct, msg),
            on_log=lambda msg: self.log_signal.emit(msg),
        )
        return ToolRunResult(
            tool_name=self.TOOL_NAME,
            status=ScanOutcomeStatus.OK,
            findings=findings,
            message=f"{len(findings)} findings",
        )


class NiktoScanWorker(_BaseToolAuditWorker):
    """Runs Nikto against a single host on a background QThread."""

    TOOL_NAME = "Nikto"

    def __init__(self, ip_address: str, port: Optional[int] = None, parent=None) -> None:
        super().__init__(ip_address, parent)
        self.port = port
        self.scanner = NiktoScanner()

    def _execute(self) -> ToolRunResult:
        findings = self.scanner.scan_host(
            ip_addr=self.ip_address,
            port=self.port,
            stop_event=self.stop_event,
            on_progress=lambda pct, msg: self.progress_signal.emit(pct, msg),
            on_log=lambda msg: self.log_signal.emit(msg),
        )
        return ToolRunResult(
            tool_name=self.TOOL_NAME,
            status=ScanOutcomeStatus.OK,
            findings=findings,
            message=f"{len(findings)} findings (Nikto does not rate severity)",
        )


class ZapScanWorker(_BaseToolAuditWorker):
    """Runs OWASP ZAP spider + active scan via zaproxy API on a background QThread."""

    TOOL_NAME = "ZAP"

    def __init__(
        self,
        ip_address: str,
        zap_url: str = "http://127.0.0.1:8080",
        api_key: str = "",
        port: int = 80,
        use_ssl: bool = False,
        daemon_manager=None,
        parent=None,
    ) -> None:
        super().__init__(ip_address, parent)
        self.zap_url = zap_url
        self.api_key = api_key
        self.port = port
        self.use_ssl = use_ssl
        self.daemon_manager = daemon_manager
        self.scanner = ZapScanner()

    def _execute(self) -> ToolRunResult:
        findings = self.scanner.scan_host(
            ip_addr=self.ip_address,
            zap_url=self.zap_url,
            api_key=self.api_key,
            port=self.port,
            use_ssl=self.use_ssl,
            stop_event=self.stop_event,
            on_progress=lambda pct, msg: self.progress_signal.emit(pct, msg),
            on_log=lambda msg: self.log_signal.emit(msg),
            daemon_manager=self.daemon_manager,
        )
        return ToolRunResult(
            tool_name=self.TOOL_NAME,
            status=ScanOutcomeStatus.OK,
            findings=findings,
            message=f"{len(findings)} findings",
        )


class WhatWebScanWorker(_BaseToolAuditWorker):
    """Runs WhatWeb technology fingerprinting on a background QThread."""

    TOOL_NAME = "WhatWeb"

    def __init__(
        self,
        ip_address: str,
        port: Optional[int] = None,
        use_ssl: bool = False,
        parent=None,
    ) -> None:
        super().__init__(ip_address, parent)
        self.port = port
        self.use_ssl = use_ssl
        self.scanner = WhatWebScanner()

    def _execute(self) -> ToolRunResult:
        techs = self.scanner.scan_host(
            ip_addr=self.ip_address,
            port=self.port,
            use_ssl=self.use_ssl,
            stop_event=self.stop_event,
            on_progress=lambda pct, msg: self.progress_signal.emit(pct, msg),
            on_log=lambda msg: self.log_signal.emit(msg),
        )
        warn = getattr(self.scanner, "last_warning", "")
        if warn:
            return ToolRunResult(
                tool_name=self.TOOL_NAME,
                status=ScanOutcomeStatus.OK,
                tech_fingerprints=techs,
                message=f"{len(techs)} tech (partial — see log)",
                raw_error=warn,
            )
        return ToolRunResult(
            tool_name=self.TOOL_NAME,
            status=ScanOutcomeStatus.OK,
            tech_fingerprints=techs,
            message=f"{len(techs)} technologies",
        )


class ArpDiscoveryWorker(BaseScanWorker):
    """Runs Scapy ARP Sweep discovery on a background QThread (no Nmap, supports pkexec)."""

    finished_hosts_signal = pyqtSignal(dict)  # Dict[str, HostRecord]

    def __init__(
        self,
        cidr: str,
        interface: str,
        use_pkexec: bool = False,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.cidr = cidr
        self.interface = interface
        self.use_pkexec = use_pkexec
        self.scanner = ArpScanner()

    def run(self) -> None:
        try:
            if self.use_pkexec:
                result = run_privileged_worker(
                    payload={"mode": "arp_sweep", "cidr": self.cidr, "interface": self.interface},
                    stop_event=self.stop_event,
                    on_progress=lambda pct, msg: self.progress_signal.emit(pct, msg),
                    on_log=lambda msg: self.log_signal.emit(msg),
                )
                self.finished_hosts_signal.emit(result.get("hosts", {}))
                return

            hosts: Dict[str, HostRecord] = self.scanner.discover_hosts(
                cidr=self.cidr,
                interface=self.interface,
                stop_event=self.stop_event,
                on_progress=lambda pct, msg: self.progress_signal.emit(pct, msg),
                on_log=lambda msg: self.log_signal.emit(msg),
            )
            self.finished_hosts_signal.emit(hosts)
        except (InterruptedError, PrivilegeElevationCancelled) as exc:
            self.cancelled_signal.emit(str(exc))
        except FileNotFoundError as exc:
            self.error_signal.emit("Scapy Not Found", str(exc))
        except PermissionError as exc:
            self.error_signal.emit("Privilege Error", str(exc))
        except Exception as exc:
            self.error_signal.emit("ARP Sweep Error", str(exc))
