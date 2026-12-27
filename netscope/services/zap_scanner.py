"""OWASP ZAP API-based scanner service with optional headless daemon auto-start/shutdown."""

from __future__ import annotations

import shutil
import subprocess
import threading
import time
import urllib.parse
import urllib.request
from typing import Callable, List, Optional

from netscope.config import (
    ZAP_DAEMON_HINT,
    ZAP_DEFAULT_URL,
    ZAP_POLL_INTERVAL_SEC,
    ZAP_TIMEOUT_SEC,
)
from netscope.engines.active_scanner import validate_ip
from netscope.models import SecurityFinding
from netscope.utils.tool_checks import check_zap_available, resolve_tool_path

LogCallback = Callable[[str], None]
ProgressCallback = Callable[[int, str], None]

# ZAP native risk scale has no Critical — never synthesize one.
_ZAP_RISK_MAP = {
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "informational": "Informational",
}


def parse_zap_alerts(alerts: list) -> List[SecurityFinding]:
    """Convert OWASP ZAP core.alerts() results into unified SecurityFinding records.

    Raises ValueError if alerts payload is not a list of dictionaries.
    """
    if alerts is None:
        return []
    if not isinstance(alerts, list):
        raise ValueError(f"Expected list of ZAP alerts, got {type(alerts).__name__}.")

    findings: List[SecurityFinding] = []
    for idx, alert in enumerate(alerts):
        if not isinstance(alert, dict):
            raise ValueError(f"Expected dict for ZAP alert at index {idx}, got {type(alert).__name__}.")

        raw_risk = str(alert.get("risk") or "Informational").strip().lower()
        severity = _ZAP_RISK_MAP.get(raw_risk, "Informational")

        finding_id = str(alert.get("pluginId") or alert.get("id") or f"zap-{idx}").strip()
        title = str(alert.get("alert") or alert.get("name") or finding_id).strip()
        cwe_id = str(alert.get("cweid") or "").strip()
        if cwe_id in ("-1", "0"):
            cwe_id = ""

        url = str(alert.get("url") or "").strip()
        param = str(alert.get("param") or "").strip()
        evidence_text = str(alert.get("evidence") or "").strip()
        desc = str(alert.get("description") or "").strip()
        evidence_parts = []
        if url:
            evidence_parts.append(f"URL: {url}")
        if param:
            evidence_parts.append(f"Param: {param}")
        if evidence_text:
            evidence_parts.append(f"Evidence: {evidence_text}")
        if desc:
            evidence_parts.append(desc)

        raw_refs = str(alert.get("reference") or "").strip()
        refs = [line.strip() for line in raw_refs.splitlines() if line.strip().startswith(("http://", "https://"))]

        findings.append(
            SecurityFinding(
                source_tool="ZAP",
                finding_id=finding_id,
                title=title,
                severity=severity,
                cve_ids=[],  # ZAP identifies app-layer issues; leave cve_ids empty
                evidence=" | ".join(evidence_parts),
                reference_urls=refs,
                raw=dict(alert),
                cwe_id=cwe_id,
            )
        )

    return findings


class ZapDaemonManager:
    """Manages an auto-started headless OWASP ZAP daemon (never stops externally started daemons)."""

    def __init__(self) -> None:
        self._proc: Optional[subprocess.Popen] = None
        self._lock = threading.Lock()

    @staticmethod
    def is_daemon_ready(zap_url: str = ZAP_DEFAULT_URL, timeout_sec: float = 1.5) -> bool:
        """Probe the ZAP HTTP API version endpoint."""
        version_url = f"{zap_url.rstrip('/')}/JSON/core/view/version/"
        try:
            with urllib.request.urlopen(version_url, timeout=timeout_sec) as resp:
                return 200 <= getattr(resp, "status", 200) < 300
        except Exception:
            return False

    @staticmethod
    def build_daemon_command(port: int = 8080) -> Optional[List[str]]:
        """Locate a local zap.sh binary or Flatpak org.zaproxy.ZAP command."""
        zap_bin = resolve_tool_path("zap.sh", aliases=("owasp-zap", "zaproxy"))
        if zap_bin:
            return [zap_bin, "-daemon", "-port", str(port), "-config", "api.disablekey=true"]

        found, kind, _detail = check_zap_available()
        if found and kind == "flatpak":
            flatpak_bin = shutil.which("flatpak")
            if flatpak_bin:
                return [
                    flatpak_bin,
                    "run",
                    "org.zaproxy.ZAP",
                    "-daemon",
                    "-port",
                    str(port),
                    "-config",
                    "api.disablekey=true",
                ]
        return None

    def ensure_running(
        self,
        zap_url: str,
        stop_event: threading.Event,
        on_log: LogCallback,
        wait_timeout_sec: int = 30,
        poll_interval_sec: float = 1.0,
        popen_func: Optional[Callable] = None,
    ) -> bool:
        """Ensure ZAP is responding at zap_url, auto-launching a local daemon if missing.

        Returns True if ZAP is reachable; raises ConnectionError if unavailable or fails to start.
        """
        if self.is_daemon_ready(zap_url):
            return True

        parsed = urllib.parse.urlparse(zap_url)
        port = parsed.port or 8080
        cmd = self.build_daemon_command(port=port)
        if not cmd:
            raise ConnectionError(f"ZAP not running at {zap_url} and no local zap.sh/Flatpak found. {ZAP_DAEMON_HINT}")

        with self._lock:
            if self._proc is None or self._proc.poll() is not None:
                on_log(f"[ZAP] Daemon not detected at {zap_url}; auto-starting: {' '.join(cmd)}")
                popen_call = popen_func or subprocess.Popen
                self._proc = popen_call(
                    cmd,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    shell=False,
                )

        deadline = time.monotonic() + wait_timeout_sec
        while time.monotonic() < deadline:
            if stop_event.is_set():
                raise InterruptedError("OWASP ZAP startup cancelled by user.")
            if self.is_daemon_ready(zap_url, timeout_sec=1.0):
                on_log(f"[ZAP] Headless daemon is ready at {zap_url}.")
                return True
            if self._proc is not None and self._proc.poll() is not None:
                raise ConnectionError(
                    f"ZAP daemon exited prematurely (code {self._proc.returncode}). {ZAP_DAEMON_HINT}"
                )
            time.sleep(poll_interval_sec)

        raise ConnectionError(
            f"ZAP daemon did not respond at {zap_url} within {wait_timeout_sec}s. {ZAP_DAEMON_HINT}"
        )

    def shutdown(self) -> None:
        """Terminate any ZAP daemon process spawned by this NetScope session."""
        with self._lock:
            proc = self._proc
            self._proc = None
        if proc is None or proc.poll() is not None:
            return
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass


def _default_zap_client(zap_url: str, api_key: str):
    try:
        from zapv2 import ZAPv2  # type: ignore
    except ImportError as exc:
        raise FileNotFoundError(
            "zaproxy Python client ('zapv2') is not installed. "
            "Install it with 'pip install python-owasp-zap-v2.4'."
        ) from exc
    return ZAPv2(apikey=api_key, proxies={"http": zap_url, "https": zap_url})


class ZapScanner:
    """Connects to a running OWASP ZAP daemon (optionally auto-starting one via ZapDaemonManager)."""

    def scan_host(
        self,
        ip_addr: str,
        stop_event: threading.Event,
        on_progress: ProgressCallback,
        on_log: LogCallback,
        zap_url: str = ZAP_DEFAULT_URL,
        api_key: str = "",
        port: int = 80,
        use_ssl: bool = False,
        timeout_sec: int = ZAP_TIMEOUT_SEC,
        poll_interval_sec: float = ZAP_POLL_INTERVAL_SEC,
        client_factory: Optional[Callable[[str, str], object]] = None,
        daemon_manager: Optional[ZapDaemonManager] = None,
    ) -> List[SecurityFinding]:
        target_ip = validate_ip(ip_addr)
        port_num = int(port)
        if not (1 <= port_num <= 65535):
            raise ValueError(f"Invalid port '{port}'. Must be 1-65535.")

        scheme = "https" if use_ssl else "http"
        host_fmt = f"[{target_ip}]" if ":" in target_ip else target_ip
        default_port = 443 if use_ssl else 80
        target_url = f"{scheme}://{host_fmt}" if port_num == default_port else f"{scheme}://{host_fmt}:{port_num}"

        if daemon_manager is not None and client_factory is None:
            on_progress(2, f"Checking OWASP ZAP daemon at {zap_url}...")
            daemon_manager.ensure_running(
                zap_url=zap_url,
                stop_event=stop_event,
                on_log=on_log,
            )

        factory = client_factory or _default_zap_client
        zap = factory(zap_url, api_key)

        # Verify daemon reachability explicitly — never return silent empty results.
        try:
            version = zap.core.version  # type: ignore[attr-defined]
            on_log(f"[ZAP] Connected to OWASP ZAP daemon {version} at {zap_url}")
        except Exception as exc:
            raise ConnectionError(f"ZAP not running at {zap_url} ({exc}). {ZAP_DAEMON_HINT}") from exc

        start_ts = time.monotonic()

        # Seed ZAP's Sites tree when available so spider/ascan find the target immediately.
        if hasattr(zap.core, "access_url"):
            try:
                zap.core.access_url(target_url, followredirects=True)  # type: ignore[attr-defined]
            except Exception as exc:
                on_log(f"[ZAP] Initial HTTP reachability check note for {target_url}: {exc}")

        # Phase 1: Spider
        on_progress(5, f"ZAP spidering {target_url}...")
        on_log(f"[ZAP] Starting spider on {target_url}")
        spider_id = zap.spider.scan(target_url)  # type: ignore[attr-defined]
        if not str(spider_id).isdigit():
            raise ConnectionError(
                f"No HTTP/HTTPS service reachable at {target_url} (ZAP spider returned '{spider_id}')."
            )
        while True:
            if stop_event.is_set():
                try:
                    zap.spider.stop(spider_id)  # type: ignore[attr-defined]
                except Exception:
                    pass
                raise InterruptedError("OWASP ZAP scan cancelled by user.")
            if time.monotonic() - start_ts > timeout_sec:
                try:
                    zap.spider.stop(spider_id)  # type: ignore[attr-defined]
                except Exception:
                    pass
                raise TimeoutError(f"OWASP ZAP scan exceeded timeout of {timeout_sec}s.")
            raw_status = zap.spider.status(spider_id)  # type: ignore[attr-defined]
            if not str(raw_status).isdigit():
                raise ConnectionError(
                    f"No HTTP/HTTPS service reachable at {target_url} (ZAP spider status: '{raw_status}')."
                )
            status_val = int(raw_status)
            pct = 5 + int((min(100, max(0, status_val)) / 100.0) * 40)
            on_progress(pct, f"ZAP spider: {status_val}% ({target_url})")
            if status_val >= 100:
                break
            time.sleep(poll_interval_sec)

        # Ensure ZAP actually discovered at least one URL for target before starting active scan.
        if hasattr(zap.core, "sites"):
            try:
                sites = list(zap.core.sites or [])  # type: ignore[attr-defined]
                urls_count = 0
                if hasattr(zap.core, "urls"):
                    urls_count = len(list(zap.core.urls(baseurl=target_url) or []))  # type: ignore[attr-defined]
                matching_site = any(target_ip in str(s) for s in sites)
                if not matching_site and urls_count == 0:
                    raise ConnectionError(f"No HTTP/HTTPS service reachable at {target_url}.")
            except ConnectionError:
                raise
            except Exception as exc:
                on_log(f"[ZAP] Sites tree check skipped: {exc}")

        # Phase 2: Active scan (gated behind explicit user authorization confirmation in GUI)
        on_progress(45, f"ZAP active scan starting on {target_url}...")
        on_log(f"[ZAP] Starting active scan on {target_url}")
        ascan_id = zap.ascan.scan(target_url)  # type: ignore[attr-defined]
        if not str(ascan_id).isdigit():
            raise ConnectionError(
                f"No HTTP/HTTPS service reachable at {target_url} (ZAP active scan returned '{ascan_id}')."
            )
        while True:
            if stop_event.is_set():
                try:
                    zap.ascan.stop(ascan_id)  # type: ignore[attr-defined]
                except Exception:
                    pass
                raise InterruptedError("OWASP ZAP scan cancelled by user.")
            if time.monotonic() - start_ts > timeout_sec:
                try:
                    zap.ascan.stop(ascan_id)  # type: ignore[attr-defined]
                except Exception:
                    pass
                raise TimeoutError(f"OWASP ZAP scan exceeded timeout of {timeout_sec}s.")
            raw_status = zap.ascan.status(ascan_id)  # type: ignore[attr-defined]
            if not str(raw_status).isdigit():
                raise ConnectionError(
                    f"No HTTP/HTTPS service reachable at {target_url} (ZAP active scan status: '{raw_status}')."
                )
            status_val = int(raw_status)
            pct = 45 + int((min(100, max(0, status_val)) / 100.0) * 50)
            on_progress(pct, f"ZAP active scan: {status_val}% ({target_url})")
            if status_val >= 100:
                break
            time.sleep(poll_interval_sec)

        on_progress(96, f"Retrieving ZAP alerts for {target_url}...")
        raw_alerts = zap.core.alerts(baseurl=target_url)  # type: ignore[attr-defined]
        findings = parse_zap_alerts(raw_alerts)
        on_progress(100, f"ZAP complete for {target_url}: {len(findings)} alert(s).")
        on_log(f"[ZAP] Completed for {target_url}: {len(findings)} alert(s).")
        return findings
