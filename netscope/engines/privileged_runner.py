"""GUI-side launcher for running scanner_worker.py with pkexec on Linux."""

from __future__ import annotations

import json
import platform
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Callable, Dict, List, Optional

from netscope.models import HostRecord, OSInfo, PortInfo, ScanSession

LogCallback = Callable[[str], None]
ProgressCallback = Callable[[int, str], None]
HostCallback = Callable[[HostRecord], None]

_WORKER_SCRIPT = str(Path(__file__).resolve().with_name("scanner_worker.py"))


class PrivilegeElevationCancelled(Exception):
    """Raised when pkexec is unavailable, dismissed, or authorization is denied."""


def is_linux() -> bool:
    return platform.system() == "Linux"


def is_pkexec_available() -> bool:
    """Return True on Linux when the `pkexec` polkit helper is installed."""
    return is_linux() and bool(shutil.which("pkexec"))


def build_pkexec_worker_cmd(payload: dict) -> List[str]:
    """Build the list-form pkexec command using the active venv's Python (`sys.executable`)."""
    del payload  # Parameters are streamed safely via stdin (--stdin-json) to avoid argv leakage/quoting.
    pkexec_path = shutil.which("pkexec")
    if not pkexec_path:
        raise PrivilegeElevationCancelled("pkexec is not installed on this system.")
    return [pkexec_path, sys.executable, _WORKER_SCRIPT, "--stdin-json"]


def _host_from_dict(data: dict) -> HostRecord:
    """Reconstruct a single HostRecord using ScanSession.from_dict for full field parity."""
    session = ScanSession.from_dict({"hosts": [data]})
    ip = str(data.get("ip_address", ""))
    if ip in session.hosts:
        return session.hosts[ip]
    return HostRecord(ip_address=ip)


def _audit_from_dict(data: dict) -> dict:
    ports = [
        PortInfo(
            port=int(p.get("port", 0)),
            protocol=p.get("protocol", "tcp"),
            state=p.get("state", "open"),
            service=p.get("service", ""),
            product=p.get("product", ""),
            version=p.get("version", ""),
            extrainfo=p.get("extrainfo", ""),
            cpe=p.get("cpe", ""),
        )
        for p in data.get("ports", [])
    ]
    os_matches = [
        OSInfo(
            name=o.get("name", ""),
            accuracy=int(o.get("accuracy", 0)),
            os_family=o.get("os_family", ""),
            os_gen=o.get("os_gen", ""),
            cpe=o.get("cpe", ""),
        )
        for o in data.get("os_matches", [])
    ]
    return {
        "ip_address": data.get("ip_address", ""),
        "status": data.get("status", "Up"),
        "mac_address": data.get("mac_address", ""),
        "vendor": data.get("vendor", "Unknown"),
        "hostnames": list(data.get("hostnames", [])),
        "latency_ms": data.get("latency_ms"),
        "ports": ports,
        "os_matches": os_matches,
        "profile": data.get("profile", ""),
    }


def _raise_worker_error(error_type: str, message: str) -> None:
    exc_map = {
        "PermissionError": PermissionError,
        "FileNotFoundError": FileNotFoundError,
        "ValueError": ValueError,
        "TimeoutError": TimeoutError,
        "InterruptedError": InterruptedError,
    }
    exc_cls = exc_map.get(error_type, RuntimeError)
    raise exc_cls(message)


def run_privileged_worker(
    payload: dict,
    stop_event: threading.Event,
    on_progress: ProgressCallback,
    on_log: LogCallback,
    on_host: Optional[HostCallback] = None,
    popen_func: Optional[Callable] = None,
) -> dict:
    """Spawn scanner_worker.py via pkexec and consume JSONL events until completion or cancellation.

    Returns a dict containing either `{"hosts": Dict[str, HostRecord]}` or `{"audit": dict}`.
    Raises `PrivilegeElevationCancelled` when pkexec is missing, cancelled (exit 126), or denied (exit 127).
    """
    cmd = build_pkexec_worker_cmd(payload)
    on_log(f"[Elevation] Requesting privileges via pkexec for '{payload.get('mode', 'scan')}'...")

    popen_call = popen_func or subprocess.Popen
    proc = popen_call(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        shell=False,
    )

    try:
        if proc.stdin is not None:
            proc.stdin.write(json.dumps(payload))
            proc.stdin.close()
    except OSError:
        pass

    stderr_chunks: List[str] = []

    def _drain_stderr() -> None:
        if proc.stderr is None:
            return
        for line in proc.stderr:
            stripped = line.strip()
            if stripped:
                stderr_chunks.append(stripped)

    stderr_thread = threading.Thread(target=_drain_stderr, daemon=True)
    stderr_thread.start()

    hosts_result: Dict[str, HostRecord] = {}
    audit_result: Optional[dict] = None
    worker_error: Optional[tuple[str, str]] = None
    worker_cancelled_msg: Optional[str] = None
    seen_any_event = False
    stop_sent = False

    try:
        assert proc.stdout is not None
        while True:
            if stop_event.is_set() and not stop_sent:
                stop_sent = True
                on_log("[Elevation] Stop requested — terminating privileged worker...")
                try:
                    proc.terminate()
                except OSError:
                    pass
                deadline = time.monotonic() + 2.5
                while proc.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.05)
                if proc.poll() is None:
                    try:
                        proc.kill()
                    except OSError:
                        pass
                raise InterruptedError("Privileged scan cancelled by user.")

            line = proc.stdout.readline()
            if not line:
                if proc.poll() is not None:
                    break
                time.sleep(0.05)
                continue

            stripped = line.strip()
            if not stripped:
                continue

            try:
                event = json.loads(stripped)
            except json.JSONDecodeError:
                on_log(stripped)
                continue

            if not isinstance(event, dict):
                continue

            seen_any_event = True
            etype = event.get("type", "")
            if etype == "progress":
                on_progress(int(event.get("percent", 0)), str(event.get("message", "")))
            elif etype == "log":
                on_log(str(event.get("message", "")))
            elif etype == "host" and on_host is not None:
                host_data = event.get("host")
                if isinstance(host_data, dict):
                    on_host(_host_from_dict(host_data))
            elif etype == "result_hosts":
                for h_raw in event.get("hosts", []):
                    if isinstance(h_raw, dict):
                        host = _host_from_dict(h_raw)
                        hosts_result[host.ip_address] = host
            elif etype == "result_audit":
                raw_audit = event.get("audit")
                if isinstance(raw_audit, dict):
                    audit_result = _audit_from_dict(raw_audit)
            elif etype == "cancelled":
                worker_cancelled_msg = str(event.get("message", "Scan cancelled."))
            elif etype == "error":
                worker_error = (
                    str(event.get("error_type", "RuntimeError")),
                    str(event.get("message", "Privileged worker error.")),
                )
    finally:
        stderr_thread.join(timeout=1.0)

    if stop_event.is_set() or worker_cancelled_msg is not None:
        raise InterruptedError(worker_cancelled_msg or "Privileged scan cancelled by user.")

    if worker_error is not None:
        _raise_worker_error(worker_error[0], worker_error[1])

    rc = proc.returncode or 0
    stderr_text = "\n".join(stderr_chunks)

    if rc in (126, 127) and not seen_any_event:
        reason = "Authentication cancelled by user." if rc == 126 else (stderr_text or "pkexec authorization failed.")
        raise PrivilegeElevationCancelled(reason)

    if rc != 0:
        raise RuntimeError(f"Privileged worker exited with code {rc}: {stderr_text or 'no stderr output'}")

    if audit_result is not None:
        return {"audit": audit_result}
    return {"hosts": hosts_result}
