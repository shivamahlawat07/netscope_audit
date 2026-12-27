"""Standalone privileged scanner CLI worker streaming structured JSON lines to stdout.

Designed for Wireshark-style privilege separation: the PyQt6 GUI always runs unprivileged
and invokes this module via `pkexec <venv-python> scanner_worker.py --stdin-json` only
when raw sockets or privileged Nmap flags (-sS, -sU, -O) are required.
"""

from __future__ import annotations

import argparse
import json
import signal
import sys
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

# pkexec strips PYTHONPATH/VIRTUAL_ENV; ensure the project root is importable when invoked by path.
_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from netscope.config import CustomScanProfile
from netscope.engines.active_scanner import ActiveScanner
from netscope.engines.arp_scanner import ArpScanner
from netscope.engines.passive_scanner import PassiveScanner
from netscope.models import HostRecord

_stdout_lock = threading.Lock()


def _emit(event: Dict[str, Any]) -> None:
    """Write a single flushed JSON line to stdout (thread-safe)."""
    line = json.dumps(event, ensure_ascii=False)
    with _stdout_lock:
        sys.stdout.write(line + "\n")
        sys.stdout.flush()


def _emit_log(message: str) -> None:
    _emit({"type": "log", "message": str(message)})


def _emit_progress(percent: int, message: str) -> None:
    _emit({"type": "progress", "percent": int(percent), "message": str(message)})


def _emit_host(host: HostRecord) -> None:
    _emit({"type": "host", "host": host.to_dict()})


def _serialize_audit_result(result: dict) -> dict:
    return {
        "ip_address": result.get("ip_address", ""),
        "status": result.get("status", "Up"),
        "mac_address": result.get("mac_address", ""),
        "vendor": result.get("vendor", "Unknown"),
        "hostnames": list(result.get("hostnames", [])),
        "latency_ms": result.get("latency_ms"),
        "ports": [p.to_dict() for p in result.get("ports", [])],
        "os_matches": [o.to_dict() for o in result.get("os_matches", [])],
        "profile": result.get("profile", ""),
    }


def _install_signal_handlers(stop_event: threading.Event) -> None:
    def _handle_stop(signum: int, _frame: Any) -> None:
        stop_event.set()
        _emit_log(f"[Worker] Received signal {signum} — stopping elevated scan...")

    for sig_name in ("SIGTERM", "SIGINT"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            signal.signal(sig, _handle_stop)


def execute_scan_request(payload: dict, stop_event: threading.Event) -> int:
    """Execute one scan mode from `payload` and emit structured JSONL events to stdout."""
    mode = str(payload.get("mode", "")).strip().lower()
    try:
        if mode == "passive":
            interface = str(payload.get("interface", "")).strip()
            duration_raw = payload.get("duration_sec")
            duration_sec: Optional[int] = int(duration_raw) if duration_raw not in (None, "") else None
            scanner = PassiveScanner()
            hosts = scanner.start_capture(
                interface=interface,
                duration_sec=duration_sec,
                stop_event=stop_event,
                on_host=_emit_host,
                on_log=_emit_log,
                on_progress=_emit_progress,
            )
            _emit({"type": "result_hosts", "hosts": [h.to_dict() for h in hosts.values()]})
            return 0

        if mode == "arp_sweep":
            cidr = str(payload.get("cidr", "")).strip()
            interface = str(payload.get("interface", "")).strip()
            timeout_sec = float(payload.get("timeout_sec", 3.0))
            scanner = ArpScanner()
            hosts = scanner.discover_hosts(
                cidr=cidr,
                interface=interface,
                timeout_sec=timeout_sec,
                stop_event=stop_event,
                on_progress=_emit_progress,
                on_log=_emit_log,
            )
            _emit({"type": "result_hosts", "hosts": [h.to_dict() for h in hosts.values()]})
            return 0

        if mode == "active_discovery":
            cidr = str(payload.get("cidr", "")).strip()
            scanner = ActiveScanner()
            hosts = scanner.discover_hosts(
                cidr=cidr,
                privileged=True,
                stop_event=stop_event,
                on_progress=_emit_progress,
                on_log=_emit_log,
            )
            _emit({"type": "result_hosts", "hosts": [h.to_dict() for h in hosts.values()]})
            return 0

        if mode == "host_audit":
            ip_addr = str(payload.get("ip_address", "")).strip()
            profile_id = str(payload.get("profile_id", "quick")).strip()
            custom_raw = payload.get("custom_profile")
            custom_profile = CustomScanProfile.from_dict(custom_raw) if isinstance(custom_raw, dict) else None
            scanner = ActiveScanner()
            result = scanner.scan_host(
                ip_addr=ip_addr,
                profile_id=profile_id,
                privileged=True,
                custom_profile=custom_profile,
                stop_event=stop_event,
                on_progress=_emit_progress,
                on_log=_emit_log,
            )
            _emit({"type": "result_audit", "audit": _serialize_audit_result(result)})
            return 0

        _emit({"type": "error", "error_type": "ValueError", "message": f"Unknown worker mode: '{mode}'"})
        return 2

    except InterruptedError as exc:
        _emit({"type": "cancelled", "message": str(exc)})
        return 130
    except Exception as exc:
        _emit({"type": "error", "error_type": type(exc).__name__, "message": str(exc)})
        return 1


def _parse_args(argv: Optional[List[str]] = None) -> dict:
    parser = argparse.ArgumentParser(description="NetScope Audit privileged scanner worker (JSONL stdout).")
    parser.add_argument("--stdin-json", action="store_true", help="Read scan request JSON from stdin.")
    parser.add_argument("--mode", choices=("passive", "arp_sweep", "active_discovery", "host_audit"))
    parser.add_argument("--cidr", default="")
    parser.add_argument("--interface", default="")
    parser.add_argument("--duration", type=int, default=None)
    parser.add_argument("--ip", dest="ip_address", default="")
    parser.add_argument("--profile", dest="profile_id", default="quick")
    parser.add_argument("--custom-profile-json", default="")
    parser.add_argument("--timeout", dest="timeout_sec", type=float, default=3.0)
    args = parser.parse_args(argv)

    if args.stdin_json:
        raw = sys.stdin.read()
        data = json.loads(raw) if raw.strip() else {}
        if not isinstance(data, dict):
            raise ValueError("Expected JSON object on stdin.")
        return data

    if not args.mode:
        parser.error("Provide --stdin-json or --mode.")

    payload: dict = {
        "mode": args.mode,
        "cidr": args.cidr,
        "interface": args.interface,
        "duration_sec": args.duration,
        "ip_address": args.ip_address,
        "profile_id": args.profile_id,
        "timeout_sec": args.timeout_sec,
    }
    if args.custom_profile_json:
        payload["custom_profile"] = json.loads(args.custom_profile_json)
    return payload


def main(argv: Optional[List[str]] = None) -> int:
    stop_event = threading.Event()
    _install_signal_handlers(stop_event)
    try:
        payload = _parse_args(argv)
    except Exception as exc:
        _emit({"type": "error", "error_type": type(exc).__name__, "message": str(exc)})
        return 2
    return execute_scan_request(payload, stop_event)


if __name__ == "__main__":
    sys.exit(main())
