"""testssl.sh subprocess scanner engine with severity normalization and CVE extraction."""

from __future__ import annotations

import json
import os
import re
import tempfile
import threading
from pathlib import Path
from typing import Callable, List, Optional

from netscope.config import (
    TESTSSL_DEFAULT_PORT,
    TESTSSL_INSTALL_HINT,
    TESTSSL_PATH,
    TESTSSL_TIMEOUT_SEC,
)
from netscope.engines.active_scanner import validate_ip
from netscope.engines.subprocess_runner import run_tool_subprocess, strip_ansi
from netscope.models import SecurityFinding
from netscope.utils.tool_checks import check_tool_installed, resolve_tool_path

LogCallback = Callable[[str], None]
ProgressCallback = Callable[[int, str], None]

_TESTSSL_SEVERITY_MAP = {
    "CRITICAL": "Critical",
    "HIGH": "High",
    "MEDIUM": "Medium",
    "LOW": "Low",
    "INFO": "Informational",
}
_CVE_TOKEN_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def _extract_cves(value) -> List[str]:
    if not value:
        return []
    text = " ".join(str(v) for v in value) if isinstance(value, list) else str(value)
    found: List[str] = []
    seen = set()
    for match in _CVE_TOKEN_RE.findall(text):
        upper = match.upper()
        if upper not in seen:
            seen.add(upper)
            found.append(upper)
    return found


def _iter_testssl_entries(data) -> List[dict]:
    """Flatten testssl.sh --jsonfile-pretty payloads (flat list or scanResult envelope)."""
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]

    if isinstance(data, dict):
        if "scanResult" in data and isinstance(data["scanResult"], list):
            entries: List[dict] = []
            for host_result in data["scanResult"]:
                if not isinstance(host_result, dict):
                    continue
                for key, val in host_result.items():
                    if isinstance(val, list):
                        for item in val:
                            if isinstance(item, dict) and ("id" in item or "finding" in item or "severity" in item):
                                entries.append(item)
                    elif key == "findings" and isinstance(val, dict):
                        entries.append(val)
            return entries
        if "id" in data and "severity" in data:
            return [data]

    raise ValueError("Unexpected JSON structure in testssl.sh output.")


def parse_testssl_json(output: str) -> List[SecurityFinding]:
    """Parse testssl.sh --jsonfile-pretty JSON into unified SecurityFinding records.

    Entries with severity 'OK' are dropped because they represent passing checks, not findings.
    Raises ValueError if output is empty/invalid JSON or has an unexpected shape.
    """
    if not output or not output.strip():
        raise ValueError("testssl.sh produced empty JSON output.")

    try:
        parsed = json.loads(output)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Failed to parse testssl.sh JSON output: {exc}") from exc

    raw_entries = _iter_testssl_entries(parsed)
    findings: List[SecurityFinding] = []

    for item in raw_entries:
        raw_sev = str(item.get("severity") or "INFO").strip().upper()
        if raw_sev == "OK":
            continue
        severity = _TESTSSL_SEVERITY_MAP.get(raw_sev, "Informational")

        finding_id = str(item.get("id") or "testssl-finding").strip()
        finding_text = str(item.get("finding") or "").strip()
        host_port = ":".join(
            str(p) for p in (item.get("ip", ""), item.get("port", "")) if str(p).strip()
        )
        evidence_parts = []
        if host_port:
            evidence_parts.append(f"Endpoint: {host_port}")
        if finding_text:
            evidence_parts.append(finding_text)
        cve_ids = _extract_cves(item.get("cve"))

        findings.append(
            SecurityFinding(
                source_tool="testssl.sh",
                finding_id=finding_id,
                title=f"{finding_id}: {finding_text}" if finding_text else finding_id,
                severity=severity,
                cve_ids=cve_ids,
                evidence=" | ".join(evidence_parts),
                reference_urls=[],
                raw=dict(item),
            )
        )

    return findings


class TestSSLScanner:
    """Runs testssl.sh against a validated host:port endpoint."""

    def scan_host(
        self,
        ip_addr: str,
        stop_event: threading.Event,
        on_progress: ProgressCallback,
        on_log: LogCallback,
        port: int = TESTSSL_DEFAULT_PORT,
        timeout_sec: int = TESTSSL_TIMEOUT_SEC,
        testssl_path: Optional[str] = None,
    ) -> List[SecurityFinding]:
        target_ip = validate_ip(ip_addr)
        port_num = int(port)
        if not (1 <= port_num <= 65535):
            raise ValueError(f"Invalid TCP port '{port}'. Must be 1-65535.")

        configured_path = TESTSSL_PATH if testssl_path is None else testssl_path
        installed, info = check_tool_installed(
            "testssl.sh",
            version_args=["--version"],
            override_path=configured_path,
            install_hint=TESTSSL_INSTALL_HINT,
            aliases=("testssl",),
        )
        if not installed:
            raise FileNotFoundError(info)

        resolved_bin = resolve_tool_path(
            "testssl.sh",
            override_path=configured_path,
            aliases=("testssl",),
        )
        if not resolved_bin:
            raise FileNotFoundError(
                f"testssl.sh not found (TESTSSL_PATH='{configured_path}'). {TESTSSL_INSTALL_HINT}"
            )

        target_endpoint = f"[{target_ip}]:{port_num}" if ":" in target_ip else f"{target_ip}:{port_num}"
        tmp_fd, tmp_name = tempfile.mkstemp(prefix="netscope_testssl_", suffix=".json")
        os.close(tmp_fd)
        tmp_path = Path(tmp_name)
        # testssl.sh refuses to overwrite an existing file created by mkstemp.
        tmp_path.unlink(missing_ok=True)

        try:
            on_progress(10, f"Running testssl.sh on {target_endpoint}...")
            cmd = [resolved_bin, "--color", "0", "--jsonfile-pretty", str(tmp_path), target_endpoint]
            rc, stdout_text, stderr_text = run_tool_subprocess(
                cmd=cmd,
                tool_label="testssl.sh",
                stop_event=stop_event,
                on_log=on_log,
                timeout_sec=timeout_sec,
            )

            if rc != 0:
                if rc == 246:
                    raise RuntimeError(
                        f"No TLS/SSL service detected on {target_endpoint} (testssl.sh exit 246)."
                    )
                err_parts = [strip_ansi(p).strip() for p in (stderr_text, stdout_text) if p and p.strip()]
                raw_reason = "\n".join(err_parts)
                first_line = next(
                    (ln.strip() for ln in raw_reason.splitlines() if ln.strip() and not ln.startswith("#")),
                    "",
                )
                reason = first_line[:160] if first_line else f"exit code {rc}"
                raise RuntimeError(f"testssl.sh failed ({rc}): {reason}")

            if not tmp_path.exists():
                raise ValueError("testssl.sh exited cleanly but did not write the expected JSON output file.")

            json_text = tmp_path.read_text(encoding="utf-8", errors="replace")
            findings = parse_testssl_json(json_text)
            on_progress(100, f"testssl.sh complete for {target_endpoint}: {len(findings)} finding(s).")
            on_log(f"[testssl.sh] Completed for {target_endpoint}: {len(findings)} finding(s).")
            return findings
        finally:
            tmp_path.unlink(missing_ok=True)
