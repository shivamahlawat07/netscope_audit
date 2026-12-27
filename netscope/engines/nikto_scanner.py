"""Nikto subprocess scanner engine (never fabricates severity or CVE mappings)."""

from __future__ import annotations

import json
import threading
from typing import Callable, List, Optional

from netscope.config import NIKTO_INSTALL_HINT, NIKTO_TIMEOUT_SEC
from netscope.engines.active_scanner import validate_ip
from netscope.engines.subprocess_runner import run_tool_subprocess
from netscope.models import SecurityFinding
from netscope.utils.tool_checks import check_tool_installed, resolve_tool_path

LogCallback = Callable[[str], None]
ProgressCallback = Callable[[int, str], None]

NIKTO_SEVERITY_NOTE = "Nikto does not rate severity"


def parse_nikto_json(output: str) -> List[SecurityFinding]:
    """Parse Nikto `-Format json -output -` output into SecurityFinding records.

    Nikto does not report severity or CVEs:
    - Every finding is mapped to 'Informational' with an explicit note.
    - Legacy OSVDB IDs are stored in `osvdb_id`; `cve_ids` is left empty.
    Raises ValueError on malformed JSON or unexpected structure.
    """
    if not output or not output.strip():
        return []

    try:
        parsed = json.loads(output)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Failed to parse Nikto JSON output: {exc}") from exc

    host_blocks: List[dict] = []
    if isinstance(parsed, dict):
        host_blocks = [parsed]
    elif isinstance(parsed, list) and all(isinstance(item, dict) for item in parsed):
        host_blocks = parsed
    else:
        raise ValueError("Unexpected JSON structure in Nikto output.")

    findings: List[SecurityFinding] = []
    for block in host_blocks:
        vulns = block.get("vulnerabilities", [])
        if vulns is None:
            continue
        if not isinstance(vulns, list):
            raise ValueError("Expected 'vulnerabilities' list in Nikto JSON output.")

        host_label = str(block.get("host") or block.get("ip") or "").strip()
        port_label = str(block.get("port") or "").strip()

        for v in vulns:
            if not isinstance(v, dict):
                continue
            finding_id = str(v.get("id") or "nikto-item").strip()
            msg = str(v.get("msg") or "").strip()
            osvdb_id = str(v.get("OSVDB") or v.get("osvdb") or "").strip()
            if osvdb_id == "0":
                osvdb_id = ""
            method = str(v.get("method") or "").strip()
            url = str(v.get("url") or "").strip()

            evidence_parts = []
            if msg:
                evidence_parts.append(msg)
            req_info = " ".join(p for p in (method, url) if p)
            if req_info:
                evidence_parts.append(f"Request: {req_info}")
            if host_label:
                endpoint = f"{host_label}:{port_label}" if port_label else host_label
                evidence_parts.append(f"Target: {endpoint}")
            evidence_parts.append(NIKTO_SEVERITY_NOTE)

            raw_payload = dict(v)
            raw_payload["_severity_note"] = NIKTO_SEVERITY_NOTE

            findings.append(
                SecurityFinding(
                    source_tool="Nikto",
                    finding_id=finding_id,
                    title=msg if msg else f"Nikto finding {finding_id}",
                    severity="Informational",
                    cve_ids=[],  # Nikto uses legacy OSVDB IDs, never fabricate CVE mappings
                    evidence=" | ".join(evidence_parts),
                    reference_urls=[],
                    raw=raw_payload,
                    osvdb_id=osvdb_id,
                )
            )

    return findings


class NiktoScanner:
    """Runs Nikto against a single validated target host."""

    def scan_host(
        self,
        ip_addr: str,
        stop_event: threading.Event,
        on_progress: ProgressCallback,
        on_log: LogCallback,
        port: Optional[int] = None,
        timeout_sec: int = NIKTO_TIMEOUT_SEC,
    ) -> List[SecurityFinding]:
        target_ip = validate_ip(ip_addr)

        installed, info = check_tool_installed(
            "nikto",
            version_args=["-Version"],
            install_hint=NIKTO_INSTALL_HINT,
        )
        if not installed:
            raise FileNotFoundError(info)

        nikto_bin = resolve_tool_path("nikto")
        if not nikto_bin:
            raise FileNotFoundError(f"Nikto binary not found on PATH. {NIKTO_INSTALL_HINT}")

        cmd = [nikto_bin, "-h", target_ip, "-Format", "json", "-output", "-"]
        if port is not None:
            port_num = int(port)
            if not (1 <= port_num <= 65535):
                raise ValueError(f"Invalid port '{port}'. Must be 1-65535.")
            cmd.extend(["-p", str(port_num)])

        on_progress(10, f"Running Nikto against {target_ip}...")
        rc, stdout_text, stderr_text = run_tool_subprocess(
            cmd=cmd,
            tool_label="Nikto",
            stop_event=stop_event,
            on_log=on_log,
            timeout_sec=timeout_sec,
        )

        if rc != 0:
            reason = stderr_text.strip() or f"exit code {rc}"
            raise RuntimeError(f"Nikto failed ({rc}): {reason}")

        findings = parse_nikto_json(stdout_text)
        on_progress(100, f"Nikto complete for {target_ip}: {len(findings)} finding(s).")
        on_log(
            f"[Nikto] Completed for {target_ip}: {len(findings)} finding(s) "
            f"({NIKTO_SEVERITY_NOTE}; all mapped to Informational)."
        )
        return findings
