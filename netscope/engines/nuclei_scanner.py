"""Nuclei subprocess scanner engine with strict JSONL parsing and status reporting."""

from __future__ import annotations

import json
import threading
from typing import Callable, List

from netscope.config import NUCLEI_INSTALL_HINT, NUCLEI_TIMEOUT_SEC
from netscope.engines.active_scanner import validate_ip
from netscope.engines.subprocess_runner import run_tool_subprocess
from netscope.models import NucleiFinding, SecurityFinding
from netscope.utils.tool_checks import check_tool_installed, resolve_tool_path

LogCallback = Callable[[str], None]
ProgressCallback = Callable[[int, str], None]

_NUCLEI_SEVERITY_MAP = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Informational",
    "informational": "Informational",
}


def _normalize_str_list(value) -> List[str]:
    if not value:
        return []
    if isinstance(value, str):
        cleaned = value.strip()
        return [cleaned] if cleaned else []
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    return []


def parse_nuclei_jsonl(output: str) -> tuple[List[NucleiFinding], List[SecurityFinding]]:
    """Parse Nuclei JSONL stdout into NucleiFinding and unified SecurityFinding records.

    Raises ValueError if any non-empty line cannot be parsed as a JSON object.
    """
    nuclei_findings: List[NucleiFinding] = []
    security_findings: List[SecurityFinding] = []

    if not output or not output.strip():
        return nuclei_findings, security_findings

    for line_no, raw_line in enumerate(output.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON on line {line_no} of Nuclei output: {exc}") from exc

        if not isinstance(obj, dict):
            raise ValueError(f"Expected JSON object on line {line_no} of Nuclei output, got {type(obj).__name__}.")

        info = obj.get("info") if isinstance(obj.get("info"), dict) else {}
        classification = info.get("classification") if isinstance(info.get("classification"), dict) else {}

        raw_sev = str(info.get("severity") or "info").strip().lower()
        severity = _NUCLEI_SEVERITY_MAP.get(raw_sev, "Informational")

        template_id = str(obj.get("template-id") or obj.get("templateID") or "unknown-template").strip()
        name = str(info.get("name") or template_id).strip()
        cve_ids = _normalize_str_list(classification.get("cve-id"))
        refs = _normalize_str_list(info.get("reference"))
        matched_at = str(obj.get("matched-at") or obj.get("matched") or "").strip()
        extracted = _normalize_str_list(obj.get("extracted-results"))

        nf = NucleiFinding(
            template_id=template_id,
            name=name,
            severity=severity,
            cve_ids=cve_ids,
            matched_at=matched_at,
            extracted_results=extracted,
            reference_urls=refs,
            raw_line=stripped,
            raw=obj,
        )
        nuclei_findings.append(nf)
        security_findings.append(nf.to_security_finding())

    return nuclei_findings, security_findings


class NucleiScanner:
    """Runs Nuclei against a single validated target host."""

    def scan_host(
        self,
        ip_addr: str,
        stop_event: threading.Event,
        on_progress: ProgressCallback,
        on_log: LogCallback,
        timeout_sec: int = NUCLEI_TIMEOUT_SEC,
    ) -> List[SecurityFinding]:
        target_ip = validate_ip(ip_addr)

        installed, info = check_tool_installed(
            "nuclei",
            version_args=["-version"],
            install_hint=NUCLEI_INSTALL_HINT,
        )
        if not installed:
            raise FileNotFoundError(info)

        nuclei_bin = resolve_tool_path("nuclei")
        if not nuclei_bin:
            raise FileNotFoundError(f"Nuclei binary not found on PATH. {NUCLEI_INSTALL_HINT}")

        on_progress(10, f"Running Nuclei against {target_ip}...")
        cmd = [nuclei_bin, "-target", target_ip, "-jsonl", "-silent"]
        rc, stdout_text, stderr_text = run_tool_subprocess(
            cmd=cmd,
            tool_label="Nuclei",
            stop_event=stop_event,
            on_log=on_log,
            timeout_sec=timeout_sec,
        )

        if rc != 0:
            reason = stderr_text.strip() or f"exit code {rc}"
            raise RuntimeError(f"Nuclei failed ({rc}): {reason}")

        _, findings = parse_nuclei_jsonl(stdout_text)
        on_progress(100, f"Nuclei complete for {target_ip}: {len(findings)} finding(s).")
        on_log(f"[Nuclei] Completed for {target_ip}: {len(findings)} finding(s).")
        return findings
