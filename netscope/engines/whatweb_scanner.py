"""WhatWeb subprocess fingerprinting engine (temp JSON file + partial-result parsing)."""

from __future__ import annotations

import json
import os
import tempfile
import threading
from pathlib import Path
from typing import Callable, List, Optional

from netscope.config import WHATWEB_INSTALL_HINT, WHATWEB_TIMEOUT_SEC
from netscope.engines.active_scanner import validate_ip
from netscope.engines.subprocess_runner import run_tool_subprocess, strip_ansi
from netscope.models import TechFingerprint
from netscope.utils.tool_checks import check_tool_installed, resolve_tool_path

LogCallback = Callable[[str], None]
ProgressCallback = Callable[[int, str], None]


def _first_summary_line(text: str, max_len: int = 160) -> str:
    cleaned = strip_ansi(text or "").strip()
    if not cleaned:
        return ""
    first = next((ln.strip() for ln in cleaned.splitlines() if ln.strip()), "")
    return first if len(first) <= max_len else f"{first[:max_len - 1]}…"


def build_whatweb_target_url(
    ip_addr: str,
    port: Optional[int] = None,
    use_ssl: bool = False,
) -> str:
    """Build an explicit scheme URL from a validated IP so WhatWeb doesn't probe HTTPS unnecessarily."""
    target_ip = validate_ip(ip_addr)
    host_fmt = f"[{target_ip}]" if ":" in target_ip else target_ip
    scheme = "https" if use_ssl else "http"
    if port is None:
        return f"{scheme}://{host_fmt}"
    port_num = int(port)
    if not (1 <= port_num <= 65535):
        raise ValueError(f"Invalid port '{port}'. Must be 1-65535.")
    default_port = 443 if use_ssl else 80
    return f"{scheme}://{host_fmt}" if port_num == default_port else f"{scheme}://{host_fmt}:{port_num}"


def parse_whatweb_json(output: str) -> List[TechFingerprint]:
    """Parse WhatWeb `--log-json=<file>` output (JSON array or JSONL) into TechFingerprint records.

    Raises ValueError on malformed JSON or unexpected structure.
    """
    stripped = (output or "").strip()
    if not stripped:
        return []

    records: List[dict] = []
    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, list):
            records = [r for r in parsed if isinstance(r, dict)]
        elif isinstance(parsed, dict):
            records = [parsed]
        else:
            raise ValueError("Unexpected JSON root type in WhatWeb output.")
    except json.JSONDecodeError as first_exc:
        # Fallback: WhatWeb can emit newline-delimited JSON objects depending on version/flags.
        for line_no, raw_line in enumerate(stripped.splitlines(), start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"Failed to parse WhatWeb JSON output (line {line_no}): {exc}"
                ) from first_exc
            if not isinstance(obj, dict):
                raise ValueError(f"Expected JSON object on line {line_no} of WhatWeb output.") from first_exc
            records.append(obj)

    fingerprints: List[TechFingerprint] = []
    seen = set()

    for rec in records:
        plugins = rec.get("plugins")
        if plugins is None:
            continue
        if not isinstance(plugins, dict):
            raise ValueError("Expected 'plugins' object in WhatWeb JSON record.")

        for plugin_name, details in plugins.items():
            name = str(plugin_name).strip()
            if not name:
                continue
            detail_dict = details if isinstance(details, dict) else {"value": details}
            raw_ver = detail_dict.get("version")
            if isinstance(raw_ver, list):
                version = ", ".join(str(v).strip() for v in raw_ver if str(v).strip())
            elif raw_ver is not None:
                version = str(raw_ver).strip()
            else:
                version = ""

            key = (name, version)
            if key in seen:
                continue
            seen.add(key)
            fingerprints.append(TechFingerprint(plugin_name=name, version=version, raw=dict(detail_dict)))

    fingerprints.sort(key=lambda t: t.plugin_name.lower())
    return fingerprints


class WhatWebScanner:
    """Runs WhatWeb technology fingerprinting against a single validated host URL."""

    def __init__(self) -> None:
        self.last_warning: str = ""

    def scan_host(
        self,
        ip_addr: str,
        stop_event: threading.Event,
        on_progress: ProgressCallback,
        on_log: LogCallback,
        port: Optional[int] = None,
        use_ssl: bool = False,
        timeout_sec: int = WHATWEB_TIMEOUT_SEC,
    ) -> List[TechFingerprint]:
        self.last_warning = ""
        target_url = build_whatweb_target_url(ip_addr, port=port, use_ssl=use_ssl)

        installed, info = check_tool_installed(
            "whatweb",
            version_args=["--version"],
            install_hint=WHATWEB_INSTALL_HINT,
        )
        if not installed:
            raise FileNotFoundError(info)

        whatweb_bin = resolve_tool_path("whatweb")
        if not whatweb_bin:
            raise FileNotFoundError(f"WhatWeb binary not found on PATH. {WHATWEB_INSTALL_HINT}")

        tmp_fd, tmp_name = tempfile.mkstemp(prefix="netscope_whatweb_", suffix=".json")
        os.close(tmp_fd)
        tmp_path = Path(tmp_name)

        try:
            cmd = [whatweb_bin, f"--log-json={tmp_path}", target_url]
            on_progress(10, f"Fingerprinting technologies on {target_url} with WhatWeb...")
            rc, stdout_text, stderr_text = run_tool_subprocess(
                cmd=cmd,
                tool_label="WhatWeb",
                stop_event=stop_event,
                on_log=on_log,
                timeout_sec=timeout_sec,
            )

            json_text = ""
            if tmp_path.exists():
                json_text = tmp_path.read_text(encoding="utf-8", errors="replace").strip()

            err_parts = [strip_ansi(p).strip() for p in (stderr_text, stdout_text) if p and p.strip()]
            combined_err = "\n".join(err_parts)

            # Always try to parse the temp JSON file — even on non-zero exit (partial results!).
            techs: List[TechFingerprint] = []
            parse_err: Optional[Exception] = None
            if json_text:
                try:
                    techs = parse_whatweb_json(json_text)
                except ValueError as exc:
                    parse_err = exc

            if rc != 0:
                if combined_err:
                    on_log(f"[WARNING] [WhatWeb] Exited with code {rc}:\n{combined_err}")
                if techs:
                    self.last_warning = _first_summary_line(combined_err) or f"exit code {rc}"
                    on_progress(
                        100,
                        f"WhatWeb partial result for {target_url}: {len(techs)} technology fingerprint(s).",
                    )
                    on_log(
                        f"[WhatWeb] Kept {len(techs)} valid fingerprint(s) from partial run against {target_url}."
                    )
                    return techs

                summary = _first_summary_line(combined_err) or f"exit code {rc}"
                raise RuntimeError(f"WhatWeb failed ({rc}): {summary}")

            if parse_err is not None:
                raise parse_err

            on_progress(100, f"WhatWeb complete for {target_url}: {len(techs)} technology fingerprint(s).")
            on_log(f"[WhatWeb] Completed for {target_url}: {len(techs)} technology fingerprint(s).")
            return techs
        finally:
            tmp_path.unlink(missing_ok=True)
