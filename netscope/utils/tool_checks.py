"""Shared CLI binary availability and version checks (searches PATH and ~/.local/bin)."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Dict, Optional, Sequence

LOCAL_BIN_DIR = Path.home() / ".local" / "bin"


def _check_executable(path: Path) -> Optional[str]:
    if path.is_file() and os.access(path, os.X_OK):
        return str(path)
    return None


def resolve_tool_path(
    name: str,
    override_path: str = "",
    aliases: Sequence[str] = (),
) -> Optional[str]:
    """Resolve an executable from override path, system PATH, or ~/.local/bin (including aliases)."""
    candidate = (override_path or "").strip()
    if candidate:
        explicit = _check_executable(Path(candidate).expanduser())
        if explicit:
            return explicit
        found = shutil.which(candidate)
        if found:
            return found
        return None

    for term in (name, *aliases):
        found = shutil.which(term)
        if found:
            return found
        local_candidate = _check_executable(LOCAL_BIN_DIR / term)
        if local_candidate:
            return local_candidate

    return None


def check_tool_installed(
    name: str,
    version_args: Sequence[str] = ("--version",),
    override_path: str = "",
    install_hint: str = "",
    aliases: Sequence[str] = (),
) -> tuple[bool, str]:
    """Verify whether a CLI tool binary is available and return (found, version_or_error)."""
    resolved = resolve_tool_path(name, override_path=override_path, aliases=aliases)
    if not resolved:
        hint = f" {install_hint.strip()}" if install_hint and install_hint.strip() else ""
        if override_path and override_path.strip():
            return (
                False,
                f"{name} not found at configured path '{override_path}', on PATH, or in ~/.local/bin.{hint}",
            )
        return False, f"{name} binary not found on PATH or in ~/.local/bin.{hint}"

    try:
        proc = subprocess.run(
            [resolved, *list(version_args)],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        raw_out = (proc.stdout or proc.stderr or "").strip()
        first_line = raw_out.splitlines()[0] if raw_out else f"{name} available"
        return True, f"{first_line} ({resolved})"
    except Exception as exc:
        return False, f"Found {name} at {resolved}, but failed to execute it: {exc}"


def check_zap_available() -> tuple[bool, str, str]:
    """Detect OWASP ZAP as a local binary (`zap.sh`) or Flatpak (`org.zaproxy.ZAP`).

    Returns (found, kind, detail) where kind is 'binary', 'flatpak', or ''.
    """
    zap_bin = resolve_tool_path("zap.sh", aliases=("owasp-zap", "zaproxy"))
    if zap_bin:
        return True, "binary", f"Found ZAP binary at {zap_bin}"

    flatpak_bin = shutil.which("flatpak")
    if flatpak_bin:
        try:
            proc = subprocess.run(
                [flatpak_bin, "info", "org.zaproxy.ZAP"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if proc.returncode == 0:
                return True, "flatpak", "Found OWASP ZAP Flatpak (org.zaproxy.ZAP)"
        except Exception:
            pass

    return (
        False,
        "",
        "OWASP ZAP not found (checked zap.sh on PATH / ~/.local/bin and Flatpak org.zaproxy.ZAP). "
        "Run ./install.sh to install it.",
    )


def check_all_tools(testssl_override: str = "") -> Dict[str, tuple[bool, str]]:
    """Lightweight startup availability check for all optional external scanners."""
    results: Dict[str, tuple[bool, str]] = {}

    nuclei_path = resolve_tool_path("nuclei")
    results["Nuclei"] = (
        (True, f"Ready ({nuclei_path})")
        if nuclei_path
        else (False, "Nuclei not installed. Run ./install.sh to install it into ~/.local/bin.")
    )

    testssl_path = resolve_tool_path("testssl.sh", override_path=testssl_override, aliases=("testssl",))
    results["testssl.sh"] = (
        (True, f"Ready ({testssl_path})")
        if testssl_path
        else (False, "testssl.sh not installed. Run ./install.sh or set TESTSSL_PATH.")
    )

    nikto_path = resolve_tool_path("nikto")
    results["Nikto"] = (
        (True, f"Ready ({nikto_path})")
        if nikto_path
        else (False, "Nikto not installed. Run ./install.sh or install via your package manager.")
    )

    whatweb_path = resolve_tool_path("whatweb")
    results["WhatWeb"] = (
        (True, f"Ready ({whatweb_path})")
        if whatweb_path
        else (False, "WhatWeb not installed. Run ./install.sh to install it into ~/.local/bin.")
    )

    zap_ok, _kind, zap_detail = check_zap_available()
    results["ZAP"] = (zap_ok, zap_detail)
    return results
