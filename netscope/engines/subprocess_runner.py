"""Shared cancellable list-form subprocess execution helper (never uses shell=True)."""

from __future__ import annotations

import re
import subprocess
import threading
import time
from typing import Callable, List

LogCallback = Callable[[str], None]

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")


def strip_ansi(text: str) -> str:
    """Remove terminal ANSI color/escape sequences from tool logs and error output."""
    if not text:
        return ""
    return ANSI_ESCAPE_RE.sub("", text)


def run_tool_subprocess(
    cmd: List[str],
    tool_label: str,
    stop_event: threading.Event,
    on_log: LogCallback,
    timeout_sec: int = 300,
) -> tuple[int, str, str]:
    """Execute a CLI tool with non-blocking reader threads, stop_event, and strict timeout.

    Draining stdout/stderr on daemon threads ensures neither `stop_event` nor `timeout_sec`
    can ever block inside a synchronous `readline()` call when a tool stalls silently.
    """
    on_log(f"[{tool_label}] Executing: {' '.join(cmd)}")

    creationflags = 0
    if hasattr(subprocess, "CREATE_NO_WINDOW"):
        creationflags = subprocess.CREATE_NO_WINDOW  # type: ignore[attr-defined]

    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        shell=False,
        creationflags=creationflags,
    )

    stdout_chunks: List[str] = []
    stderr_chunks: List[str] = []
    start_ts = time.monotonic()

    def _drain_stdout() -> None:
        if proc.stdout is None:
            return
        try:
            for line in proc.stdout:
                stdout_chunks.append(strip_ansi(line))
        except Exception:
            pass

    def _drain_stderr() -> None:
        if proc.stderr is None:
            return
        try:
            for line in proc.stderr:
                stripped = strip_ansi(line.rstrip("\r\n"))
                if stripped:
                    stderr_chunks.append(stripped)
        except Exception:
            pass

    stdout_thread = threading.Thread(target=_drain_stdout, daemon=True)
    stderr_thread = threading.Thread(target=_drain_stderr, daemon=True)
    stdout_thread.start()
    stderr_thread.start()

    try:
        while proc.poll() is None:
            if stop_event.is_set():
                on_log(f"[{tool_label}] Stop requested — terminating process...")
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2)
                raise InterruptedError(f"{tool_label} scan cancelled by user.")

            if time.monotonic() - start_ts > timeout_sec:
                proc.kill()
                proc.wait(timeout=2)
                raise TimeoutError(f"{tool_label} scan exceeded timeout of {timeout_sec}s.")

            time.sleep(0.05)
    finally:
        stdout_thread.join(timeout=1.0)
        stderr_thread.join(timeout=1.0)
        if proc.stdout is not None:
            proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()

    return proc.returncode or 0, "".join(stdout_chunks), "\n".join(stderr_chunks)
