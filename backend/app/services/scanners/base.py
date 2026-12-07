from pathlib import Path
import shutil
import subprocess
from typing import Callable


class ScannerUnavailableError(RuntimeError):
    """Raised when a required external security tool binary is not installed."""


class ScannerExecutionError(RuntimeError):
    """Raised when a scanner subprocess fails, times out, or is cancelled."""


def resolve_executable(
    configured_name_or_path: str,
    fallback_paths: list[str] | None = None,
) -> str:
    """Resolve a fixed executable path without invoking a shell."""
    candidate = (configured_name_or_path or "").strip()
    if candidate:
        direct = Path(candidate)
        if direct.is_file():
            return str(direct)
        found = shutil.which(candidate)
        if found:
            return found

    for fallback in fallback_paths or []:
        if Path(fallback).is_file():
            return fallback

    raise ScannerUnavailableError(
        f'Scanner executable "{candidate or "unknown"}" is not installed or not in PATH.'
    )


def run_safe_subprocess(
    command: list[str],
    *,
    timeout_seconds: int,
    on_start: Callable[[subprocess.Popen], None] | None = None,
) -> tuple[int, str, str]:
    """Execute a fixed argument list with shell=False, timeout, and cancellation support."""
    proc = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        shell=False,
    )
    if on_start is not None:
        on_start(proc)

    try:
        stdout, stderr = proc.communicate(timeout=timeout_seconds)
    except subprocess.TimeoutExpired as exc:
        proc.kill()
        proc.communicate()
        raise ScannerExecutionError(
            f"Scanner timed out after {timeout_seconds} seconds."
        ) from exc

    return proc.returncode, stdout or "", stderr or ""
