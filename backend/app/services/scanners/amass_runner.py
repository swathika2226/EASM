from pathlib import Path
import re
import subprocess
from typing import Callable

from app.schemas.business import DOMAIN_REGEX, normalize_domain_value
from app.services.scanners.base import (
    ScannerExecutionError,
    resolve_executable,
    run_safe_subprocess,
)
from app.utils.config import get_settings

FQDN_TOKEN_REGEX = re.compile(
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}",
    re.IGNORECASE,
)


def parse_amass_output(raw_stdout: str, parent_domain: str) -> list[str]:
    """Extract, normalize, scope-filter, and deduplicate passive Amass subdomains."""
    root = normalize_domain_value(parent_domain)
    discovered: set[str] = set()

    for line in (raw_stdout or "").splitlines():
        for match in FQDN_TOKEN_REGEX.findall(line):
            host = normalize_domain_value(match)
            if not DOMAIN_REGEX.match(host):
                continue
            if host == root or host.endswith(f".{root}"):
                discovered.add(host)

    return sorted(discovered)


def get_amass_fallback_paths() -> list[str]:
    """Return common Windows install paths for OWASP Amass (Chocolatey, C:\\Tools, WinGet)."""
    fallbacks = [
        r"C:\ProgramData\chocolatey\bin\amass.exe",
        r"C:\Tools\amass\amass.exe",
    ]
    winget_pkgs = (
        Path.home() / "AppData" / "Local" / "Microsoft" / "WinGet" / "Packages"
    )
    if winget_pkgs.is_dir():
        for exe_path in winget_pkgs.glob("OWASP.Amass*/**/amass.exe"):
            fallbacks.append(str(exe_path))
    return fallbacks


def run_amass_passive_discovery(
    domain_name: str,
    *,
    on_start: Callable[[subprocess.Popen], None] | None = None,
) -> list[str]:
    """Run OWASP Amass in strictly passive mode for a verified domain."""
    settings = get_settings()
    amass_exe = resolve_executable(
        settings.amass_bin,
        fallback_paths=get_amass_fallback_paths(),
    )
    clean_domain = normalize_domain_value(domain_name)

    cmd = [
        amass_exe,
        "enum",
        "-passive",
        "-d",
        clean_domain,
        "-timeout",
        "3",
        "-nocolor",
    ]
    returncode, stdout, stderr = run_safe_subprocess(
        cmd,
        timeout_seconds=settings.discovery_timeout_seconds,
        on_start=on_start,
    )
    if returncode != 0 and not stdout.strip():
        raise ScannerExecutionError(
            f"Amass exited with code {returncode}: {(stderr or 'unknown error')[:300]}"
        )

    return parse_amass_output(stdout, clean_domain)
