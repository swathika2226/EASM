import subprocess
from typing import Any, Callable
import xml.etree.ElementTree as ET

from app.services.scanners.base import (
    ScannerExecutionError,
    resolve_executable,
    run_safe_subprocess,
)
from app.utils.config import get_settings


def parse_nmap_xml(xml_text: str) -> list[dict[str, Any]]:
    """Parse Nmap XML output into clean exposed port & service evidence records."""
    if not (xml_text or "").strip():
        return []

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise ScannerExecutionError("Failed to parse Nmap XML output.") from exc

    services: list[dict[str, Any]] = []
    for host in root.findall("host"):
        ports_el = host.find("ports")
        if ports_el is None:
            continue
        for port_el in ports_el.findall("port"):
            state_el = port_el.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue

            port_num = int(port_el.get("portid", "0"))
            protocol = port_el.get("protocol", "tcp")
            service_el = port_el.find("service")

            service_name = (
                service_el.get("name", "unknown")
                if service_el is not None
                else "unknown"
            )
            product = (
                service_el.get("product", "") if service_el is not None else ""
            )
            version = (
                service_el.get("version", "") if service_el is not None else ""
            )
            extrainfo = (
                service_el.get("extrainfo", "")
                if service_el is not None
                else ""
            )

            banner_parts = [p for p in (product, version, extrainfo) if p]
            services.append(
                {
                    "port": port_num,
                    "protocol": protocol,
                    "state": "open",
                    "service_name": service_name,
                    "product": product,
                    "version": version,
                    "banner": " ".join(banner_parts),
                }
            )
    return services


def run_nmap_service_scan(
    target_host_or_ip: str,
    *,
    on_start: Callable[[subprocess.Popen], None] | None = None,
) -> list[dict[str, Any]]:
    """Run controlled, non-destructive Nmap service discovery against a validated target."""
    settings = get_settings()
    nmap_exe = resolve_executable(
        settings.nmap_bin,
        fallback_paths=[
            r"C:\Program Files (x86)\Nmap\nmap.exe",
            r"C:\Program Files\Nmap\nmap.exe",
        ],
    )

    cmd = [
        nmap_exe,
        "-sT",
        "-sV",
        "--version-light",
        "-Pn",
        "--top-ports",
        "100",
        "-T3",
        "--max-retries",
        "1",
        "-oX",
        "-",
        target_host_or_ip,
    ]
    returncode, stdout, stderr = run_safe_subprocess(
        cmd,
        timeout_seconds=settings.nmap_timeout_seconds,
        on_start=on_start,
    )
    if returncode != 0 and "<nmaprun" not in stdout:
        raise ScannerExecutionError(
            f"Nmap exited with code {returncode}: {(stderr or 'unknown error')[:300]}"
        )

    return parse_nmap_xml(stdout)
