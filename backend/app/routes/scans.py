from typing import Any

from fastapi import APIRouter, Depends, status
from pymongo.database import Database

from app.authorization.permissions import get_current_user, require_roles
from app.database.connection import get_database
from app.schemas.scan import (
    AssetScanRequest,
    DiscoveryScanRequest,
    ScanResponse,
)
from app.services import scan_service
from app.services.scanners.amass_runner import get_amass_fallback_paths
from app.services.scanners.base import ScannerUnavailableError, resolve_executable
from app.utils.config import get_settings

router = APIRouter(prefix="/scans", tags=["Scans"])


def _check_tool_available(bin_name: str, fallbacks: list[str]) -> bool:
    try:
        resolve_executable(bin_name, fallback_paths=fallbacks)
        return True
    except ScannerUnavailableError:
        return False


@router.get("/tools-status")
def get_scanner_tools_status(
    _: dict[str, Any] = Depends(get_current_user),
) -> dict[str, bool]:
    """Report availability of Amass, Nmap, and Nuclei executables on the backend host."""
    settings = get_settings()
    return {
        "amass": _check_tool_available(
            settings.amass_bin,
            get_amass_fallback_paths(),
        ),
        "nmap": _check_tool_available(
            settings.nmap_bin,
            [r"C:\Program Files (x86)\Nmap\nmap.exe", r"C:\Program Files\Nmap\nmap.exe"],
        ),
        "nuclei": _check_tool_available(
            settings.nuclei_bin,
            [r"C:\ProgramData\chocolatey\bin\nuclei.exe", r"C:\Tools\nuclei\nuclei.exe"],
        ),
    }


@router.post(
    "/discovery",
    response_model=ScanResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
def start_discovery_scan_endpoint(
    payload: DiscoveryScanRequest,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(
        require_roles("client", "analyst", "admin")
    ),
) -> dict[str, Any]:
    """Start passive OWASP Amass discovery on a DNS-verified business domain."""
    return scan_service.start_discovery_scan(
        db,
        business_id=payload.business_id,
        domain_id=payload.domain_id,
        current_user=current_user,
    )


@router.post(
    "/service-assessment",
    response_model=ScanResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
def start_service_assessment_endpoint(
    payload: AssetScanRequest,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(
        require_roles("client", "analyst", "admin")
    ),
) -> dict[str, Any]:
    """Start controlled Nmap service discovery on an explicitly approved asset."""
    return scan_service.start_service_assessment(
        db,
        business_id=payload.business_id,
        asset_id=payload.asset_id,
        asset_source=payload.asset_source,
        current_user=current_user,
    )


@router.post(
    "/vulnerability-assessment",
    response_model=ScanResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
def start_vulnerability_assessment_endpoint(
    payload: AssetScanRequest,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(
        require_roles("client", "analyst", "admin")
    ),
) -> dict[str, Any]:
    """Start safe Nuclei vulnerability checks on an explicitly approved asset."""
    return scan_service.start_vulnerability_assessment(
        db,
        business_id=payload.business_id,
        asset_id=payload.asset_id,
        asset_source=payload.asset_source,
        current_user=current_user,
    )


@router.get("", response_model=list[ScanResponse])
def list_scans_endpoint(
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> list[dict[str, Any]]:
    """List scan jobs scoped strictly by user role."""
    return scan_service.list_scans(db, current_user)


@router.get("/business/{business_id}", response_model=list[ScanResponse])
def list_business_scans_endpoint(
    business_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> list[dict[str, Any]]:
    """List scan jobs for an accessible business."""
    return scan_service.list_scans(db, current_user, business_id=business_id)


@router.get("/{scan_id}", response_model=ScanResponse)
def get_scan_endpoint(
    scan_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Retrieve scan job status and summary results."""
    return scan_service.get_scan_by_id(db, scan_id, current_user)


@router.post("/{scan_id}/cancel", response_model=ScanResponse)
def cancel_scan_endpoint(
    scan_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Cancel a queued or running scan job."""
    return scan_service.cancel_scan(db, scan_id, current_user)
