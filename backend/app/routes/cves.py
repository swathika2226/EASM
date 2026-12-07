from typing import Any

from fastapi import APIRouter, Depends
from pymongo.database import Database

from app.authorization.permissions import get_current_user
from app.database.connection import get_database
from app.services import nvd_service
from app.utils.exceptions import BadRequestError, NotFoundError

router = APIRouter(prefix="/cves", tags=["CVE Intelligence"])


@router.get("/{cve_id}")
def get_cve_endpoint(
    cve_id: str,
    db: Database = Depends(get_database),
    _: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Fetch cached or live NIST NVD 2.0 details for a CVE identifier."""
    clean = (cve_id or "").strip().upper()
    if not clean.startswith("CVE-"):
        raise BadRequestError("Invalid CVE identifier format (expected CVE-YYYY-NNNN).")

    details = nvd_service.get_cve_details(db, clean)
    if details is None:
        raise NotFoundError(
            f'CVE "{clean}" was not found or NVD API is currently unavailable.'
        )
    return details
