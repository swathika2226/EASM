from typing import Any

from fastapi import APIRouter, Depends, Query
from pymongo.database import Database

from app.authorization.permissions import get_current_user, require_roles
from app.database.connection import get_database
from app.schemas.finding import (
    FindingListResponse,
    FindingResponse,
    FindingSeverity,
    FindingValidationRequest,
    ValidationStatus,
)
from app.services import finding_service

router = APIRouter(prefix="/findings", tags=["Security Findings"])


@router.get("", response_model=FindingListResponse)
def list_findings_endpoint(
    business_id: str | None = Query(default=None),
    asset_id: str | None = Query(default=None),
    severity: FindingSeverity | None = Query(default=None),
    validation_status: ValidationStatus | None = Query(default=None),
    search: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=100),
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """List security findings scoped by role with optional severity/asset filters."""
    return finding_service.list_findings(
        db,
        current_user,
        business_id=business_id,
        asset_id=asset_id,
        severity=severity,
        validation_status=validation_status,
        search=search,
        page=page,
        page_size=page_size,
    )


@router.get("/{finding_id}", response_model=FindingResponse)
def get_finding_endpoint(
    finding_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Retrieve detailed evidence and remediation recommendation for a finding."""
    return finding_service.get_finding_by_id(db, finding_id, current_user)


@router.patch("/{finding_id}/validate", response_model=FindingResponse)
def validate_finding_endpoint(
    finding_id: str,
    payload: FindingValidationRequest,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(require_roles("analyst", "admin")),
) -> dict[str, Any]:
    """Validate a finding or mark as false positive with reason (Analyst/Admin only)."""
    return finding_service.validate_finding(
        db,
        finding_id,
        validation_status=payload.validation_status,
        false_positive_reason=payload.false_positive_reason,
        validation_notes=payload.validation_notes,
        current_user=current_user,
    )
