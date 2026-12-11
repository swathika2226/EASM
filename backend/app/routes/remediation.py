from typing import Any

from fastapi import APIRouter, Depends, Query, status
from pymongo.database import Database

from app.authorization.permissions import get_current_user
from app.database.connection import get_database
from app.schemas.priority_advisor import (
    PriorityBucket,
    RemediationStatus,
    RemediationTaskCreateRequest,
    RemediationTaskResponse,
    RemediationTaskUpdateRequest,
    VerificationRequestPayload,
)
from app.services import priority_advisor_service

router = APIRouter(prefix="/remediation-tasks", tags=["Remediation Tracking"])


@router.post(
    "",
    response_model=RemediationTaskResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_remediation_task_endpoint(
    payload: RemediationTaskCreateRequest,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Create a tracked remediation task for an accessible security finding."""
    return priority_advisor_service.create_remediation_task(
        db, payload, current_user
    )


@router.get("", response_model=list[RemediationTaskResponse])
def list_remediation_tasks_endpoint(
    business_id: str | None = Query(default=None),
    status_filter: RemediationStatus | None = Query(default=None, alias="status"),
    priority_bucket: PriorityBucket | None = Query(default=None),
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> list[dict[str, Any]]:
    """List remediation tasks scoped to accessible businesses."""
    return priority_advisor_service.list_remediation_tasks(
        db,
        current_user,
        business_id=business_id,
        status_filter=status_filter,
        priority_bucket=priority_bucket,
    )


@router.get("/{task_id}", response_model=RemediationTaskResponse)
def get_remediation_task_endpoint(
    task_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Retrieve a single remediation task."""
    return priority_advisor_service.get_remediation_task(db, task_id, current_user)


@router.patch("/{task_id}", response_model=RemediationTaskResponse)
def update_remediation_task_endpoint(
    task_id: str,
    payload: RemediationTaskUpdateRequest,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Update remediation progress, owner, notes, or analyst verification decision."""
    return priority_advisor_service.update_remediation_task(
        db, task_id, payload, current_user
    )


@router.post(
    "/{task_id}/request-verification",
    response_model=RemediationTaskResponse,
)
def request_verification_endpoint(
    task_id: str,
    payload: VerificationRequestPayload,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Submit remediation for verification and optionally initiate a controlled re-scan."""
    return priority_advisor_service.request_remediation_verification(
        db, task_id, payload, current_user
    )


@router.post("/{task_id}/verify-check")
def run_verification_check_endpoint(
    task_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Run an authorized non-invasive re-check and compare with original finding evidence."""
    return priority_advisor_service.run_automated_remediation_verification(
        db, task_id, current_user
    )


@router.get("/{task_id}/verifications")
def list_task_verifications_endpoint(
    task_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> list[dict[str, Any]]:
    """List verification check history for a remediation task."""
    return priority_advisor_service.list_task_verifications(db, task_id, current_user)
