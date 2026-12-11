from typing import Any

from fastapi import APIRouter, Depends, Query, status
from pymongo.database import Database

from app.authorization.permissions import get_current_user
from app.database.connection import get_database
from app.schemas.posture_and_ops import (
    ExecutiveSummaryResponse,
    NotificationResponse,
    NotificationStatus,
    NotificationStatusUpdateRequest,
    SecurityMaturityResponse,
    SecurityMaturitySubmitRequest,
    SecurityPostureResponse,
)
from app.services import maturity_service, notification_service, posture_service

router = APIRouter(tags=["Posture, Alerts & Maturity"])


@router.get("/security-posture/{business_id}", response_model=SecurityPostureResponse)
def get_security_posture_endpoint(
    business_id: str,
    record_snapshot: bool = Query(default=True),
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Compute overall Security Posture Score (0-100) and history."""
    return posture_service.calculate_security_posture(
        db, business_id, current_user, record_snapshot=record_snapshot
    )


@router.get("/executive-summary/{business_id}", response_model=ExecutiveSummaryResponse)
def get_executive_summary_endpoint(
    business_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Generate automated management-friendly executive summary."""
    return posture_service.get_executive_summary(db, business_id, current_user)


@router.get("/attack-surface-map/{business_id}")
def get_attack_surface_map_endpoint(
    business_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Return relationship graph nodes and edges for Attack Surface Map visualization."""
    return posture_service.get_attack_surface_map(db, business_id, current_user)


@router.get("/notifications/{business_id}", response_model=list[NotificationResponse])
def list_notifications_endpoint(
    business_id: str,
    status_filter: NotificationStatus | None = Query(default=None, alias="status"),
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> list[dict[str, Any]]:
    """List security alert notifications for a business."""
    return notification_service.list_notifications(
        db, business_id, current_user, status_filter=status_filter
    )


@router.patch("/notifications/{notification_id}", response_model=NotificationResponse)
def update_notification_endpoint(
    notification_id: str,
    payload: NotificationStatusUpdateRequest,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Update notification status (unread, read, acknowledged, resolved)."""
    return notification_service.update_notification_status(
        db, notification_id, payload.status, current_user
    )


@router.post("/notifications/{business_id}/mark-all-read")
def mark_all_notifications_read_endpoint(
    business_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, int]:
    """Mark all unread notifications as read for a business."""
    return notification_service.mark_all_read(db, business_id, current_user)


@router.post(
    "/security-maturity",
    response_model=SecurityMaturityResponse,
    status_code=status.HTTP_201_CREATED,
)
def submit_maturity_endpoint(
    payload: SecurityMaturitySubmitRequest,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Submit questionnaire-based business security maturity assessment."""
    return maturity_service.submit_maturity_assessment(db, payload, current_user)


@router.get("/security-maturity/{business_id}", response_model=SecurityMaturityResponse | None)
def get_latest_maturity_endpoint(
    business_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any] | None:
    """Retrieve latest questionnaire-based security maturity assessment."""
    return maturity_service.get_latest_maturity_assessment(
        db, business_id, current_user
    )


@router.get("/security-maturity/{business_id}/history", response_model=list[SecurityMaturityResponse])
def list_maturity_history_endpoint(
    business_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> list[dict[str, Any]]:
    """List security maturity assessment history."""
    return maturity_service.list_maturity_history(db, business_id, current_user)
