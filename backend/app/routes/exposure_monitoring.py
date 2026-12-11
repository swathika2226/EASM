from typing import Any

from fastapi import APIRouter, Depends, Query, status
from pymongo.database import Database

from app.authorization.permissions import get_current_user
from app.database.connection import get_database
from app.schemas.exposure_monitoring import (
    ExposureChangesSummary,
    ExposureEventItem,
    MonitoringScheduleCreateRequest,
    MonitoringScheduleResponse,
    MonitoringScheduleUpdateRequest,
)
from app.schemas.posture_and_ops import AttackSurfaceDiffResponse
from app.services import exposure_monitoring_service

router = APIRouter(prefix="/exposure-monitoring", tags=["Exposure Monitoring"])


@router.get("/schedules", response_model=list[MonitoringScheduleResponse])
def list_schedules_endpoint(
    business_id: str | None = Query(default=None),
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> list[dict[str, Any]]:
    """List authorized monitoring schedules scoped by business ownership/assignment."""
    return exposure_monitoring_service.list_monitoring_schedules(
        db, current_user, business_id=business_id
    )


@router.post(
    "/schedules",
    response_model=MonitoringScheduleResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_schedule_endpoint(
    payload: MonitoringScheduleCreateRequest,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Create a scheduled monitoring rule after strict scope verification."""
    return exposure_monitoring_service.create_monitoring_schedule(
        db, payload, current_user
    )


@router.patch(
    "/schedules/{schedule_id}",
    response_model=MonitoringScheduleResponse,
)
def update_schedule_endpoint(
    schedule_id: str,
    payload: MonitoringScheduleUpdateRequest,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Pause, resume, or update monitoring frequency."""
    return exposure_monitoring_service.update_monitoring_schedule(
        db, schedule_id, payload, current_user
    )


@router.get("/{business_id}/timeline", response_model=list[ExposureEventItem])
def get_timeline_endpoint(
    business_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> list[dict[str, Any]]:
    """Chronological timeline of real discovery, finding, and scan events."""
    return exposure_monitoring_service.get_exposure_timeline(
        db, business_id, current_user
    )


@router.get("/{business_id}/changes", response_model=ExposureChangesSummary)
def get_changes_endpoint(
    business_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Surface change detection summary derived from actual database history."""
    return exposure_monitoring_service.get_exposure_overview(
        db, business_id, current_user
    )


@router.get("/{business_id}/diff", response_model=AttackSurfaceDiffResponse)
def get_surface_diff_endpoint(
    business_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Compare latest attack surface snapshot with prior snapshot."""
    return exposure_monitoring_service.get_attack_surface_diff(
        db, business_id, current_user
    )


@router.post("/{business_id}/snapshot")
def capture_surface_snapshot_endpoint(
    business_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Capture a fresh attack surface snapshot for change detection."""
    return exposure_monitoring_service.capture_attack_surface_snapshot(
        db, business_id, current_user
    )


@router.get("/{business_id}", response_model=ExposureChangesSummary)
def get_monitoring_overview_endpoint(
    business_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Exposure monitoring overview for an accessible business."""
    return exposure_monitoring_service.get_exposure_overview(
        db, business_id, current_user
    )
