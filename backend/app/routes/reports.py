from typing import Any

from fastapi import APIRouter, Depends, Query, status
from fastapi.responses import FileResponse
from pymongo.database import Database

from app.authorization.permissions import get_current_user
from app.database.connection import get_database
from app.schemas.report import ReportGenerateRequest, ReportMetadataResponse
from app.services import report_service

router = APIRouter(prefix="/reports", tags=["Reports"])


@router.post(
    "/generate",
    response_model=ReportMetadataResponse,
    status_code=status.HTTP_201_CREATED,
)
def generate_report_endpoint(
    payload: ReportGenerateRequest,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Generate a ReportLab PDF security report for an accessible business."""
    return report_service.generate_pdf_report(db, payload, current_user)


@router.get("", response_model=list[ReportMetadataResponse])
def list_reports_endpoint(
    business_id: str | None = Query(default=None),
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> list[dict[str, Any]]:
    """List generated reports scoped by accessible businesses."""
    return report_service.list_reports(db, current_user, business_id=business_id)


@router.get("/business/{business_id}", response_model=list[ReportMetadataResponse])
def list_business_reports_endpoint(
    business_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> list[dict[str, Any]]:
    """List generated reports for a specific business."""
    return report_service.list_reports(db, current_user, business_id=business_id)


@router.get("/{report_id}", response_model=ReportMetadataResponse)
def get_report_endpoint(
    report_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Retrieve report metadata."""
    return report_service.get_report_metadata(db, report_id, current_user)


@router.get("/{report_id}/download")
def download_report_endpoint(
    report_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> FileResponse:
    """Download the generated PDF report after strict ownership/assignment checks."""
    file_path, download_name = report_service.get_report_pdf_file(
        db, report_id, current_user
    )
    return FileResponse(
        path=str(file_path),
        media_type="application/pdf",
        filename=download_name,
    )
