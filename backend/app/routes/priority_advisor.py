from typing import Any

from fastapi import APIRouter, Depends
from pymongo.database import Database

from app.authorization.permissions import get_current_user
from app.database.connection import get_database
from app.schemas.priority_advisor import (
    PriorityAdvisorResponse,
    PriorityFindingItem,
)
from app.services import priority_advisor_service

router = APIRouter(prefix="/priority-advisor", tags=["Priority Advisor"])


@router.get("/findings/{finding_id}", response_model=PriorityFindingItem)
def get_finding_priority_endpoint(
    finding_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Get prioritization score, effort estimate, and remediation steps for a finding."""
    return priority_advisor_service.get_finding_priority_detail(
        db, finding_id, current_user
    )


@router.get("/{business_id}", response_model=PriorityAdvisorResponse)
def get_priority_roadmap_endpoint(
    business_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Get business remediation roadmap grouped by action priority buckets."""
    return priority_advisor_service.get_priority_roadmap(
        db, business_id, current_user
    )
