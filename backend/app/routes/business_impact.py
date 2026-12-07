from typing import Any

from fastapi import APIRouter, Depends, status
from pymongo.database import Database

from app.authorization.permissions import get_current_user
from app.database.connection import get_database
from app.schemas.business_impact import (
    BusinessImpactOverviewResponse,
    BusinessImpactSimulateRequest,
    BusinessImpactSimulationResponse,
    FindingImpactSummary,
)
from app.services import business_impact_service

router = APIRouter(prefix="/business-impact", tags=["Business Impact Simulator"])


@router.get("/findings/{finding_id}", response_model=FindingImpactSummary)
def get_finding_impact_endpoint(
    finding_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Retrieve finding-specific qualitative business impact analysis."""
    return business_impact_service.get_finding_business_impact(
        db, finding_id, current_user
    )


@router.get(
    "/history/{business_id}",
    response_model=list[BusinessImpactSimulationResponse],
)
def get_impact_history_endpoint(
    business_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> list[dict[str, Any]]:
    """List saved qualitative business impact simulation snapshots."""
    return business_impact_service.list_simulation_history(
        db, business_id, current_user
    )


@router.post(
    "/simulate",
    response_model=BusinessImpactSimulationResponse,
    status_code=status.HTTP_201_CREATED,
)
def simulate_business_impact_endpoint(
    payload: BusinessImpactSimulateRequest,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Run and persist a qualitative business impact simulation scenario."""
    return business_impact_service.simulate_business_impact(
        db, payload, current_user
    )


@router.get("/{business_id}", response_model=BusinessImpactOverviewResponse)
def get_business_impact_endpoint(
    business_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Get baseline qualitative business impact derived from real findings and business context."""
    return business_impact_service.get_business_impact_overview(
        db, business_id, current_user
    )
