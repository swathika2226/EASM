from typing import Any

from fastapi import APIRouter, Depends, Query
from pymongo.database import Database

from app.authorization.permissions import get_current_user
from app.database.connection import get_database
from app.schemas.shadow_asset import (
    ShadowAssetApproveRequest,
    ShadowAssetListResponse,
    ShadowAssetRejectRequest,
    ShadowAssetResponse,
    ShadowAssetReviewRequest,
    ShadowDeepCheckRequest,
    ShadowRiskLevel,
    ShadowReviewStatus,
)
from app.services import shadow_asset_service

router = APIRouter(prefix="/shadow-assets", tags=["Shadow Assets"])


@router.get("", response_model=ShadowAssetListResponse)
def list_shadow_assets_endpoint(
    business_id: str | None = Query(default=None),
    status: ShadowReviewStatus | None = Query(default=None),
    risk_level: ShadowRiskLevel | None = Query(default=None),
    classification: str | None = Query(default=None),
    search: str | None = Query(default=None),
    include_inventory: bool = Query(default=False),
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """List shadow assets across accessible businesses."""
    return shadow_asset_service.list_shadow_assets(
        db,
        current_user,
        business_id=business_id,
        status_filter=status,
        risk_level=risk_level,
        classification_filter=classification,
        search=search,
        include_inventory_assets=include_inventory,
    )


@router.get("/business/{business_id}", response_model=ShadowAssetListResponse)
def list_business_shadow_assets_endpoint(
    business_id: str,
    status: ShadowReviewStatus | None = Query(default=None),
    risk_level: ShadowRiskLevel | None = Query(default=None),
    classification: str | None = Query(default=None),
    search: str | None = Query(default=None),
    include_inventory: bool = Query(default=False),
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """List shadow assets and summary metrics for a specific business."""
    return shadow_asset_service.list_shadow_assets(
        db,
        current_user,
        business_id=business_id,
        status_filter=status,
        risk_level=risk_level,
        classification_filter=classification,
        search=search,
        include_inventory_assets=include_inventory,
    )


@router.post("/business/{business_id}/analyze", response_model=ShadowAssetListResponse)
def analyze_shadow_assets_endpoint(
    business_id: str,
    payload: ShadowDeepCheckRequest,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Run passive CT lookup + authorized DNS/SSL/HTTP shadow enrichment on verified scope."""
    return shadow_asset_service.run_deep_shadow_analysis(
        db, business_id, payload, current_user
    )


@router.get("/{asset_id}", response_model=ShadowAssetResponse)
def get_shadow_asset_endpoint(
    asset_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Inspect a single shadow asset with discovery metadata and linked findings."""
    return shadow_asset_service.get_shadow_asset_by_id(db, asset_id, current_user)


@router.post("/{asset_id}/approve", response_model=ShadowAssetResponse)
def approve_shadow_asset_endpoint(
    asset_id: str,
    payload: ShadowAssetApproveRequest,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Approve a shadow asset and optionally promote it to authorized asset_inventory."""
    return shadow_asset_service.approve_shadow_asset(
        db, asset_id, payload, current_user
    )


@router.post("/{asset_id}/reject", response_model=ShadowAssetResponse)
def reject_shadow_asset_endpoint(
    asset_id: str,
    payload: ShadowAssetRejectRequest,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Reject or mark a shadow asset as decommissioned/false positive."""
    return shadow_asset_service.reject_shadow_asset(
        db, asset_id, payload, current_user
    )


@router.post("/{asset_id}/review", response_model=ShadowAssetResponse)
def review_shadow_asset_endpoint(
    asset_id: str,
    payload: ShadowAssetReviewRequest,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Update shadow asset review workflow state."""
    return shadow_asset_service.review_shadow_asset_status(
        db, asset_id, payload, current_user
    )
