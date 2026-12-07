from typing import Any

from fastapi import APIRouter, Depends, Query
from pymongo.database import Database

from app.authorization.permissions import get_current_user
from app.database.connection import get_database
from app.schemas.discovery import (
    DiscoveredAssetResponse,
    DiscoveredAssetReviewRequest,
    DiscoveredAuthorizationStatus,
    ReviewStatus,
)
from app.services import discovery_service

router = APIRouter(prefix="/discovered-assets", tags=["Asset Discovery"])


@router.get(
    "/business/{business_id}",
    response_model=list[DiscoveredAssetResponse],
)
def list_discovered_assets_endpoint(
    business_id: str,
    review_status: ReviewStatus | None = Query(default=None),
    authorization_status: DiscoveredAuthorizationStatus | None = Query(
        default=None
    ),
    search: str | None = Query(default=None),
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> list[dict[str, Any]]:
    """List passively discovered assets for an accessible business."""
    return discovery_service.list_discovered_assets(
        db,
        business_id,
        current_user,
        review_status=review_status,
        authorization_status=authorization_status,
        search=search,
    )


@router.patch(
    "/{discovered_asset_id}/review",
    response_model=DiscoveredAssetResponse,
)
def review_discovered_asset_endpoint(
    discovered_asset_id: str,
    payload: DiscoveredAssetReviewRequest,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Approve or reject a discovered subdomain for future controlled assessments."""
    return discovery_service.review_discovered_asset(
        db,
        discovered_asset_id,
        action=payload.action,
        notes=payload.notes,
        current_user=current_user,
    )
