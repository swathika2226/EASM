from typing import Any

from fastapi import APIRouter, Depends, Query, status
from pymongo.database import Database

from app.authorization.permissions import get_current_user, require_roles
from app.database.connection import get_database
from app.schemas.asset import (
    AssetCreate,
    AssetImportance,
    AssetListResponse,
    AssetResponse,
    AssetType,
    AssetUpdate,
)
from app.services import asset_service

router = APIRouter(prefix="/assets", tags=["Assets"])


@router.post(
    "",
    response_model=AssetResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_asset_endpoint(
    payload: AssetCreate,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(require_roles("client", "admin")),
) -> dict[str, Any]:
    """Register a client-provided authorized asset."""
    return asset_service.create_asset(db, payload, current_user)


@router.get("/business/{business_id}", response_model=AssetListResponse)
def list_business_assets_endpoint(
    business_id: str,
    search: str | None = Query(default=None),
    asset_type: AssetType | None = Query(default=None),
    importance: AssetImportance | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=100),
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """List client-registered assets with search, filtering, and pagination."""
    return asset_service.list_assets_by_business(
        db,
        business_id,
        current_user,
        search=search,
        asset_type=asset_type,
        importance=importance,
        page=page,
        page_size=page_size,
    )


@router.get("/{asset_id}", response_model=AssetResponse)
def get_asset_endpoint(
    asset_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Retrieve a single client-registered asset."""
    return asset_service.get_asset_by_id(db, asset_id, current_user)


@router.put("/{asset_id}", response_model=AssetResponse)
def update_asset_endpoint(
    asset_id: str,
    payload: AssetUpdate,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(require_roles("client", "admin")),
) -> dict[str, Any]:
    """Update a client-registered asset."""
    return asset_service.update_asset(db, asset_id, payload, current_user)


@router.delete("/{asset_id}")
def delete_asset_endpoint(
    asset_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(require_roles("client", "admin")),
) -> dict[str, str]:
    """Delete a client-registered asset."""
    asset_service.delete_asset(db, asset_id, current_user)
    return {"message": "Asset deleted successfully."}
