from typing import Any

from fastapi import APIRouter, Depends, status
from pymongo.database import Database

from app.authorization.permissions import get_current_user, require_roles
from app.database.connection import get_database
from app.schemas.business import (
    BusinessCreate,
    BusinessResponse,
    BusinessUpdate,
)
from app.services import business_service

router = APIRouter(prefix="/businesses", tags=["Businesses"])


@router.post(
    "",
    response_model=BusinessResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_business_endpoint(
    payload: BusinessCreate,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(require_roles("client", "admin")),
) -> dict[str, Any]:
    """Create a business profile for the client (or specified owner if Admin)."""
    return business_service.create_business(db, payload, current_user)


@router.get("", response_model=list[BusinessResponse])
def list_businesses_endpoint(
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> list[dict[str, Any]]:
    """List businesses scoped to the caller's role (Admin, Client owner, or Assigned Analyst)."""
    return business_service.list_businesses(db, current_user)


@router.get("/{business_id}", response_model=BusinessResponse)
def get_business_endpoint(
    business_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Retrieve a single business profile after RBAC/ownership verification."""
    return business_service.get_business_by_id(db, business_id, current_user)


@router.put("/{business_id}", response_model=BusinessResponse)
def update_business_endpoint(
    business_id: str,
    payload: BusinessUpdate,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(require_roles("client", "admin")),
) -> dict[str, Any]:
    """Update a business profile (owning client or admin only)."""
    return business_service.update_business(
        db, business_id, payload, current_user
    )


@router.delete("/{business_id}")
def delete_business_endpoint(
    business_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(require_roles("client", "admin")),
) -> dict[str, str]:
    """Delete a business profile and its domains/assets (owning client or admin only)."""
    business_service.delete_business(db, business_id, current_user)
    return {"message": "Business profile deleted successfully."}
