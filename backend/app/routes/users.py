from typing import Any

from fastapi import APIRouter, Depends
from pymongo.database import Database

from app.authorization.permissions import get_current_user
from app.database.connection import get_database
from app.schemas.user import UserResponse, UserUpdate
from app.services import user_service

router = APIRouter(prefix="/users", tags=["Users"])


@router.get("/me", response_model=UserResponse)
def get_my_user_endpoint(
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Return the authenticated user's profile."""
    return current_user


@router.get("/{user_id}", response_model=UserResponse)
def get_user_endpoint(
    user_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Retrieve a user record (self or admin only; never exposes password_hash)."""
    return user_service.get_user_by_id(db, user_id, current_user)


@router.put("/{user_id}", response_model=UserResponse)
def update_user_endpoint(
    user_id: str,
    payload: UserUpdate,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Update a user's display name or organization (self or admin only)."""
    return user_service.update_user(db, user_id, payload, current_user)
