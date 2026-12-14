from typing import Any

from fastapi import APIRouter, Depends, status
from pymongo.database import Database

from app.authorization.permissions import require_roles
from app.database.connection import get_database
from app.services import demo_seed_service

router = APIRouter(prefix="/demo", tags=["Demo Environment"])


@router.post("/seed", status_code=status.HTTP_200_OK)
def seed_demo_environment_endpoint(
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(require_roles("client", "admin")),
) -> dict[str, Any]:
    """Idempotently seed all 5 synthetic demo businesses for the signed-in user."""
    return demo_seed_service.seed_demo_environment(db, current_user)


@router.delete("/seed", status_code=status.HTTP_200_OK)
def clear_demo_environment_endpoint(
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(require_roles("client", "admin")),
) -> dict[str, Any]:
    """Remove only the signed-in user's own is_demo=True records."""
    return demo_seed_service.clear_demo_environment(db, current_user)
