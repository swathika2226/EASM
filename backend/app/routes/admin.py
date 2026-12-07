from typing import Any

from fastapi import APIRouter, Depends, Query, status
from pymongo.database import Database

from app.authorization.permissions import require_roles
from app.database.connection import get_database
from app.schemas.admin import (
    AdminOverviewResponse,
    AnalystAssignmentRequest,
    AnalystSummaryResponse,
    PaginatedAuditLogsResponse,
)
from app.schemas.business import BusinessResponse
from app.schemas.user import (
    UserCreate,
    UserResponse,
    UserRole,
    UserRoleUpdate,
    UserStatusUpdate,
)
from app.services import admin_service, health_service

router = APIRouter(
    prefix="/admin",
    tags=["Admin"],
    dependencies=[Depends(require_roles("admin"))],
)


@router.get("/overview", response_model=AdminOverviewResponse)
def admin_overview_endpoint(
    db: Database = Depends(get_database),
) -> dict[str, Any]:
    """Return real database counts across users, businesses, domains, assets, findings, and scans."""
    return admin_service.get_admin_overview(db)


@router.get("/users", response_model=list[UserResponse])
def admin_list_users_endpoint(
    role: UserRole | None = Query(default=None),
    search: str | None = Query(default=None),
    db: Database = Depends(get_database),
) -> list[dict[str, Any]]:
    """List platform users (Admin only)."""
    return admin_service.list_users(db, role=role, search=search)


@router.post(
    "/users",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
)
def admin_create_user_endpoint(
    payload: UserCreate,
    db: Database = Depends(get_database),
    admin_user: dict[str, Any] = Depends(require_roles("admin")),
) -> dict[str, Any]:
    """Create a user with any valid role (Admin only)."""
    return admin_service.create_user_by_admin(db, payload, admin_user)


@router.get("/users/{user_id}", response_model=UserResponse)
def admin_get_user_endpoint(
    user_id: str,
    db: Database = Depends(get_database),
) -> dict[str, Any]:
    """Inspect a single platform user (Admin only)."""
    return admin_service.get_user_detail(db, user_id)


@router.patch("/users/{user_id}/role", response_model=UserResponse)
def admin_update_user_role_endpoint(
    user_id: str,
    payload: UserRoleUpdate,
    db: Database = Depends(get_database),
    admin_user: dict[str, Any] = Depends(require_roles("admin")),
) -> dict[str, Any]:
    """Update a user's role (Admin only)."""
    return admin_service.update_user_role(db, user_id, payload.role, admin_user)


@router.patch("/users/{user_id}/status", response_model=UserResponse)
def admin_update_user_status_endpoint(
    user_id: str,
    payload: UserStatusUpdate,
    db: Database = Depends(get_database),
    admin_user: dict[str, Any] = Depends(require_roles("admin")),
) -> dict[str, Any]:
    """Activate or deactivate a user account (Admin only)."""
    return admin_service.update_user_status(
        db, user_id, payload.is_active, admin_user
    )


@router.get("/businesses", response_model=list[BusinessResponse])
def admin_list_businesses_endpoint(
    db: Database = Depends(get_database),
) -> list[dict[str, Any]]:
    """List all client businesses (Admin only)."""
    return admin_service.list_all_businesses(db)


@router.post(
    "/businesses/{business_id}/assign-analyst",
    response_model=BusinessResponse,
)
def admin_assign_analyst_endpoint(
    business_id: str,
    payload: AnalystAssignmentRequest,
    db: Database = Depends(get_database),
    admin_user: dict[str, Any] = Depends(require_roles("admin")),
) -> dict[str, Any]:
    """Assign Security Analyst(s) to a business workspace (Admin only)."""
    return admin_service.assign_analysts_to_business(
        db, business_id, payload.analyst_ids, admin_user
    )


@router.get("/analysts", response_model=list[AnalystSummaryResponse])
def admin_list_analysts_endpoint(
    db: Database = Depends(get_database),
) -> list[dict[str, Any]]:
    """List Security Analysts with real assignment and workload counts (Admin only)."""
    return admin_service.list_analysts_with_workload(db)


@router.get("/scans")
def admin_list_scans_endpoint(
    db: Database = Depends(get_database),
) -> list[dict[str, Any]]:
    """List scan job overview records (Admin only)."""
    return admin_service.list_scans(db)


@router.get("/audit-logs", response_model=PaginatedAuditLogsResponse)
def admin_audit_logs_endpoint(
    action: str | None = Query(default=None),
    resource_type: str | None = Query(default=None),
    actor_role: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    db: Database = Depends(get_database),
) -> dict[str, Any]:
    """View non-sensitive system and user audit logs (Admin only)."""
    return admin_service.list_audit_logs(
        db,
        action=action,
        resource_type=resource_type,
        actor_role=actor_role,
        page=page,
        page_size=page_size,
    )


@router.get("/system-health")
def admin_system_health_endpoint() -> dict[str, Any]:
    """System health monitoring endpoint (Admin only)."""
    return health_service.get_health_status()
