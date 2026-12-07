from typing import Any

from fastapi import APIRouter, Depends, status
from pymongo.database import Database

from app.authorization.permissions import get_current_user, require_roles
from app.database.connection import get_database
from app.schemas.domain import (
    DomainCreate,
    DomainResponse,
    DomainUpdate,
    DomainVerifyResponse,
)
from app.services import domain_service

router = APIRouter(prefix="/domains", tags=["Domains"])


@router.post(
    "",
    response_model=DomainResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_domain_endpoint(
    payload: DomainCreate,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(require_roles("client", "admin")),
) -> dict[str, Any]:
    """Add an authorized domain to a business (starts unverified with DNS TXT token)."""
    return domain_service.create_domain(db, payload, current_user)


@router.get("/business/{business_id}", response_model=list[DomainResponse])
def list_business_domains_endpoint(
    business_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> list[dict[str, Any]]:
    """List domains for an accessible business."""
    return domain_service.list_domains_by_business(db, business_id, current_user)


@router.get("/{domain_id}", response_model=DomainResponse)
def get_domain_endpoint(
    domain_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Get a single domain record after ownership/assignment check."""
    return domain_service.get_domain_by_id(db, domain_id, current_user)


@router.put("/{domain_id}", response_model=DomainResponse)
def update_domain_endpoint(
    domain_id: str,
    payload: DomainUpdate,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(require_roles("client", "admin")),
) -> dict[str, Any]:
    """Update a domain record (changing domain_name resets verification)."""
    return domain_service.update_domain(db, domain_id, payload, current_user)


@router.post("/{domain_id}/verify", response_model=DomainVerifyResponse)
def verify_domain_endpoint(
    domain_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(require_roles("client", "admin")),
) -> dict[str, Any]:
    """Verify domain ownership by querying live DNS TXT records."""
    return domain_service.verify_domain_dns_txt(db, domain_id, current_user)


@router.delete("/{domain_id}")
def delete_domain_endpoint(
    domain_id: str,
    db: Database = Depends(get_database),
    current_user: dict[str, Any] = Depends(require_roles("client", "admin")),
) -> dict[str, str]:
    """Delete a non-primary domain."""
    domain_service.delete_domain(db, domain_id, current_user)
    return {"message": "Domain removed successfully."}
