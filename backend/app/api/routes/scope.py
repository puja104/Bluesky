"""Authorized scope endpoints: the networks you are allowed to scan."""

from typing import Annotated

from fastapi import APIRouter, Query, status

from app.api.deps import AppSettings
from app.core.validators import normalize_ip_address
from app.db.session import DbSession
from app.schemas.scope import ScopeCheck, ScopeCreate, ScopeRead, ScopeUpdate
from app.services import scope_service

router = APIRouter(prefix="/scope", tags=["scope"])


@router.post("", response_model=ScopeRead, status_code=status.HTTP_201_CREATED)
def create_scope(data: ScopeCreate, db: DbSession, settings: AppSettings) -> ScopeRead:
    """Register a network you own or are authorized to assess."""
    target = scope_service.create_scope(db, data, settings.max_scope_addresses)
    return scope_service.to_read(target)


@router.get("", response_model=list[ScopeRead])
def list_scope(db: DbSession) -> list[ScopeRead]:
    return [scope_service.to_read(t) for t in scope_service.list_scope(db)]


@router.get("/check", response_model=ScopeCheck)
def check_scope(
    db: DbSession,
    ip: Annotated[str, Query(max_length=45, description="IP address to check")],
) -> ScopeCheck:
    """Check whether an IP address is inside an active, unexpired scope entry."""
    matches = scope_service.matching_scope(db, ip)
    return ScopeCheck(
        ip_address=normalize_ip_address(ip),
        in_scope=bool(matches),
        matching_scope_ids=[t.id for t in matches],
    )


@router.get("/{scope_id}", response_model=ScopeRead)
def get_scope(scope_id: int, db: DbSession) -> ScopeRead:
    return scope_service.to_read(scope_service.get_scope(db, scope_id))


@router.patch("/{scope_id}", response_model=ScopeRead)
def update_scope(scope_id: int, data: ScopeUpdate, db: DbSession) -> ScopeRead:
    """Edit the name, description, active flag or expiry date.

    The network range and authorization details cannot be changed; create a
    new entry instead, so the authorization history stays accurate.
    """
    return scope_service.to_read(scope_service.update_scope(db, scope_id, data))


@router.delete("/{scope_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_scope(scope_id: int, db: DbSession) -> None:
    scope_service.delete_scope(db, scope_id)
