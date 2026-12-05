"""Authorized scope management and scope checks.

``is_in_scope`` is the safety gate for scanning: from Phase 2 onwards no
scan is started unless every target falls inside an effective scope entry.
"""

import ipaddress
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.exceptions import ConflictError, InvalidInputError, NotFoundError
from app.core.validators import IPNetwork, normalize_ip_address, parse_network
from app.models.scope import ScopeTarget
from app.schemas.scope import ScopeCreate, ScopeRead, ScopeUpdate


def to_read(target: ScopeTarget, now: datetime | None = None) -> ScopeRead:
    """Build the API representation, including computed fields."""
    now = now or datetime.now(UTC)
    network = ipaddress.ip_network(target.cidr)
    is_expired = target.expires_at is not None and target.expires_at <= now
    return ScopeRead.model_validate(
        {
            **{c.key: getattr(target, c.key) for c in ScopeTarget.__table__.columns},
            "num_addresses": network.num_addresses,
            "is_private": network.is_private,
            "is_expired": is_expired,
            "is_effective": target.is_active and not is_expired,
        }
    )


def create_scope(db: Session, data: ScopeCreate, max_addresses: int) -> ScopeTarget:
    try:
        network = parse_network(data.cidr, max_addresses)
    except ValueError as exc:
        raise InvalidInputError(str(exc)) from None

    cidr = str(network)
    if db.scalar(select(ScopeTarget.id).where(ScopeTarget.cidr == cidr)) is not None:
        raise ConflictError(f"{cidr} is already in the authorized scope")

    target = ScopeTarget(
        name=data.name,
        cidr=cidr,
        description=data.description,
        authorized_by=data.authorized_by,
        authorization_reference=data.authorization_reference,
        authorized_at=data.authorized_at or datetime.now(UTC),
        expires_at=data.expires_at,
        is_active=True,
    )
    db.add(target)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise ConflictError(f"{cidr} is already in the authorized scope") from None
    db.refresh(target)
    return target


def list_scope(db: Session) -> list[ScopeTarget]:
    return list(db.scalars(select(ScopeTarget).order_by(ScopeTarget.id)))


def get_scope(db: Session, scope_id: int) -> ScopeTarget:
    target = db.get(ScopeTarget, scope_id)
    if target is None:
        raise NotFoundError("Scope entry not found")
    return target


def update_scope(db: Session, scope_id: int, data: ScopeUpdate) -> ScopeTarget:
    target = get_scope(db, scope_id)
    changes = data.changes()
    expires_at = changes.get("expires_at")
    if expires_at is not None and expires_at <= target.authorized_at:
        raise InvalidInputError("expires_at must be later than authorized_at")
    for field, value in changes.items():
        setattr(target, field, value)
    db.commit()
    db.refresh(target)
    return target


def delete_scope(db: Session, scope_id: int) -> None:
    db.delete(get_scope(db, scope_id))
    db.commit()


def matching_scope(db: Session, ip_address: str) -> list[ScopeTarget]:
    """Effective (active, unexpired) scope entries that contain the address."""
    try:
        address = ipaddress.ip_address(normalize_ip_address(ip_address))
    except ValueError as exc:
        raise InvalidInputError(str(exc)) from None

    now = datetime.now(UTC)
    candidates = db.scalars(select(ScopeTarget).where(ScopeTarget.is_active.is_(True)))
    return [
        target
        for target in candidates
        if (target.expires_at is None or target.expires_at > now)
        and address in ipaddress.ip_network(target.cidr)
    ]


def effective_scope_containing(db: Session, network: IPNetwork) -> ScopeTarget | None:
    """The effective scope entry that contains the whole network, if any.

    A scan target must fit entirely inside one entry: partly authorized
    targets are refused.
    """
    now = datetime.now(UTC)
    candidates = db.scalars(
        select(ScopeTarget).where(ScopeTarget.is_active.is_(True)).order_by(ScopeTarget.id)
    )
    for target in candidates:
        if target.expires_at is not None and target.expires_at <= now:
            continue
        scope_network = ipaddress.ip_network(target.cidr)
        if scope_network.version == network.version and network.subnet_of(scope_network):
            return target
    return None


def is_in_scope(db: Session, ip_address: str) -> bool:
    return bool(matching_scope(db, ip_address))
