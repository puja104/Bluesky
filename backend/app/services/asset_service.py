"""Asset inventory operations."""

from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.exceptions import ConflictError, NotFoundError
from app.models.asset import Asset
from app.models.enums import Criticality, DataSource, DeviceType
from app.schemas.asset import AssetCreate, AssetUpdate


def create_asset(db: Session, data: AssetCreate, source: DataSource = DataSource.MANUAL) -> Asset:
    """Add an asset. API callers always get ``manual``; other sources are
    set only by internal code (scans, demo seeding)."""
    if db.scalar(select(Asset.id).where(Asset.ip_address == data.ip_address)) is not None:
        raise ConflictError(f"An asset with IP address {data.ip_address} already exists")

    asset = Asset(**data.model_dump(), source=source)
    db.add(asset)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise ConflictError(f"An asset with IP address {data.ip_address} already exists") from None
    db.refresh(asset)
    return asset


def list_assets(
    db: Session,
    *,
    limit: int,
    offset: int,
    search: str | None = None,
    device_type: DeviceType | None = None,
    criticality: Criticality | None = None,
    source: DataSource | None = None,
) -> tuple[list[Asset], int]:
    """Return one page of assets matching the filters, and the total count."""
    query = select(Asset)
    if search:
        # autoescape stops % and _ in user input acting as SQL wildcards.
        query = query.where(
            or_(
                Asset.ip_address.contains(search, autoescape=True),
                Asset.hostname.contains(search.lower(), autoescape=True),
            )
        )
    if device_type is not None:
        query = query.where(Asset.device_type == device_type)
    if criticality is not None:
        query = query.where(Asset.criticality == criticality)
    if source is not None:
        query = query.where(Asset.source == source)

    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    items = db.scalars(query.order_by(Asset.id).limit(limit).offset(offset))
    return list(items), total


def get_asset(db: Session, asset_id: int) -> Asset:
    asset = db.get(Asset, asset_id)
    if asset is None:
        raise NotFoundError("Asset not found")
    return asset


def update_asset(db: Session, asset_id: int, data: AssetUpdate) -> Asset:
    asset = get_asset(db, asset_id)
    for field, value in data.changes().items():
        setattr(asset, field, value)
    db.commit()
    db.refresh(asset)
    return asset


def delete_asset(db: Session, asset_id: int) -> None:
    db.delete(get_asset(db, asset_id))
    db.commit()
