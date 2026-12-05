"""Asset inventory endpoints."""

from typing import Annotated

from fastapi import APIRouter, Query, status

from app.db.session import DbSession
from app.models.enums import Criticality, DataSource, DeviceType
from app.schemas.asset import AssetCreate, AssetRead, AssetUpdate
from app.schemas.common import Page
from app.schemas.scan import AssetServices
from app.services import asset_service, scan_service

router = APIRouter(prefix="/assets", tags=["assets"])


@router.post("", response_model=AssetRead, status_code=status.HTTP_201_CREATED)
def create_asset(data: AssetCreate, db: DbSession):
    """Add an asset by hand. Its source is recorded as ``manual``."""
    return asset_service.create_asset(db, data)


@router.get("", response_model=Page[AssetRead])
def list_assets(
    db: DbSession,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    search: Annotated[
        str | None, Query(max_length=253, description="Part of an IP address or hostname")
    ] = None,
    device_type: DeviceType | None = None,
    criticality: Criticality | None = None,
    source: DataSource | None = None,
):
    items, total = asset_service.list_assets(
        db,
        limit=limit,
        offset=offset,
        search=search.strip() if search else None,
        device_type=device_type,
        criticality=criticality,
        source=source,
    )
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.get("/{asset_id}", response_model=AssetRead)
def get_asset(asset_id: int, db: DbSession):
    return asset_service.get_asset(db, asset_id)


@router.patch("/{asset_id}", response_model=AssetRead)
def update_asset(asset_id: int, data: AssetUpdate, db: DbSession):
    """Edit an asset's details. The IP address and source cannot be changed."""
    return asset_service.update_asset(db, asset_id, data)


@router.delete("/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_asset(asset_id: int, db: DbSession) -> None:
    asset_service.delete_asset(db, asset_id)


@router.get("/{asset_id}/services", response_model=AssetServices)
def get_asset_services(asset_id: int, db: DbSession):
    """Ports and services found on this asset by its most recent port scan."""
    asset_service.get_asset(db, asset_id)
    host = scan_service.latest_services_for_asset(db, asset_id)
    if host is None:
        return AssetServices(asset_id=asset_id, scan_id=None, scanned_at=None, ports=[])
    return AssetServices(
        asset_id=asset_id,
        scan_id=host.scan_id,
        scanned_at=host.scan.finished_at,
        ports=host.ports,
    )
