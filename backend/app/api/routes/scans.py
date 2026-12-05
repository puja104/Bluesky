"""Network scanning endpoints."""

from typing import Annotated

from fastapi import APIRouter, Query, Request, status

from app.api.deps import AppSettings
from app.db.session import DbSession
from app.models.enums import ScanStatus
from app.scanning.profiles import COMMON_ARGS, PROFILES
from app.schemas.common import Page
from app.schemas.scan import EngineRead, ProfileRead, ScanCreate, ScanDetail, ScanRead
from app.services import scan_service

router = APIRouter(prefix="/scans", tags=["scans"])


@router.post("", response_model=ScanRead, status_code=status.HTTP_202_ACCEPTED)
def create_scan(data: ScanCreate, request: Request, db: DbSession, settings: AppSettings):
    """Start a scan of a target inside the authorized scope.

    Returns immediately with status ``pending``; poll ``GET /scans/{id}``
    for progress and results.
    """
    state = request.app.state
    scan = scan_service.create_scan(db, data, settings, state.scan_runner)
    state.scan_executor.submit(
        scan_service.execute_scan, state.session_factory, scan.id, state.scan_runner, settings
    )
    db.refresh(scan)
    return scan


@router.get("", response_model=Page[ScanRead])
def list_scans(
    db: DbSession,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    status: ScanStatus | None = None,
):
    items, total = scan_service.list_scans(db, limit=limit, offset=offset, status=status)
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.get("/profiles", response_model=list[ProfileRead])
def list_profiles():
    """The available scan profiles and the exact Nmap arguments each one uses."""
    return [
        ProfileRead(
            name=spec.name,
            title=spec.title,
            description=spec.description,
            nmap_arguments=[*spec.args, *COMMON_ARGS],
            detects_services=spec.detects_services,
        )
        for spec in PROFILES.values()
    ]


@router.get("/engine", response_model=EngineRead)
def engine_status(request: Request):
    """Whether Nmap is installed on the server, and its version."""
    info = request.app.state.scan_runner.info()
    return EngineRead(available=info.available, version=info.version)


@router.get("/{scan_id}", response_model=ScanDetail)
def get_scan(scan_id: int, db: DbSession):
    """A scan with every host found and its ports and services."""
    return scan_service.get_scan(db, scan_id, with_results=True)


@router.delete("/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_scan(scan_id: int, db: DbSession) -> None:
    """Delete a finished scan and its results. Assets in the inventory are kept."""
    scan_service.delete_scan(db, scan_id)
