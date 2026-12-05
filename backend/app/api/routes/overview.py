"""Dashboard overview endpoint."""

from fastapi import APIRouter

from app.db.session import DbSession
from app.schemas.overview import OverviewRead
from app.services import overview_service

router = APIRouter(tags=["overview"])


@router.get("/overview", response_model=OverviewRead)
def get_overview(db: DbSession):
    """What data SecureStart holds, where it came from, and whether demo data is present."""
    return overview_service.overview(db)
