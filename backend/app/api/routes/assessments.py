"""Vulnerability assessment endpoints."""

from typing import Annotated

from fastapi import APIRouter, Query, Request, status

from app.db.session import DbSession
from app.schemas.common import Page
from app.schemas.vulnerability import AssessmentCreate, AssessmentRead
from app.services import vulnerability_service

router = APIRouter(prefix="/assessments", tags=["vulnerability assessment"])


@router.post("", response_model=AssessmentRead, status_code=status.HTTP_202_ACCEPTED)
def create_assessment(data: AssessmentCreate, request: Request, db: DbSession):
    """Match the services found by a scan against known vulnerabilities (NVD).

    Runs in the background; poll ``GET /assessments/{id}`` for progress.
    """
    assessment = vulnerability_service.create_assessment(db, data.scan_id)
    state = request.app.state
    state.assessment_executor.submit(
        vulnerability_service.execute_assessment,
        state.session_factory,
        assessment.id,
        state.nvd_client,
        state.settings,
    )
    db.refresh(assessment)
    return assessment


@router.get("", response_model=Page[AssessmentRead])
def list_assessments(
    db: DbSession,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    scan_id: Annotated[int | None, Query(ge=1)] = None,
):
    items, total = vulnerability_service.list_assessments(
        db, limit=limit, offset=offset, scan_id=scan_id
    )
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.get("/{assessment_id}", response_model=AssessmentRead)
def get_assessment(assessment_id: int, db: DbSession):
    return vulnerability_service.get_assessment(db, assessment_id)
