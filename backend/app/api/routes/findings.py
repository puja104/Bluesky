"""Vulnerability findings and CVE details."""

from typing import Annotated, Literal

from fastapi import APIRouter, Path, Query

from app.db.session import DbSession
from app.models.enums import FindingStatus, Severity
from app.schemas.common import Page
from app.schemas.vulnerability import FindingRead, FindingUpdate, VulnerabilityRead
from app.services import risk_service, vulnerability_service

router = APIRouter(tags=["findings"])

CVE_PATTERN = r"^(?i:CVE)-\d{4}-\d{4,}$"


@router.get("/findings", response_model=Page[FindingRead])
def list_findings(
    db: DbSession,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    status: FindingStatus | None = None,
    severity: Severity | None = None,
    asset_id: Annotated[int | None, Query(ge=1)] = None,
    known_exploited: bool | None = None,
    cve_id: Annotated[str | None, Query(pattern=CVE_PATTERN)] = None,
    sort: Literal["severity", "risk"] = "severity",
):
    """Findings with their risk score.

    ``sort=severity`` (default): NVD severity, then known-exploited, then CVSS.
    ``sort=risk``: SecureStart's risk score, highest first.
    """
    by_risk = sort == "risk"
    items, total = vulnerability_service.list_findings(
        db,
        limit=None if by_risk else limit,
        offset=0 if by_risk else offset,
        status=status,
        severity=severity,
        asset_id=asset_id,
        known_exploited=known_exploited,
        cve_id=cve_id,
    )
    ranked = (
        risk_service.rank_by_risk(items)[offset : offset + limit]
        if by_risk
        else [(f, risk_service.finding_risk(f)) for f in items]
    )
    return {
        "items": [_with_risk(finding, result) for finding, result in ranked],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


def _with_risk(finding, result) -> FindingRead:
    return FindingRead.model_validate(finding).model_copy(
        update={"risk_score": result.score, "risk_level": result.level.value}
    )


@router.get("/findings/{finding_id}", response_model=FindingRead)
def get_finding(finding_id: int, db: DbSession):
    finding = vulnerability_service.get_finding(db, finding_id)
    return _with_risk(finding, risk_service.finding_risk(finding))


@router.patch("/findings/{finding_id}", response_model=FindingRead)
def update_finding(finding_id: int, data: FindingUpdate, db: DbSession):
    """Change a finding's status. ``accepted_risk`` and ``false_positive``
    require a ``status_note`` explaining why."""
    finding = vulnerability_service.update_finding(db, finding_id, data)
    return _with_risk(finding, risk_service.finding_risk(finding))


@router.get("/vulnerabilities/{cve_id}", response_model=VulnerabilityRead)
def get_vulnerability(cve_id: Annotated[str, Path(pattern=CVE_PATTERN)], db: DbSession):
    """Details of a CVE that has been matched in an assessment."""
    return vulnerability_service.get_vulnerability(db, cve_id)
