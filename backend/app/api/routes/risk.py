"""Risk assessment endpoints."""

from fastapi import APIRouter

from app.db.session import DbSession
from app.schemas.risk import AssetRiskRead, FindingRiskRead, RiskSummaryRead
from app.services import risk_service

router = APIRouter(tags=["risk"])


@router.get("/findings/{finding_id}/risk", response_model=FindingRiskRead)
def get_finding_risk(finding_id: int, db: DbSession):
    """Risk score with its factors, why the finding matters, and what to do about it."""
    finding, result, explanation, recommendations = risk_service.finding_risk_detail(db, finding_id)
    return {
        "finding": finding,
        "risk_score": result.score,
        "risk_level": result.level,
        "factors": result.factors,
        "explanation": explanation,
        "recommendations": recommendations,
    }


@router.get("/assets/{asset_id}/risk", response_model=AssetRiskRead)
def get_asset_risk(asset_id: int, db: DbSession):
    """The asset's overall risk and its highest-risk open findings."""
    return risk_service.asset_risk(db, asset_id)


@router.get("/risk/summary", response_model=RiskSummaryRead)
def get_risk_summary(db: DbSession):
    """Organisation-wide risk: counts, what to fix first and the riskiest assets."""
    return risk_service.risk_summary(db)
