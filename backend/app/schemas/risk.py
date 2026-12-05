"""Response schemas for risk assessment."""

from pydantic import Field

from app.models.enums import Confidence, Criticality, DataSource, Severity
from app.risk.scoring import RiskLevel
from app.schemas.common import OutputModel
from app.schemas.vulnerability import FindingRead


class RiskFactorRead(OutputModel):
    name: str
    effect: str = Field(description="How this factor changed the score, e.g. 'x1.2' or '+20'.")
    explanation: str


class RecommendationRead(OutputModel):
    priority: int = Field(description="1 = do first.")
    action: str
    detail: str
    basis: str = Field(
        description="Source: cisa_kev, nvd_reference, scan_evidence or general_practice."
    )
    links: list[str]


class FindingRiskRead(OutputModel):
    finding: FindingRead
    risk_score: float = Field(description="0-100.")
    risk_level: RiskLevel
    factors: list[RiskFactorRead]
    explanation: list[str] = Field(description="Why this finding matters, in plain language.")
    recommendations: list[RecommendationRead]


class RiskFindingSummary(OutputModel):
    finding_id: int
    asset_id: int
    asset_ip: str
    asset_hostname: str | None
    source: DataSource = Field(description="'demo' marks demonstration data, not a real result.")
    cve_id: str
    severity: Severity
    cvss_score: float | None
    known_exploited: bool
    port: int
    protocol: str
    product: str | None
    confidence: Confidence
    risk_score: float
    risk_level: RiskLevel


class AssetRiskSummary(OutputModel):
    asset_id: int
    ip_address: str
    hostname: str | None
    criticality: Criticality
    source: DataSource
    assessed: bool = Field(description="Services have been scanned and assessed at least once.")
    risk_level: str = Field(
        description="Highest open finding's level; 'none' if assessed with no open findings; "
        "'not_assessed' if never assessed."
    )
    risk_score: float | None
    open_findings: int
    open_by_risk_level: dict[str, int]
    known_exploited_open: int


class AssetRiskRead(AssetRiskSummary):
    top_findings: list[RiskFindingSummary]


class RiskSummaryRead(OutputModel):
    assets_total: int
    assets_assessed: int
    assets_by_risk_level: dict[str, int]
    open_findings: int
    open_findings_by_risk_level: dict[str, int]
    known_exploited_open: int
    findings_by_status: dict[str, int]
    top_findings: list[RiskFindingSummary]
    riskiest_assets: list[AssetRiskSummary]
