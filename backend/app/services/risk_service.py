"""Risk views over findings and assets.

Risk is calculated when it is read, not stored, so it always reflects the
current asset details (for example a changed criticality) and finding
status. Only ``open`` findings count towards an asset's risk; accepted risks
and false positives are reported separately.

An asset that has never had its services scanned and assessed is reported as
``not_assessed``: no findings does not mean no vulnerabilities.
"""

from collections import Counter

from sqlalchemy import exists, select
from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.models.enums import FindingStatus, JobStatus
from app.models.scan import ScanHost
from app.models.vulnerability import Assessment, Finding
from app.risk.explain import explain_finding
from app.risk.remediation import Recommendation, recommend
from app.risk.scoring import RiskInput, RiskLevel, RiskResult, score_finding
from app.services import asset_service, vulnerability_service

TOP_FINDINGS = 10
RISK_LEVELS = [level.value for level in RiskLevel]


def finding_risk(finding: Finding) -> RiskResult:
    vulnerability = finding.vulnerability
    return score_finding(
        RiskInput(
            cvss_score=vulnerability.cvss_score,
            severity=vulnerability.severity,
            known_exploited=vulnerability.known_exploited,
            asset_ip=finding.asset.ip_address,
            asset_criticality=finding.asset.criticality,
            port=finding.port,
            confidence=finding.confidence,
        )
    )


def finding_risk_detail(
    db: Session, finding_id: int
) -> tuple[Finding, RiskResult, list[str], list[Recommendation]]:
    finding = vulnerability_service.get_finding(db, finding_id)
    return finding, finding_risk(finding), explain_finding(finding), recommend(finding)


def rank_by_risk(findings: list[Finding]) -> list[tuple[Finding, RiskResult]]:
    scored = [(finding, finding_risk(finding)) for finding in findings]
    scored.sort(key=lambda pair: (-pair[1].score, pair[0].id))
    return scored


def _open_findings(db: Session, asset_id: int | None = None) -> list[Finding]:
    findings, _total = vulnerability_service.list_findings(
        db, limit=None, offset=0, status=FindingStatus.OPEN, asset_id=asset_id
    )
    return findings


def _assessed_asset_ids(db: Session) -> set[int]:
    """Assets whose services were scanned and assessed at least once."""
    completed = exists().where(
        Assessment.scan_id == ScanHost.scan_id, Assessment.status == JobStatus.COMPLETED
    )
    rows = db.scalars(select(ScanHost.asset_id).where(ScanHost.asset_id.is_not(None), completed))
    return set(rows)


def asset_risk(db: Session, asset_id: int) -> dict:
    asset = asset_service.get_asset(db, asset_id)
    assessed = asset_id in _assessed_asset_ids(db)
    ranked = rank_by_risk(_open_findings(db, asset_id))
    return _asset_entry(asset, assessed, ranked) | {
        "top_findings": [_finding_entry(f, r) for f, r in ranked[:TOP_FINDINGS]],
    }


def _asset_entry(asset: Asset, assessed: bool, ranked: list[tuple[Finding, RiskResult]]) -> dict:
    counts = Counter(result.level.value for _f, result in ranked)
    if ranked:
        risk_level = ranked[0][1].level.value
    else:
        risk_level = "none" if assessed else "not_assessed"
    return {
        "asset_id": asset.id,
        "ip_address": asset.ip_address,
        "hostname": asset.hostname,
        "criticality": asset.criticality,
        "source": asset.source,
        "assessed": assessed,
        "risk_level": risk_level,
        "risk_score": ranked[0][1].score if ranked else None,
        "open_findings": len(ranked),
        "open_by_risk_level": {level: counts.get(level, 0) for level in RISK_LEVELS},
        "known_exploited_open": sum(1 for f, _r in ranked if f.vulnerability.known_exploited),
    }


def _finding_entry(finding: Finding, result: RiskResult) -> dict:
    vulnerability = finding.vulnerability
    return {
        "finding_id": finding.id,
        "asset_id": finding.asset_id,
        "asset_ip": finding.asset.ip_address,
        "asset_hostname": finding.asset.hostname,
        "source": finding.source,
        "cve_id": vulnerability.cve_id,
        "severity": vulnerability.severity,
        "cvss_score": vulnerability.cvss_score,
        "known_exploited": vulnerability.known_exploited,
        "port": finding.port,
        "protocol": finding.protocol,
        "product": finding.product,
        "confidence": finding.confidence,
        "risk_score": result.score,
        "risk_level": result.level,
    }


def risk_summary(db: Session) -> dict:
    """Organisation-wide view: what to fix first, and which assets need attention."""
    assets = list(db.scalars(select(Asset).order_by(Asset.id)))
    assessed_ids = _assessed_asset_ids(db)
    ranked = rank_by_risk(_open_findings(db))

    per_asset: dict[int, list[tuple[Finding, RiskResult]]] = {a.id: [] for a in assets}
    for finding, result in ranked:
        per_asset[finding.asset_id].append((finding, result))
    asset_entries = [_asset_entry(a, a.id in assessed_ids, per_asset[a.id]) for a in assets]

    asset_levels = Counter(entry["risk_level"] for entry in asset_entries)
    finding_levels = Counter(result.level.value for _f, result in ranked)
    status_counts = Counter(status for status in db.scalars(select(Finding.status)))
    riskiest = sorted(
        (e for e in asset_entries if e["risk_score"] is not None),
        key=lambda e: (-e["risk_score"], -e["open_findings"], e["asset_id"]),
    )

    return {
        "assets_total": len(assets),
        "assets_assessed": sum(1 for e in asset_entries if e["assessed"]),
        "assets_by_risk_level": {
            level: asset_levels.get(level, 0) for level in [*RISK_LEVELS, "none", "not_assessed"]
        },
        "open_findings": len(ranked),
        "open_findings_by_risk_level": {lvl: finding_levels.get(lvl, 0) for lvl in RISK_LEVELS},
        "known_exploited_open": sum(1 for f, _r in ranked if f.vulnerability.known_exploited),
        "findings_by_status": {s.value: status_counts.get(s, 0) for s in FindingStatus},
        "top_findings": [_finding_entry(f, r) for f, r in ranked[:TOP_FINDINGS]],
        "riskiest_assets": riskiest[:TOP_FINDINGS],
    }
