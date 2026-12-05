"""Collect everything a security report needs, from the current data.

The builder produces a plain ``SecurityReport`` object; the PDF, HTML and
CSV renderers only format it. Nothing in a report is invented: every number
and sentence comes from the database (scan evidence, NVD records, CISA KEV
data) or from the same risk logic the API and dashboard use.

Demo data is left out unless ``include_demo`` is set. When it is included,
``includes_demo`` is true and every renderer marks the report accordingly.
"""

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import __version__
from app.models.asset import Asset
from app.models.enums import DataSource, FindingStatus, ScanStatus
from app.models.scan import Scan
from app.models.scope import ScopeTarget
from app.models.vulnerability import Finding
from app.risk.explain import explain_finding
from app.risk.remediation import Recommendation, recommend
from app.risk.scoring import RiskLevel, RiskResult
from app.services import risk_service, vulnerability_service

RISK_LEVELS = [level.value for level in RiskLevel]
MAX_LINKS_PER_RECOMMENDATION = 5
MAX_CVES_PER_ACTION = 5


@dataclass
class ReportOptions:
    include_demo: bool = False
    organisation: str | None = None


@dataclass
class FindingDetail:
    finding: Finding
    risk: RiskResult
    explanation: list[str]
    recommendations: list[Recommendation]

    @property
    def is_demo(self) -> bool:
        return self.finding.source == DataSource.DEMO


@dataclass
class PriorityAction:
    """Open findings that one update would address: same asset, product and port."""

    action: str
    asset: Asset
    port: int
    protocol: str
    product: str
    version: str | None
    highest_score: float
    highest_level: str
    findings: int
    known_exploited: int
    cve_ids: list[str]
    more_cves: int
    is_demo: bool


@dataclass
class SecurityReport:
    generated_at: datetime
    app_version: str
    organisation: str | None
    includes_demo: bool
    excluded_demo_assets: int
    excluded_demo_findings: int

    scope: list[ScopeTarget]
    scans: list[Scan]
    assets: list[dict]
    open_findings: list[FindingDetail]
    priority_actions: list[PriorityAction]
    accepted_or_dismissed: list[Finding]
    all_findings: list[tuple[Finding, RiskResult]]
    resolved_count: int

    open_by_level: dict[str, int] = field(default_factory=dict)
    assets_by_level: dict[str, int] = field(default_factory=dict)
    known_exploited_open: int = 0
    medium_confidence_open: int = 0
    nvd_data_as_of: datetime | None = None

    @property
    def overall_level(self) -> str:
        """The level of the riskiest open finding, or none/not assessed."""
        if self.open_findings:
            return self.open_findings[0].risk.level.value
        if any(a["assessed"] for a in self.assets):
            return "none"
        return "not_assessed"

    @property
    def assets_assessed(self) -> int:
        return sum(1 for a in self.assets if a["assessed"])

    @property
    def assets_not_assessed(self) -> int:
        """Assets never assessed and without findings: nothing is known about them."""
        return sum(1 for a in self.assets if a["risk_level"] == "not_assessed")

    def summary_sentences(self) -> list[str]:
        """The executive summary, in plain language."""
        lines: list[str] = []
        total_assets = len(self.assets)
        if total_assets == 0:
            return ["No assets are recorded yet, so there is nothing to report on."]

        open_count = len(self.open_findings)
        if open_count:
            with_findings = len({d.finding.asset_id for d in self.open_findings})
            by_level = ", ".join(
                f"{self.open_by_level[level]} {level}"
                for level in RISK_LEVELS
                if self.open_by_level.get(level)
            )
            lines.append(
                f"{open_count} open vulnerabilit{'y was' if open_count == 1 else 'ies were'} "
                f"found on {with_findings} of {total_assets} assets ({by_level} risk)."
            )
        elif self.assets_assessed:
            lines.append("No open vulnerabilities were found on the assessed assets.")

        if self.known_exploited_open:
            lines.append(
                f"{self.known_exploited_open} of them "
                f"{'is' if self.known_exploited_open == 1 else 'are'} being actively exploited "
                "by attackers, according to CISA. These should be dealt with first."
            )
        if self.priority_actions:
            top = self.priority_actions[0]
            lines.append(f"The most important single action: {top.action}")
        if self.assets_not_assessed:
            lines.append(
                f"{self.assets_not_assessed} of {total_assets} assets have not been scanned and "
                "assessed, so their vulnerabilities are unknown."
            )
        if self.medium_confidence_open:
            lines.append(
                f"{self.medium_confidence_open} open finding"
                f"{' is' if self.medium_confidence_open == 1 else 's are'} based on version "
                "numbers that may not reflect back-ported fixes and should be verified."
            )
        return lines


def _is_demo(finding: Finding) -> bool:
    return finding.source == DataSource.DEMO or finding.asset.source == DataSource.DEMO


def build_report(db: Session, options: ReportOptions, now: datetime) -> SecurityReport:
    all_assets = list(db.scalars(select(Asset).order_by(Asset.id)))
    assets = [a for a in all_assets if options.include_demo or a.source != DataSource.DEMO]

    everything, _total = vulnerability_service.list_findings(db, limit=None, offset=0)
    findings = [f for f in everything if options.include_demo or not _is_demo(f)]
    excluded_findings = len(everything) - len(findings)

    open_ranked = risk_service.rank_by_risk([f for f in findings if f.status == FindingStatus.OPEN])
    assessed_ids = risk_service.assessed_asset_ids(db)
    per_asset: dict[int, list[tuple[Finding, RiskResult]]] = {a.id: [] for a in assets}
    for finding, result in open_ranked:
        per_asset[finding.asset_id].append((finding, result))
    asset_entries = [
        risk_service.asset_entry(a, a.id in assessed_ids, per_asset[a.id]) | {"asset": a}
        for a in assets
    ]
    asset_entries.sort(key=lambda e: (-(e["risk_score"] or -1), not e["assessed"], e["ip_address"]))

    details = [
        FindingDetail(f, r, explain_finding(f), _trim_links(recommend(f))) for f, r in open_ranked
    ]
    asset_levels = Counter(e["risk_level"] for e in asset_entries)
    open_levels = Counter(r.level.value for _f, r in open_ranked)
    fetched = [f.vulnerability.fetched_at for f in findings if f.vulnerability.fetched_at]

    scans = list(
        db.scalars(
            select(Scan).where(Scan.status == ScanStatus.COMPLETED).order_by(Scan.finished_at)
        )
    )

    return SecurityReport(
        generated_at=now,
        app_version=__version__,
        organisation=options.organisation,
        # Demo records were filtered out above unless asked for.
        includes_demo=any(a.source == DataSource.DEMO for a in assets)
        or any(_is_demo(f) for f in findings),
        excluded_demo_assets=len(all_assets) - len(assets),
        excluded_demo_findings=excluded_findings,
        scope=list(db.scalars(select(ScopeTarget).order_by(ScopeTarget.cidr))),
        scans=scans,
        assets=asset_entries,
        open_findings=details,
        priority_actions=_priority_actions(open_ranked),
        accepted_or_dismissed=[
            f
            for f in findings
            if f.status in (FindingStatus.ACCEPTED_RISK, FindingStatus.FALSE_POSITIVE)
        ],
        all_findings=risk_service.rank_by_risk(findings),
        resolved_count=sum(1 for f in findings if f.status == FindingStatus.RESOLVED),
        open_by_level={level: open_levels.get(level, 0) for level in RISK_LEVELS},
        assets_by_level={
            level: asset_levels.get(level, 0) for level in [*RISK_LEVELS, "none", "not_assessed"]
        },
        known_exploited_open=sum(1 for f, _r in open_ranked if f.vulnerability.known_exploited),
        medium_confidence_open=sum(1 for f, _r in open_ranked if f.confidence == "medium"),
        nvd_data_as_of=max(fetched) if fetched else None,
    )


def _trim_links(recommendations: list[Recommendation]) -> list[Recommendation]:
    for rec in recommendations:
        if len(rec.links) > MAX_LINKS_PER_RECOMMENDATION:
            rec.links = rec.links[:MAX_LINKS_PER_RECOMMENDATION]
    return recommendations


def _priority_actions(ranked: list[tuple[Finding, RiskResult]]) -> list[PriorityAction]:
    """Group open findings by the update that would fix them, riskiest first."""
    groups: dict[tuple, list[tuple[Finding, RiskResult]]] = {}
    for finding, result in ranked:  # already highest risk first
        key = (finding.asset_id, finding.port, finding.protocol, finding.product, finding.version)
        groups.setdefault(key, []).append((finding, result))

    actions = []
    for items in groups.values():
        first, top = items[0]
        asset = first.asset
        host = asset.hostname or asset.ip_address
        product = first.product or first.service_name or "the affected software"
        cves = [f.vulnerability.cve_id for f, _r in items]
        actions.append(
            PriorityAction(
                action=(
                    f"Update {product} on {host} (port {first.port}/{first.protocol}): "
                    f"addresses {len(items)} known vulnerabilit{'y' if len(items) == 1 else 'ies'}."
                ),
                asset=asset,
                port=first.port,
                protocol=first.protocol,
                product=product,
                version=first.version,
                highest_score=top.score,
                highest_level=top.level.value,
                findings=len(items),
                known_exploited=sum(1 for f, _r in items if f.vulnerability.known_exploited),
                cve_ids=cves[:MAX_CVES_PER_ACTION],
                more_cves=max(0, len(cves) - MAX_CVES_PER_ACTION),
                is_demo=any(_is_demo(f) for f, _r in items),
            )
        )
    return actions
