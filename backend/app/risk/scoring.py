"""Risk scoring.

A finding's risk score (0-100) starts from the CVE's CVSS score and is
adjusted for the context SecureStart knows about. Every adjustment is
returned as a ``RiskFactor``, so the score can always be explained.

    risk = CVSS x 10
           x asset criticality factor
           x exposure factor (internet-facing address, remote-access port)
           x evidence confidence factor
           + bonus if attackers are known to exploit the CVE
    clamped to 0-100

The weights below are SecureStart's own, chosen to rank work for a small
business sensibly; they are documented in docs/features/risk.md. They are
not an industry standard.
"""

import ipaddress
from dataclasses import dataclass, field
from enum import StrEnum

from app.models.enums import Confidence, Criticality, Severity


class RiskLevel(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


# Score used when NVD has not published a CVSS score yet: treated as
# medium until scored, and the factor list says so.
UNSCORED_BASE = 50.0

CRITICALITY_FACTORS = {
    Criticality.CRITICAL: 1.25,
    Criticality.HIGH: 1.1,
    Criticality.MEDIUM: 1.0,
    Criticality.LOW: 0.85,
}
INTERNET_FACING_FACTOR = 1.2
REMOTE_ACCESS_FACTOR = 1.1
MEDIUM_CONFIDENCE_FACTOR = 0.85
KNOWN_EXPLOITED_BONUS = 20.0

# The same bands as CVSS severity (x10), so a finding with no adjustments
# gets the same level as NVD's severity; context then moves it up or down.
LEVEL_THRESHOLDS = (
    (90.0, RiskLevel.CRITICAL),
    (70.0, RiskLevel.HIGH),
    (40.0, RiskLevel.MEDIUM),
    (0.0, RiskLevel.LOW),
)

# Services that give remote control of a system, or direct access to data,
# and are common targets when exposed.
REMOTE_ACCESS_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    139: "NetBIOS/SMB",
    445: "SMB file sharing",
    1433: "Microsoft SQL Server",
    3306: "MySQL",
    3389: "Remote Desktop (RDP)",
    5432: "PostgreSQL",
    5900: "VNC",
    5985: "Windows Remote Management",
    5986: "Windows Remote Management",
    6379: "Redis",
    9200: "Elasticsearch",
    11211: "Memcached",
    27017: "MongoDB",
}


@dataclass(frozen=True)
class RiskInput:
    cvss_score: float | None
    severity: Severity
    known_exploited: bool
    asset_ip: str
    asset_criticality: Criticality
    port: int
    confidence: Confidence


@dataclass(frozen=True)
class RiskFactor:
    name: str
    effect: str  # e.g. "x1.2" or "+20"
    explanation: str


@dataclass
class RiskResult:
    score: float
    level: RiskLevel
    factors: list[RiskFactor] = field(default_factory=list)


def score_finding(data: RiskInput) -> RiskResult:
    factors: list[RiskFactor] = []

    if data.cvss_score is not None:
        score = data.cvss_score * 10
        factors.append(
            RiskFactor(
                "CVSS base score",
                f"{score:.0f}",
                f"NVD rates this CVE {data.cvss_score} out of 10 ({data.severity}).",
            )
        )
    else:
        score = UNSCORED_BASE
        factors.append(
            RiskFactor(
                "Not yet scored",
                f"{score:.0f}",
                "NVD has not published a CVSS score yet; treated as medium until it does.",
            )
        )

    criticality = CRITICALITY_FACTORS[data.asset_criticality]
    if criticality != 1.0:
        score *= criticality
        factors.append(
            RiskFactor(
                "Asset criticality",
                f"x{criticality}",
                f"The asset is marked as {data.asset_criticality} importance to the business.",
            )
        )

    if is_internet_facing(data.asset_ip):
        score *= INTERNET_FACING_FACTOR
        factors.append(
            RiskFactor(
                "Internet-facing address",
                f"x{INTERNET_FACING_FACTOR}",
                f"{data.asset_ip} is a public IP address, so it may be reachable from the "
                "internet.",
            )
        )

    if data.port in REMOTE_ACCESS_PORTS:
        score *= REMOTE_ACCESS_FACTOR
        factors.append(
            RiskFactor(
                "Remote-access service",
                f"x{REMOTE_ACCESS_FACTOR}",
                f"Port {data.port} ({REMOTE_ACCESS_PORTS[data.port]}) gives remote access to "
                "the system or its data and is a common attack target.",
            )
        )

    if data.confidence == Confidence.MEDIUM:
        score *= MEDIUM_CONFIDENCE_FACTOR
        factors.append(
            RiskFactor(
                "Evidence confidence",
                f"x{MEDIUM_CONFIDENCE_FACTOR}",
                "The match is based on a version number that may not reflect "
                "back-ported fixes; see the evidence note.",
            )
        )

    if data.known_exploited:
        score += KNOWN_EXPLOITED_BONUS
        factors.append(
            RiskFactor(
                "Known to be exploited",
                f"+{KNOWN_EXPLOITED_BONUS:.0f}",
                "CISA lists this CVE as actively exploited by attackers.",
            )
        )

    score = round(min(max(score, 0.0), 100.0), 1)
    return RiskResult(score=score, level=level_for(score), factors=factors)


def level_for(score: float) -> RiskLevel:
    for threshold, level in LEVEL_THRESHOLDS:
        if score >= threshold:
            return level
    return RiskLevel.LOW  # pragma: no cover


def is_internet_facing(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False
