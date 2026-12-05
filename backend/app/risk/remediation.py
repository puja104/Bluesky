"""Remediation recommendations.

Each recommendation records its ``basis`` so it is clear where it comes from:

- ``cisa_kev``: CISA's required action for an actively exploited CVE (quoted).
- ``nvd_reference``: patch and advisory links published in the CVE's NVD record.
- ``scan_evidence``: actions that follow directly from what the scan found.
- ``general_practice``: widely accepted security practice for this situation.

No fix is invented: SecureStart does not claim to know the fixed version
unless NVD's references say so; it points to the vendor's guidance instead.
"""

import re
from dataclasses import dataclass, field

from app.models.vulnerability import Finding
from app.risk.scoring import REMOTE_ACCESS_PORTS, is_internet_facing

_DEBIAN_FAMILY = re.compile(r"ubuntu|debian|deb\d+u|raspbian", re.IGNORECASE)
_RED_HAT_FAMILY = re.compile(r"\bel\d|rhel|red ?hat|centos|rocky|alma|fedora", re.IGNORECASE)


@dataclass
class Recommendation:
    priority: int  # 1 = do first
    action: str
    detail: str
    basis: str
    links: list[str] = field(default_factory=list)


def recommend(finding: Finding) -> list[Recommendation]:
    vulnerability = finding.vulnerability
    asset = finding.asset
    host = asset.hostname or asset.ip_address
    product = finding.product or finding.service_name or "the affected software"
    build_info = " ".join(filter(None, [finding.version]))
    recommendations: list[Recommendation] = []

    if vulnerability.known_exploited:
        due = (
            f" CISA's deadline for US federal agencies: {vulnerability.kev_due_date}."
            if (vulnerability.kev_due_date)
            else ""
        )
        recommendations.append(
            Recommendation(
                priority=1,
                action="Treat as urgent: this vulnerability is being actively exploited.",
                detail=(
                    f'CISA\'s required action: "{vulnerability.kev_required_action}"{due}'
                    if vulnerability.kev_required_action
                    else "Apply the vendor's fix or mitigation as soon as possible." + due
                ),
                basis="cisa_kev",
                links=["https://www.cisa.gov/known-exploited-vulnerabilities-catalog"],
            )
        )

    update_detail = (
        f"The scan found {product} {finding.version or ''} on {host} port "
        f"{finding.port}/{finding.protocol}. NVD lists this version as affected by "
        f"{vulnerability.cve_id}."
    ).replace("  ", " ")
    if _DEBIAN_FAMILY.search(build_info):
        update_detail += (
            " This is a Debian/Ubuntu package: install security updates with "
            "'sudo apt update && sudo apt upgrade', then check the distribution's "
            "security notice for this CVE to confirm the fix is included."
        )
    elif _RED_HAT_FAMILY.search(build_info):
        update_detail += (
            " This is a Red Hat-family package: install security updates with "
            "'sudo dnf upgrade --security' (or yum), then check the vendor's advisory "
            "for this CVE to confirm the fix is included."
        )
    else:
        update_detail += " Install the latest version or security update from the vendor."
    recommendations.append(
        Recommendation(
            priority=2,
            action=f"Update {product} on {host}.",
            detail=update_detail,
            basis="scan_evidence",
        )
    )

    advisories = [a["url"] for a in vulnerability.advisories or []]
    if advisories:
        recommendations.append(
            Recommendation(
                priority=2,
                action="Read the vendor's advisory or patch notes.",
                detail=(
                    "These links are tagged in NVD as patches, vendor advisories, mitigations "
                    "or release notes for this CVE."
                ),
                basis="nvd_reference",
                links=advisories,
            )
        )
    else:
        recommendations.append(
            Recommendation(
                priority=3,
                action="Check the CVE record for fixes.",
                detail="NVD has not tagged a patch or advisory link for this CVE yet.",
                basis="nvd_reference",
                links=[vulnerability.nvd_url],
            )
        )

    if is_internet_facing(asset.ip_address) or finding.port in REMOTE_ACCESS_PORTS:
        service = REMOTE_ACCESS_PORTS.get(finding.port, f"port {finding.port}")
        recommendations.append(
            Recommendation(
                priority=3,
                action=f"Limit who can reach {service} on {host}.",
                detail=(
                    "Until the update is installed, restrict access with a firewall so only "
                    "trusted addresses (or a VPN) can connect. This reduces exposure but does "
                    "not fix the vulnerability."
                ),
                basis="general_practice",
            )
        )

    recommendations.append(
        Recommendation(
            priority=4,
            action=f"If {product} is not needed on {host}, turn it off.",
            detail="A service that is not running cannot be attacked.",
            basis="general_practice",
        )
    )

    if finding.evidence_note:
        recommendations.append(
            Recommendation(
                priority=4,
                action="Verify the finding.",
                detail=(
                    finding.evidence_note
                    + " If it does not apply, mark it as 'false_positive' with the reason."
                ),
                basis="scan_evidence",
            )
        )

    return sorted(recommendations, key=lambda r: r.priority)
