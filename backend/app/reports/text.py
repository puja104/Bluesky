"""Wording shared by the PDF and HTML reports, so both say the same thing."""

from datetime import datetime

from app.reports.builder import SecurityReport

LEVEL_LABELS = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "none": "No open findings",
    "not_assessed": "Not assessed",
}
STATUS_LABELS = {
    "open": "Open",
    "resolved": "Resolved",
    "accepted_risk": "Accepted risk",
    "false_positive": "False positive",
}
BASIS_LABELS = {
    "cisa_kev": "CISA required action",
    "nvd_reference": "From NVD references",
    "scan_evidence": "From the scan evidence",
    "general_practice": "General security practice",
}
# Status palette used by the dashboard (docs/features/dashboard.md).
LEVEL_COLOURS = {
    "critical": "#dc3c3d",
    "high": "#f18a59",
    "medium": "#fbb315",
    "low": "#8c8c8c",
    "none": "#0aac23",
    "not_assessed": "#c2c2c2",
}

TITLE = "Security assessment report"
DEMO_WARNING = (
    "This report contains DEMONSTRATION DATA. Records marked [DEMO] describe fictional "
    "devices paired with real CVE records; they are not results of a real scan."
)

CONFIDENTIAL = (
    "Confidential: this report describes weaknesses in your systems. Share it only with "
    "people who need it."
)


def level_label(level: str) -> str:
    return LEVEL_LABELS.get(level, level)


def fmt_datetime(value: datetime | None) -> str:
    return value.strftime("%d %b %Y %H:%M UTC") if value else "—"


def fmt_date(value: datetime | str | None) -> str:
    if value is None:
        return "—"
    if isinstance(value, str):
        return value
    return value.strftime("%d %b %Y")


def demo_exclusion_note(report: SecurityReport) -> str | None:
    if report.includes_demo or not (report.excluded_demo_assets or report.excluded_demo_findings):
        return None
    return (
        f"Demonstration data ({report.excluded_demo_assets} assets, "
        f"{report.excluded_demo_findings} findings) exists in SecureStart but is not included "
        "in this report."
    )


def methodology(report: SecurityReport) -> list[tuple[str, str]]:
    """(heading, paragraph) pairs explaining how the results were produced and their limits."""
    nvd_date = fmt_datetime(report.nvd_data_as_of)
    return [
        (
            "Discovery and scanning",
            "Networks were scanned with Nmap, only within the authorized scope listed in this "
            "report. Nmap identifies open ports and, where it can, the software and version "
            "behind each service. Each scan's exact command is recorded.",
        ),
        (
            "Vulnerability matching",
            "Each confirmed product version was looked up in the NIST National Vulnerability "
            "Database (NVD), which lists the CVEs that affect it. Whether CISA lists a CVE as "
            f"actively exploited also comes from NVD. NVD data used here was last refreshed "
            f"on {nvd_date}.",
        ),
        (
            "Risk scores",
            "Each finding's risk (0-100) starts from NVD's CVSS score and is adjusted for the "
            "asset's importance, internet exposure, remote-access services, evidence "
            "confidence and active exploitation. These adjustments are SecureStart's own "
            "weighting to help prioritise work; they are not an industry standard. The factors "
            "behind every score are listed with each finding.",
        ),
        (
            "Limitations",
            "This is an automated assessment, not a penetration test. Services whose software "
            "version could not be identified were not checked against NVD. Version-based "
            "matching cannot see fixes that were back-ported without changing the version "
            "number (common in Linux distributions); such findings are marked as medium "
            "confidence. Assets marked 'not assessed' were never scanned and assessed, so "
            "having no findings does not mean they are secure. Configuration weaknesses, weak "
            "passwords and vulnerabilities without a CVE are outside the scope of this report.",
        ),
    ]
