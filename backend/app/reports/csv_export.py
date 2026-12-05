"""Findings as CSV, for spreadsheets.

Spreadsheet programs treat a cell starting with ``=``, ``+``, ``-``, ``@``
(or a tab/carriage return) as a formula. Text in findings partly comes from
outside SecureStart (NVD records, service banners reported by scanned
devices), so such cells are prefixed with an apostrophe to keep them as
plain text ("CSV injection" protection, as recommended by OWASP).
"""

import csv
import io

from app.reports.builder import SecurityReport

COLUMNS = [
    "finding_id",
    "status",
    "risk_score",
    "risk_level",
    "cve_id",
    "nvd_severity",
    "cvss_score",
    "actively_exploited",
    "asset_ip",
    "asset_hostname",
    "asset_criticality",
    "port",
    "protocol",
    "product",
    "version",
    "confidence",
    "data_source",
    "first_detected",
    "last_detected",
    "status_note",
    "nvd_url",
]

_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def safe_cell(value: object) -> object:
    if isinstance(value, str) and value.startswith(_FORMULA_START):
        return "'" + value
    return value


def render_csv(report: SecurityReport) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(COLUMNS)
    for finding, risk in report.all_findings:
        vuln = finding.vulnerability
        asset = finding.asset
        # A finding on a demo asset is demo data, whatever created it.
        is_demo = "demo" in (finding.source.value, asset.source.value)
        row = [
            finding.id,
            finding.status.value,
            risk.score,
            risk.level.value,
            vuln.cve_id,
            vuln.severity.value,
            vuln.cvss_score if vuln.cvss_score is not None else "",
            "yes" if vuln.known_exploited else "no",
            asset.ip_address,
            asset.hostname or "",
            asset.criticality.value,
            finding.port,
            finding.protocol,
            finding.product or "",
            finding.version or "",
            finding.confidence.value,
            "demo" if is_demo else finding.source.value,
            finding.first_detected_at.isoformat(),
            finding.last_detected_at.isoformat(),
            finding.status_note or "",
            vuln.nvd_url,
        ]
        writer.writerow([safe_cell(v) for v in row])
    return buffer.getvalue()
