"""Security reports: contents, demo-data handling and output safety.

Real-scan tests use the recorded Nmap scan of Ubuntu's OpenSSH 9.6p1 and
NVD's real answer for it (see tests/fixtures/).
"""

import csv
import io
from datetime import UTC, datetime

import pypdf
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.demo import DEMO_ASSETS, DEMO_FINDINGS, seed_demo_data
from app.models.enums import FindingStatus
from app.models.vulnerability import Finding
from app.reports.builder import ReportOptions, build_report
from app.reports.csv_export import safe_cell
from app.reports.html_report import safe_url
from tests.conftest import FakeRunner
from tests.test_assessments_api import assess, scan_localhost

REPORT = "/api/v1/reports/security"
NOW = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)


def seed(client: TestClient) -> None:
    with client.app.state.session_factory() as db:
        seed_demo_data(db)


def pdf_text(content: bytes) -> str:
    return "\n".join(page.extract_text() for page in pypdf.PdfReader(io.BytesIO(content)).pages)


def csv_rows(content: bytes) -> list[dict]:
    return list(csv.DictReader(io.StringIO(content.decode("utf-8"))))


# Builder -----------------------------------------------------------------


def test_demo_data_is_left_out_by_default(db_session: Session) -> None:
    seed_demo_data(db_session)
    report = build_report(db_session, ReportOptions(), NOW)
    assert report.assets == []
    assert report.open_findings == []
    assert report.includes_demo is False
    assert report.excluded_demo_assets == len(DEMO_ASSETS)
    assert report.excluded_demo_findings == len(DEMO_FINDINGS)


def test_demo_data_when_asked_for(db_session: Session) -> None:
    seed_demo_data(db_session)
    report = build_report(db_session, ReportOptions(include_demo=True), NOW)
    assert report.includes_demo is True
    assert len(report.open_findings) == len(DEMO_FINDINGS) - 1  # one is an accepted risk
    assert [f.vulnerability.cve_id for f in report.accepted_or_dismissed] == ["CVE-2023-38408"]
    assert report.overall_level == "critical"
    assert report.open_by_level == {"critical": 3, "high": 2, "medium": 1, "low": 0}

    # Findings that one update fixes are grouped: Apache on demo-web, OpenSSH on demo-mail.
    actions = report.priority_actions
    assert [(a.asset.hostname, a.findings, a.known_exploited) for a in actions] == [
        ("demo-web.example", 3, 2),
        ("demo-mail.example", 3, 0),
    ]
    assert actions[0].action.startswith("Update Apache httpd on demo-web.example (port 80/tcp)")
    assert all(a.is_demo for a in actions)

    summary = " ".join(report.summary_sentences())
    assert "6 open vulnerabilities were found on 2 of 8 assets" in summary
    assert "2 of them are being actively exploited" in summary
    assert "6 of 8 assets have not been scanned and assessed" in summary


def test_empty_database(db_session: Session) -> None:
    report = build_report(db_session, ReportOptions(), NOW)
    assert report.summary_sentences() == [
        "No assets are recorded yet, so there is nothing to report on."
    ]
    assert report.overall_level == "not_assessed"


# API and formats ---------------------------------------------------------


def test_pdf_download(client: TestClient) -> None:
    seed(client)
    response = client.get(REPORT, params={"include_demo": "true", "organisation": "Example Ltd"})
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    assert response.headers["content-disposition"].startswith(
        'attachment; filename="securestart-report-'
    )
    assert response.headers["cache-control"] == "no-store"

    text = pdf_text(response.content)
    assert "Security assessment report" in text
    assert "Example Ltd" in text
    assert "DEMONSTRATION DATA" in text
    assert "CVE-2021-41773" in text
    assert "Methodology and limitations" in text


def test_pdf_without_demo_says_what_was_left_out(client: TestClient) -> None:
    seed(client)
    text = pdf_text(client.get(REPORT).content)
    assert "DEMONSTRATION DATA" not in text
    assert "CVE-2021-41773" not in text
    assert f"Demonstration data ({len(DEMO_ASSETS)} assets" in text


def test_every_format_works_with_no_data(client: TestClient) -> None:
    for fmt in ("pdf", "html", "csv"):
        response = client.get(REPORT, params={"format": fmt})
        assert response.status_code == 200, fmt
    assert csv_rows(client.get(REPORT, params={"format": "csv"}).content) == []


def test_invalid_options_are_rejected(client: TestClient) -> None:
    assert client.get(REPORT, params={"format": "docx"}).status_code == 422
    assert client.get(REPORT, params={"organisation": "x" * 101}).status_code == 422
    assert client.get(REPORT, params={"organisation": "Evil\r\nHeader: 1"}).status_code == 422


def test_report_of_a_real_scan(scan_client: TestClient, fake_runner: FakeRunner) -> None:
    assess(scan_client, scan_localhost(scan_client, fake_runner, "localhost_ssh_quick.xml"))
    open_findings = scan_client.get(
        "/api/v1/findings", params={"status": "open", "limit": 1}
    ).json()["total"]

    html = scan_client.get(REPORT, params={"format": "html"}).text
    assert "DEMONSTRATION DATA" not in html
    # The scope entry and the exact Nmap command are part of the record.
    assert "127.0.0.0/24" in html
    assert "--version-light" in html
    # All OpenSSH findings are fixed by one update.
    assert f"addresses {open_findings} known vulnerabilities" in html
    assert "CVE-2026-123158" in html
    assert "Actively exploited" in html

    rows = csv_rows(scan_client.get(REPORT, params={"format": "csv"}).content)
    assert len(rows) == open_findings
    assert {r["data_source"] for r in rows} == {"scan"}
    kev = next(r for r in rows if r["cve_id"] == "CVE-2026-123158")
    assert (kev["actively_exploited"], kev["risk_level"]) == ("yes", "critical")


# Output safety -----------------------------------------------------------


def test_untrusted_text_is_escaped_in_html(client: TestClient) -> None:
    seed(client)
    with client.app.state.session_factory() as db:
        finding = db.scalar(select(Finding).where(Finding.status == FindingStatus.OPEN))
        finding.product = "<script>alert(1)</script>"
        finding.vulnerability.advisories = [{"url": "javascript:alert(1)", "tags": ["Patch"]}]
        db.commit()

    html = client.get(REPORT, params={"format": "html", "include_demo": "true"}).text
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert 'href="javascript:' not in html


def test_csv_cells_cannot_become_formulas(client: TestClient) -> None:
    seed(client)
    with client.app.state.session_factory() as db:
        finding = db.scalar(select(Finding).where(Finding.status == FindingStatus.ACCEPTED_RISK))
        finding.status_note = '=HYPERLINK("http://attacker.example","Click")'
        db.commit()

    rows = csv_rows(client.get(REPORT, params={"format": "csv", "include_demo": "true"}).content)
    note = next(r["status_note"] for r in rows if r["status"] == "accepted_risk")
    assert note.startswith("'=HYPERLINK")
    assert {r["data_source"] for r in rows} == {"demo"}


def test_safe_cell_and_safe_url() -> None:
    assert safe_cell("+1") == "'+1"
    assert safe_cell("-cmd") == "'-cmd"
    assert safe_cell("@SUM(A1)") == "'@SUM(A1)"
    assert safe_cell("OpenSSH") == "OpenSSH"
    assert safe_cell(-5) == -5  # numbers stay numbers
    assert safe_url("https://nvd.nist.gov/") == "https://nvd.nist.gov/"
    assert safe_url("javascript:alert(1)") is None
    assert safe_url("https://") is None
