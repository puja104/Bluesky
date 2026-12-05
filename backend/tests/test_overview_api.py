"""Dashboard overview and the demo data as the dashboard sees it."""

from fastapi.testclient import TestClient

from app.demo import DEMO_ASSETS, DEMO_FINDINGS, clear_demo_assets, seed_demo_data
from tests.conftest import FakeRunner
from tests.test_assessments_api import assess, scan_localhost

OVERVIEW = "/api/v1/overview"


def seed(client: TestClient) -> None:
    with client.app.state.session_factory() as db:
        seed_demo_data(db)


def test_empty_overview(client: TestClient) -> None:
    body = client.get(OVERVIEW).json()
    assert body["assets_total"] == 0
    assert body["scans_total"] == 0
    assert body["last_scan_finished_at"] is None
    assert body["demo_data_present"] is False
    assert body["scans_by_status"] == {"pending": 0, "running": 0, "completed": 0, "failed": 0}


def test_overview_flags_demo_data(client: TestClient) -> None:
    seed(client)
    body = client.get(OVERVIEW).json()
    assert body["demo_data_present"] is True
    assert body["assets_by_source"]["demo"] == len(DEMO_ASSETS)
    assert body["findings_by_source"] == {
        "manual": 0,
        "scan": 0,
        "import": 0,
        "demo": len(DEMO_FINDINGS),
    }

    with client.app.state.session_factory() as db:
        clear_demo_assets(db)
    assert client.get(OVERVIEW).json()["demo_data_present"] is False


def test_overview_counts_real_scans(scan_client: TestClient, fake_runner: FakeRunner) -> None:
    assess(scan_client, scan_localhost(scan_client, fake_runner, "localhost_ssh_quick.xml"))
    body = scan_client.get(OVERVIEW).json()
    assert body["scans_by_status"]["completed"] == 1
    assert body["last_scan_finished_at"] is not None
    assert body["assessments_completed"] == 1
    assert body["scope_entries"] == 1
    assert body["findings_by_source"]["scan"] == body["findings_total"] > 0
    assert body["demo_data_present"] is False


def test_risk_summary_with_demo_findings(client: TestClient) -> None:
    seed(client)
    summary = client.get("/api/v1/risk/summary").json()

    # One demo finding is an accepted risk, so it does not count.
    assert summary["open_findings"] == len(DEMO_FINDINGS) - 1
    assert summary["findings_by_status"]["accepted_risk"] == 1
    assert summary["known_exploited_open"] == 2  # the two Apache CVEs (CISA KEV)
    assert all(f["source"] == "demo" for f in summary["top_findings"])

    levels = summary["open_findings_by_risk_level"]
    # Apache 2.4.49: 2 KEV CVEs -> critical, CVSS 7.5 x1.1 -> high (82.5).
    # OpenSSH Debian build on a critical asset: 8.1 -> 94.7 critical,
    # 6.5 -> 76.0 high, 5.9 -> 69.0 medium.
    assert levels == {"critical": 3, "high": 2, "medium": 1, "low": 0}

    first = summary["top_findings"][0]
    # CVSS 9.8 x1.1 (high-importance asset) + 20 (actively exploited), capped at 100.
    assert (first["cve_id"], first["risk_score"]) == ("CVE-2021-41773", 100.0)
    assert first["asset_hostname"] == "demo-web.example"

    # Demo assets were never scanned: those without findings are "not assessed".
    asset_levels = summary["assets_by_risk_level"]
    assert asset_levels["critical"] == 2
    assert asset_levels["not_assessed"] == len(DEMO_ASSETS) - 2
    assert summary["assets_assessed"] == 0
