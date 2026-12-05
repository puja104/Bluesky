"""Risk endpoints, using the real recorded Nmap scan of Ubuntu's OpenSSH 9.6p1
and NVD's real answer for it (see tests/fixtures/)."""

from fastapi.testclient import TestClient

from tests.conftest import FakeRunner
from tests.test_assessments_api import assess, scan_localhost

FINDINGS = "/api/v1/findings"
KEV_CVE = "CVE-2026-123158"  # in the NVD fixture, listed in CISA KEV


def assessed_ssh(client: TestClient, runner: FakeRunner) -> int:
    assess(client, scan_localhost(client, runner, "localhost_ssh_quick.xml"))
    return client.get(FINDINGS).json()["items"][0]["asset"]["id"]


def finding_id(client: TestClient, cve_id: str) -> int:
    return client.get(FINDINGS, params={"cve_id": cve_id}).json()["items"][0]["id"]


def test_finding_risk_detail(scan_client: TestClient, fake_runner: FakeRunner) -> None:
    assessed_ssh(scan_client, fake_runner)
    detail = scan_client.get(f"{FINDINGS}/{finding_id(scan_client, 'CVE-2024-6387')}/risk").json()

    # CVSS 8.1 -> 81, x1.1 (SSH is a remote-access port), x0.85 (Ubuntu build).
    assert detail["risk_score"] == 75.7
    assert detail["risk_level"] == "high"
    assert [f["name"] for f in detail["factors"]] == [
        "CVSS base score",
        "Remote-access service",
        "Evidence confidence",
    ]

    explanation = " ".join(detail["explanation"])
    assert "CVE-2024-6387 is rated high by NVD (CVSS 3.1 score 8.1)" in explanation
    assert "Can be attacked over the network (no login needed" in explanation
    assert "signal handler race condition" in explanation  # CWE-364
    assert "OpenSSH 9.6p1 Ubuntu 3ubuntu13.20 on localhost (127.0.0.1), port 22/tcp" in (
        explanation
    )
    assert "distribution build" in explanation

    bases = [r["basis"] for r in detail["recommendations"]]
    assert "cisa_kev" not in bases
    update = next(r for r in detail["recommendations"] if r["action"].startswith("Update"))
    assert "sudo apt update && sudo apt upgrade" in update["detail"]
    advisories = next(r for r in detail["recommendations"] if r["basis"] == "nvd_reference")
    assert advisories["links"] and all(link.startswith("https://") for link in advisories["links"])
    assert any(r["action"].startswith("Limit who can reach SSH") for r in detail["recommendations"])


def test_known_exploited_finding_is_urgent(
    scan_client: TestClient, fake_runner: FakeRunner
) -> None:
    assessed_ssh(scan_client, fake_runner)
    detail = scan_client.get(f"{FINDINGS}/{finding_id(scan_client, KEV_CVE)}/risk").json()

    assert detail["risk_level"] == "critical"
    assert "Known to be exploited" in [f["name"] for f in detail["factors"]]
    first = detail["recommendations"][0]
    assert first["basis"] == "cisa_kev"
    assert first["priority"] == 1
    assert "CISA's required action" in first["detail"]

    # References NVD tags as "Exploit" (proof-of-concept code) are never offered.
    links = [link for r in detail["recommendations"] for link in r["links"]]
    assert "https://github.com/leonjza/sshhole-lab" not in links
    assert "https://github.com/predkambrij/sshhole-repro" not in links
    assert "https://github.com/openssh/openssh-portable/commit/" in " ".join(links)


def test_asset_criticality_changes_risk(scan_client: TestClient, fake_runner: FakeRunner) -> None:
    asset_id = assessed_ssh(scan_client, fake_runner)
    url = f"{FINDINGS}/{finding_id(scan_client, 'CVE-2024-6387')}/risk"
    before = scan_client.get(url).json()["risk_score"]

    scan_client.patch(f"/api/v1/assets/{asset_id}", json={"criticality": "critical"})
    after = scan_client.get(url).json()
    assert after["risk_score"] > before
    assert after["risk_level"] == "critical"


def test_findings_include_risk_and_sort_by_it(
    scan_client: TestClient, fake_runner: FakeRunner
) -> None:
    assessed_ssh(scan_client, fake_runner)
    page = scan_client.get(FINDINGS, params={"sort": "risk", "limit": 5}).json()
    scores = [f["risk_score"] for f in page["items"]]
    assert scores == sorted(scores, reverse=True)
    assert page["items"][0]["vulnerability"]["cve_id"] == KEV_CVE
    assert page["total"] == 31

    second = scan_client.get(FINDINGS, params={"sort": "risk", "limit": 5, "offset": 5}).json()
    assert second["items"][0]["risk_score"] <= scores[-1]
    assert {f["id"] for f in page["items"]}.isdisjoint({f["id"] for f in second["items"]})

    assert scan_client.get(FINDINGS, params={"sort": "random"}).status_code == 422


def test_asset_risk(scan_client: TestClient, fake_runner: FakeRunner) -> None:
    asset_id = assessed_ssh(scan_client, fake_runner)
    risk = scan_client.get(f"/api/v1/assets/{asset_id}/risk").json()

    assert risk["assessed"] is True
    assert risk["risk_level"] == "critical"
    assert risk["open_findings"] == 31
    assert sum(risk["open_by_risk_level"].values()) == 31
    assert risk["known_exploited_open"] == 1
    assert risk["top_findings"][0]["cve_id"] == KEV_CVE

    # A dismissed finding no longer counts towards the asset's risk.
    scan_client.patch(
        f"{FINDINGS}/{finding_id(scan_client, KEV_CVE)}",
        json={"status": "false_positive", "status_note": "Patched by vendor package"},
    )
    risk = scan_client.get(f"/api/v1/assets/{asset_id}/risk").json()
    assert risk["open_findings"] == 30
    assert risk["known_exploited_open"] == 0
    assert risk["risk_level"] != "critical"


def test_unassessed_and_clean_assets(scan_client: TestClient, fake_runner: FakeRunner) -> None:
    manual = scan_client.post("/api/v1/assets", json={"ip_address": "192.168.1.20"}).json()
    risk = scan_client.get(f"/api/v1/assets/{manual['id']}/risk").json()
    assert risk["assessed"] is False
    assert risk["risk_level"] == "not_assessed"
    assert risk["risk_score"] is None

    # Assessed, nothing found (the web-server-only scan has no matching CVEs).
    assess(scan_client, scan_localhost(scan_client, fake_runner, "localhost_quick.xml"))
    asset_id = scan_client.get("/api/v1/assets", params={"source": "scan"}).json()["items"][0]["id"]
    risk = scan_client.get(f"/api/v1/assets/{asset_id}/risk").json()
    assert (risk["assessed"], risk["risk_level"]) == (True, "none")

    assert scan_client.get("/api/v1/assets/9999/risk").status_code == 404


def test_risk_summary(scan_client: TestClient, fake_runner: FakeRunner) -> None:
    empty = scan_client.get("/api/v1/risk/summary").json()
    assert empty["assets_total"] == 0
    assert empty["top_findings"] == []

    asset_id = assessed_ssh(scan_client, fake_runner)
    scan_client.post("/api/v1/assets", json={"ip_address": "192.168.1.20"})
    summary = scan_client.get("/api/v1/risk/summary").json()

    assert summary["assets_total"] == 2
    assert summary["assets_assessed"] == 1
    assert summary["assets_by_risk_level"]["critical"] == 1
    assert summary["assets_by_risk_level"]["not_assessed"] == 1
    assert summary["open_findings"] == 31
    assert sum(summary["open_findings_by_risk_level"].values()) == 31
    assert summary["known_exploited_open"] == 1
    assert summary["findings_by_status"]["open"] == 31
    assert summary["top_findings"][0]["cve_id"] == KEV_CVE
    assert len(summary["top_findings"]) == 10
    assert [a["asset_id"] for a in summary["riskiest_assets"]] == [asset_id]


def test_finding_risk_not_found(scan_client: TestClient) -> None:
    assert scan_client.get(f"{FINDINGS}/999/risk").status_code == 404
