"""Vulnerability assessment end to end, using real recorded Nmap and NVD data.

The scan fixture is a real Nmap scan of Ubuntu 24.04's OpenSSH 9.6p1 server
and a Python test web server; the NVD fixture is NVD's real answer for
OpenSSH 9.6p1. See tests/fixtures/*/README.md.
"""

from fastapi.testclient import TestClient

from tests.conftest import FakeNvd, FakeRunner, fixture_xml

SCOPE = "/api/v1/scope"
SCANS = "/api/v1/scans"
ASSESSMENTS = "/api/v1/assessments"
FINDINGS = "/api/v1/findings"


def scan_localhost(
    client: TestClient, runner: FakeRunner, fixture: str, profile="quick", *, xml: str | None = None
) -> int:
    """Authorize loopback and run a scan that returns the given recorded output."""
    runner.output = xml if xml is not None else fixture_xml(fixture)
    if not client.get(SCOPE).json():
        client.post(
            SCOPE,
            json={
                "name": "Loopback",
                "cidr": "127.0.0.0/24",
                "authorized_by": "Test Owner",
                "authorization_confirmed": True,
            },
        )
    target = "127.0.0.0/30" if profile == "discovery" else "127.0.0.1"
    scan = client.post(SCANS, json={"target": target, "profile": profile}).json()
    assert scan["status"] == "completed", scan
    return scan["id"]


def assess(client: TestClient, scan_id: int) -> dict:
    response = client.post(ASSESSMENTS, json={"scan_id": scan_id})
    assert response.status_code == 202, response.text
    return client.get(f"{ASSESSMENTS}/{response.json()['id']}").json()


def test_assessment_creates_findings_with_evidence(
    scan_client: TestClient, fake_runner: FakeRunner, fake_nvd: FakeNvd
) -> None:
    scan_id = scan_localhost(scan_client, fake_runner, "localhost_ssh_quick.xml")
    assessment = assess(scan_client, scan_id)

    assert assessment["status"] == "completed"
    assert assessment["error_message"] is None
    assert assessment["services_total"] == 2
    assert assessment["services_assessed"] == 2  # OpenSSH and SimpleHTTPServer
    assert assessment["services_skipped"] == 0
    assert assessment["findings_new"] == 31  # NVD's answer for OpenSSH 9.6p1

    # Only versioned CPEs were sent to NVD (not the bare linux_kernel CPE).
    queried = sorted(r.url.params["cpeName"] for r in fake_nvd.requests)
    assert queried == [
        "cpe:2.3:a:openbsd:openssh:9.6p1:*:*:*:*:*:*:*",
        "cpe:2.3:a:python:simplehttpserver:0.6:*:*:*:*:*:*:*",
    ]

    page = scan_client.get(FINDINGS, params={"cve_id": "CVE-2024-6387"}).json()
    [finding] = page["items"]
    assert finding["asset"]["ip_address"] == "127.0.0.1"
    assert (finding["port"], finding["protocol"]) == (22, "tcp")
    assert finding["product"] == "OpenSSH"
    assert finding["version"] == "9.6p1 Ubuntu 3ubuntu13.20"
    assert finding["cpe23"] == "cpe:2.3:a:openbsd:openssh:9.6p1:*:*:*:*:*:*:*"
    assert finding["scan_id"] == scan_id
    assert finding["status"] == "open"
    assert finding["source"] == "scan"

    # An Ubuntu build: the version alone cannot prove the CVE applies.
    assert finding["confidence"] == "medium"
    assert "distribution build" in finding["evidence_note"]

    vulnerability = finding["vulnerability"]
    assert vulnerability["severity"] == "high"
    assert vulnerability["cvss_score"] == 8.1
    assert vulnerability["nvd_url"] == "https://nvd.nist.gov/vuln/detail/CVE-2024-6387"


def test_findings_sorted_and_filtered(scan_client: TestClient, fake_runner: FakeRunner) -> None:
    assess(scan_client, scan_localhost(scan_client, fake_runner, "localhost_ssh_quick.xml"))

    items = scan_client.get(FINDINGS, params={"limit": 200}).json()["items"]
    order = ["critical", "high", "medium", "low", "none", "unknown"]
    ranks = [order.index(f["vulnerability"]["severity"]) for f in items]
    assert ranks == sorted(ranks)

    critical = scan_client.get(FINDINGS, params={"severity": "critical"}).json()
    assert critical["total"] >= 1
    assert all(f["vulnerability"]["severity"] == "critical" for f in critical["items"])

    kev = scan_client.get(FINDINGS, params={"known_exploited": True}).json()
    assert kev["total"] >= 1
    assert all(f["vulnerability"]["known_exploited"] for f in kev["items"])

    assert scan_client.get(FINDINGS, params={"cve_id": "not-a-cve"}).status_code == 422


def test_reassessment_updates_instead_of_duplicating(
    scan_client: TestClient, fake_runner: FakeRunner, fake_nvd: FakeNvd
) -> None:
    scan_id = scan_localhost(scan_client, fake_runner, "localhost_ssh_quick.xml")
    assess(scan_client, scan_id)
    requests_after_first = len(fake_nvd.requests)

    second = assess(scan_client, scan_id)
    assert second["findings_new"] == 0
    assert second["findings_updated"] == 31
    assert scan_client.get(FINDINGS).json()["total"] == 31
    # Served from the cache: NVD was not asked again.
    assert len(fake_nvd.requests) == requests_after_first


def test_finding_resolved_when_service_no_longer_matches(
    scan_client: TestClient, fake_runner: FakeRunner
) -> None:
    assess(scan_client, scan_localhost(scan_client, fake_runner, "localhost_ssh_quick.xml"))

    # Same host scanned again after an upgrade (the recorded output with the
    # OpenSSH version changed to one NVD has no CVEs for in this test).
    upgraded = fixture_xml("localhost_ssh_quick.xml").replace("9.6p1", "99.0p1")
    fake_runner.output = upgraded
    scan_id = scan_client.post(SCANS, json={"target": "127.0.0.1", "profile": "quick"}).json()["id"]
    result = assess(scan_client, scan_id)

    assert result["findings_resolved"] == 31
    open_findings = scan_client.get(FINDINGS, params={"status": "open"}).json()
    assert open_findings["total"] == 0
    resolved = scan_client.get(FINDINGS, params={"status": "resolved"}).json()["items"][0]
    assert resolved["resolved_at"] is not None
    assert "No longer detected" in resolved["status_note"]


def test_resolved_finding_reopened_when_detected_again(
    scan_client: TestClient, fake_runner: FakeRunner
) -> None:
    scan_id = scan_localhost(scan_client, fake_runner, "localhost_ssh_quick.xml")
    assess(scan_client, scan_id)
    finding = scan_client.get(FINDINGS).json()["items"][0]
    scan_client.patch(f"{FINDINGS}/{finding['id']}", json={"status": "resolved"})

    result = assess(scan_client, scan_id)
    assert result["findings_reopened"] == 1
    reopened = scan_client.get(f"{FINDINGS}/{finding['id']}").json()
    assert reopened["status"] == "open"
    assert reopened["resolved_at"] is None


def test_unconfirmed_services_are_skipped(
    scan_client: TestClient, fake_runner: FakeRunner, fake_nvd: FakeNvd
) -> None:
    # The recorded scan, edited as if Nmap had only guessed the SSH service
    # from its port number (method="table") instead of probing it.
    probed = 'method="probed" conf="10"><cpe>cpe:/a:openbsd'
    guessed = fixture_xml("localhost_ssh_quick.xml").replace(
        probed, 'method="table" conf="3"><cpe>cpe:/a:openbsd'
    )
    assert probed not in guessed
    scan_id = scan_localhost(scan_client, fake_runner, "", xml=guessed)
    result = assess(scan_client, scan_id)

    assert result["services_assessed"] == 1  # only SimpleHTTPServer
    assert result["services_skipped"] == 1
    assert all("openssh" not in r.url.params["cpeName"] for r in fake_nvd.requests)
    assert scan_client.get(FINDINGS).json()["total"] == 0


def test_nvd_outage_fails_without_resolving_anything(
    scan_client: TestClient, fake_runner: FakeRunner, fake_nvd: FakeNvd
) -> None:
    scan_id = scan_localhost(scan_client, fake_runner, "localhost_ssh_quick.xml")
    assess(scan_client, scan_id)

    # Force fresh lookups, then make NVD fail.
    scan_client.app.state.settings.nvd_cache_hours = 0
    fake_nvd.fail_with = 500
    result = assess(scan_client, scan_id)

    assert result["status"] == "failed"
    assert result["lookups_failed"] == 2
    assert result["findings_resolved"] == 0
    assert scan_client.get(FINDINGS, params={"status": "open"}).json()["total"] == 31


def test_assessment_preconditions(scan_client: TestClient, fake_runner: FakeRunner) -> None:
    assert scan_client.post(ASSESSMENTS, json={"scan_id": 999}).status_code == 404
    assert scan_client.post(ASSESSMENTS, json={"scan_id": 0}).status_code == 422

    discovery = scan_localhost(scan_client, fake_runner, "loopback_discovery.xml", "discovery")
    response = scan_client.post(ASSESSMENTS, json={"scan_id": discovery})
    assert response.status_code == 422
    assert "no service information" in response.json()["detail"]

    fake_runner.error = "boom"
    failed = scan_client.post(SCANS, json={"target": "127.0.0.1"}).json()["id"]
    assert scan_client.post(ASSESSMENTS, json={"scan_id": failed}).status_code == 409


def test_finding_status_changes(scan_client: TestClient, fake_runner: FakeRunner) -> None:
    assess(scan_client, scan_localhost(scan_client, fake_runner, "localhost_ssh_quick.xml"))
    finding_id = scan_client.get(FINDINGS).json()["items"][0]["id"]
    url = f"{FINDINGS}/{finding_id}"

    # Accepting a risk or dismissing a finding needs a reason.
    assert scan_client.patch(url, json={"status": "false_positive"}).status_code == 422
    response = scan_client.patch(
        url,
        json={"status": "false_positive", "status_note": "Ubuntu USN-6859-1 fixed this"},
    )
    assert response.status_code == 200
    assert response.json()["status"] == "false_positive"

    assert scan_client.patch(url, json={}).status_code == 422
    assert scan_client.patch(url, json={"status": "bogus"}).status_code == 422
    assert scan_client.patch(f"{FINDINGS}/99999", json={"status": "open"}).status_code == 404

    resolved = scan_client.patch(url, json={"status": "resolved"}).json()
    assert resolved["resolved_at"] is not None


def test_vulnerability_lookup(scan_client: TestClient, fake_runner: FakeRunner) -> None:
    assess(scan_client, scan_localhost(scan_client, fake_runner, "localhost_ssh_quick.xml"))
    cve = scan_client.get("/api/v1/vulnerabilities/cve-2024-6387").json()
    assert cve["cve_id"] == "CVE-2024-6387"
    assert cve["cwe_ids"] == ["CWE-364", "CWE-362"]
    assert scan_client.get("/api/v1/vulnerabilities/CVE-2099-0001").status_code == 404
    assert scan_client.get("/api/v1/vulnerabilities/DROP TABLE").status_code == 422


def test_deleting_asset_removes_its_findings(
    scan_client: TestClient, fake_runner: FakeRunner
) -> None:
    assess(scan_client, scan_localhost(scan_client, fake_runner, "localhost_ssh_quick.xml"))
    asset_id = scan_client.get(FINDINGS).json()["items"][0]["asset"]["id"]
    scan_client.delete(f"/api/v1/assets/{asset_id}")
    assert scan_client.get(FINDINGS).json()["total"] == 0
