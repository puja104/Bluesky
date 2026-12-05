import json
from datetime import UTC, datetime

import httpx2
import pytest

from app.vulnerabilities.cpe import nmap_cpe_to_cpe23
from app.vulnerabilities.nvd import NvdClient, NvdError, parse_cve
from tests.conftest import NVD_FIXTURES

OPENSSH = "cpe:2.3:a:openbsd:openssh:9.6p1:*:*:*:*:*:*:*"


def real_cves() -> dict[str, dict]:
    data = json.loads((NVD_FIXTURES / "openssh_9.6p1.json").read_text(encoding="utf-8"))
    return {item["cve"]["id"]: item["cve"] for item in data["vulnerabilities"]}


# --- CPE conversion -----------------------------------------------------------


@pytest.mark.parametrize(
    ("nmap_cpe", "expected"),
    [
        ("cpe:/a:openbsd:openssh:9.6p1", OPENSSH),
        ("cpe:/a:apache:http_server:2.4.49", "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"),
        ("cpe:/a:Vendor:Prod:1.0:sp1", "cpe:2.3:a:vendor:prod:1.0:sp1:*:*:*:*:*:*"),
        ("cpe:/a:v:p:1.0::~~~~x64~", "cpe:2.3:a:v:p:1.0:*:*:*:*:*:x64:*"),
        ("cpe:/a:v:p:1.0%2b2", "cpe:2.3:a:v:p:1.0\\+2:*:*:*:*:*:*:*"),
    ],
)
def test_cpe_conversion(nmap_cpe: str, expected: str) -> None:
    assert nmap_cpe_to_cpe23(nmap_cpe) == expected


@pytest.mark.parametrize(
    "nmap_cpe",
    [
        "cpe:/o:linux:linux_kernel",  # no version: would match every kernel CVE
        "cpe:/a:openbsd:openssh",
        "cpe:/a:openbsd:openssh:-",
        "cpe:/h:cisco:router:1.0",  # hardware
        "cpe:2.3:a:x:y:1:*:*:*:*:*:*:*",  # not Nmap's format
        "garbage",
    ],
)
def test_cpe_without_usable_version_is_not_matched(nmap_cpe: str) -> None:
    assert nmap_cpe_to_cpe23(nmap_cpe) is None


# --- Parsing real NVD records ---------------------------------------------------


def test_parse_real_cve_with_cvss31() -> None:
    record = parse_cve(real_cves()["CVE-2024-6387"])
    assert record.severity == "high"
    assert record.cvss_score == 8.1
    assert record.cvss_version == "3.1"
    assert record.cvss_vector.startswith("CVSS:3.1/AV:N/AC:H")
    assert record.cwe_ids == ["CWE-364", "CWE-362"]
    assert record.published_at == datetime(2024, 7, 1, 13, 15, 6, 467000, tzinfo=UTC)
    assert record.description.startswith("A security regression")
    assert 0 < len(record.references) <= 20
    assert all(url.startswith("https://") for url in record.references)


def test_parse_real_cve_with_only_cvss2() -> None:
    record = parse_cve(real_cves()["CVE-2007-2768"])
    assert record.cvss_version == "2.0"
    assert record.severity in {"low", "medium", "high"}


def test_parse_real_known_exploited_cve() -> None:
    kev = [parse_cve(cve) for cve in real_cves().values() if "cisaExploitAdd" in cve]
    assert kev, "fixture contains a CISA KEV entry"
    assert all(r.known_exploited and r.kev_date_added for r in kev)


def test_parse_unscored_cve() -> None:
    # Minimal hand-written record: a CVE NVD has not analysed yet.
    record = parse_cve({"id": "CVE-2099-0001", "descriptions": [], "metrics": {}})
    assert record.severity == "unknown"
    assert record.cvss_score is None


# --- HTTP behaviour --------------------------------------------------------------


def make_client(handler, **kwargs) -> tuple[NvdClient, list[float]]:
    sleeps: list[float] = []
    client = NvdClient(
        base_url="https://nvd.test/cves",
        transport=httpx2.MockTransport(handler),
        min_interval=0,
        sleep=sleeps.append,
        **kwargs,
    )
    return client, sleeps


def test_request_parameters_and_api_key_header() -> None:
    seen: list[httpx2.Request] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        seen.append(request)
        return httpx2.Response(200, json={"totalResults": 0, "vulnerabilities": []})

    make_client(handler, api_key="secret-key")[0].cves_for_cpe(OPENSSH)
    make_client(handler)[0].cves_for_cpe(OPENSSH)

    with_key, without_key = seen
    assert with_key.url.params["cpeName"] == OPENSSH
    assert "isVulnerable" in with_key.url.params
    assert with_key.headers["apiKey"] == "secret-key"
    assert "apiKey" not in without_key.headers
    assert "secret-key" not in str(with_key.url)


def test_default_rate_limit_depends_on_api_key() -> None:
    assert NvdClient()._min_interval == 6.0
    assert NvdClient(api_key="k")._min_interval == 0.6


def test_pagination() -> None:
    cve = real_cves()["CVE-2024-6387"]

    def handler(request: httpx2.Request) -> httpx2.Response:
        start = int(request.url.params["startIndex"])
        other = {**cve, "id": f"CVE-2099-{start + 1000}"}
        return httpx2.Response(200, json={"totalResults": 2, "vulnerabilities": [{"cve": other}]})

    records = make_client(handler)[0].cves_for_cpe(OPENSSH)
    assert [r.cve_id for r in records] == ["CVE-2099-1000", "CVE-2099-1001"]


def test_retries_when_rate_limited() -> None:
    answers = iter([httpx2.Response(429), httpx2.Response(503)])

    def handler(request: httpx2.Request) -> httpx2.Response:
        return next(answers, httpx2.Response(200, json={"totalResults": 0, "vulnerabilities": []}))

    client, sleeps = make_client(handler)
    assert client.cves_for_cpe(OPENSSH) == []
    assert len(sleeps) == 2  # backed off twice


def test_gives_up_after_repeated_errors() -> None:
    client, _ = make_client(lambda request: httpx2.Response(503))
    with pytest.raises(NvdError, match="HTTP 503"):
        client.cves_for_cpe(OPENSSH)


def test_connection_failure() -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        raise httpx2.ConnectError("blocked", request=request)

    with pytest.raises(NvdError, match="Could not connect"):
        make_client(handler)[0].cves_for_cpe(OPENSSH)


def test_unknown_cpe_404_means_no_results() -> None:
    client, _ = make_client(lambda request: httpx2.Response(404))
    assert client.cves_for_cpe(OPENSSH) == []
