import ipaddress
import json

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.demo import (
    DEMO_ASSETS,
    DEMO_FINDINGS,
    NVD_DATA_DIR,
    clear_demo_assets,
    seed_demo_assets,
    seed_demo_data,
)
from app.models.asset import Asset
from app.models.enums import DataSource, Severity
from app.models.vulnerability import Finding, Vulnerability
from app.schemas.asset import AssetCreate
from app.services.asset_service import create_asset

DOCUMENTATION_RANGES = [
    ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
]


def test_demo_data_is_clearly_fictional() -> None:
    for spec in DEMO_ASSETS:
        address = ipaddress.ip_address(spec["ip_address"])
        assert any(address in net for net in DOCUMENTATION_RANGES), spec
        assert spec["hostname"].endswith(".example")


def test_seed_is_labelled_and_idempotent(db_session: Session) -> None:
    assert seed_demo_assets(db_session) == len(DEMO_ASSETS)
    assert seed_demo_assets(db_session) == 0

    assets = list(db_session.scalars(select(Asset)))
    assert len(assets) == len(DEMO_ASSETS)
    assert all(a.source == DataSource.DEMO for a in assets)
    assert all(a.notes and a.notes.startswith("DEMO DATA") for a in assets)


def test_clear_removes_only_demo_assets(db_session: Session) -> None:
    create_asset(db_session, AssetCreate(ip_address="192.168.1.10"))
    seed_demo_assets(db_session)

    assert clear_demo_assets(db_session) == len(DEMO_ASSETS)
    remaining = list(db_session.scalars(select(Asset)))
    assert [(a.ip_address, a.source) for a in remaining] == [("192.168.1.10", DataSource.MANUAL)]


def test_demo_findings_use_real_saved_nvd_records(db_session: Session) -> None:
    assets, findings = seed_demo_data(db_session)
    assert (assets, findings) == (len(DEMO_ASSETS), len(DEMO_FINDINGS))
    assert seed_demo_data(db_session) == (0, 0)

    stored = list(db_session.scalars(select(Finding)))
    assert len(stored) == len(DEMO_FINDINGS)
    assert all(f.source == DataSource.DEMO for f in stored)
    assert all(f.asset.source == DataSource.DEMO for f in stored)

    apache = db_session.scalar(
        select(Vulnerability).where(Vulnerability.cve_id == "CVE-2021-41773")
    )
    # Values straight from NVD's record, not typed in by hand.
    assert apache.cvss_score == 9.8
    assert apache.known_exploited is True
    assert "CWE-22" in apache.cwe_ids


def _version(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.split("."))


def _affects(match: dict, vendor_product: list[str], version: str, update: str) -> bool:
    """Whether an NVD cpeMatch entry covers this product version."""
    parts = match["criteria"].split(":")
    if not match["vulnerable"] or parts[3:5] != vendor_product:
        return False
    if parts[5] != "*":
        return parts[5] == version and parts[6] in ("*", update)
    v = _version(version)
    bounds = [
        ("versionStartIncluding", lambda b: v >= b),
        ("versionStartExcluding", lambda b: v > b),
        ("versionEndIncluding", lambda b: v <= b),
        ("versionEndExcluding", lambda b: v < b),
    ]
    return all(check(_version(match[key])) for key, check in bounds if key in match)


def test_demo_versions_are_affected_according_to_nvd() -> None:
    """Each demo finding must be one NVD itself would report for that version."""
    for spec in DEMO_FINDINGS:
        payload = json.loads((NVD_DATA_DIR / f"{spec.cve_id}.json").read_text("utf-8"))
        cve = payload["vulnerabilities"][0]["cve"]
        parts = spec.cpe23.split(":")
        matches = [
            m
            for config in cve["configurations"]
            for node in config["nodes"]
            for m in node["cpeMatch"]
        ]
        assert any(_affects(m, parts[3:5], parts[5], parts[6]) for m in matches), spec.cve_id


def test_affects_rejects_versions_outside_the_range() -> None:
    match = {
        "vulnerable": True,
        "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
        "versionEndIncluding": "2.4.48",
    }
    assert _affects(match, ["apache", "http_server"], "2.4.48", "*")
    assert not _affects(match, ["apache", "http_server"], "2.4.49", "*")


def test_seeding_keeps_an_existing_cve_record(db_session: Session) -> None:
    db_session.add(Vulnerability(cve_id="CVE-2024-6387", severity=Severity.HIGH, cvss_score=8.0))
    db_session.commit()
    seed_demo_data(db_session)
    record = db_session.scalar(select(Vulnerability).where(Vulnerability.cve_id == "CVE-2024-6387"))
    assert record.cvss_score == 8.0


def test_clear_removes_demo_findings_but_keeps_cve_records(db_session: Session) -> None:
    seed_demo_data(db_session)
    clear_demo_assets(db_session)
    assert db_session.scalars(select(Finding)).all() == []
    assert len(db_session.scalars(select(Vulnerability)).all()) == len(DEMO_FINDINGS)
