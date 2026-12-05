"""Demonstration data for trying SecureStart without scanning anything.

Usage (from the backend/ directory, after ``alembic upgrade head``)::

    python -m app.demo seed     # add demo assets and demo findings
    python -m app.demo clear    # remove all demo data (and nothing else)

Every record created here:

- has ``source = "demo"``, which the API and UI always show;
- uses IP addresses from the ranges reserved for documentation
  (RFC 5737: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), which never
  belong to real devices;
- uses ``.example`` hostnames (RFC 2606) and says "DEMO DATA" in its notes.

No scope entries are created: demo data never authorizes a real scan.

Demo findings pair these fictional devices with **real** CVE records. The
records are NVD API responses saved word for word in ``demo_data/nvd/`` (see
the README there), so the descriptions, scores, CISA KEV details and advisory
links are genuine; only the claim that a demo device runs the affected
software is invented. Demo findings have ``source = "demo"`` and are removed
with their assets. Demo assets were never scanned or assessed, so the ones
without findings are reported as ``not_assessed``.
"""

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.session import build_engine, build_session_factory
from app.models.asset import Asset
from app.models.enums import Confidence, Criticality, DataSource, DeviceType, FindingStatus
from app.models.vulnerability import Finding, Vulnerability
from app.schemas.asset import AssetCreate
from app.services.asset_service import create_asset
from app.services.vulnerability_service import upsert_vulnerability
from app.vulnerabilities.nvd import CveRecord, parse_cve

NVD_DATA_DIR = Path(__file__).parent / "demo_data" / "nvd"

DEMO_NOTE = "DEMO DATA: fictional device for demonstration only."

DEMO_ASSETS: list[dict] = [
    {
        "ip_address": "192.0.2.1",
        "hostname": "demo-firewall.example",
        "os_name": "Demo Firewall OS",
        "device_type": DeviceType.FIREWALL,
        "criticality": Criticality.CRITICAL,
        "owner": "IT",
    },
    {
        "ip_address": "192.0.2.10",
        "hostname": "demo-fileserver.example",
        "os_name": "Windows Server 2022",
        "device_type": DeviceType.SERVER,
        "criticality": Criticality.HIGH,
        "owner": "IT",
    },
    {
        "ip_address": "192.0.2.20",
        "hostname": "demo-web.example",
        "os_name": "Ubuntu 24.04 LTS",
        "device_type": DeviceType.SERVER,
        "criticality": Criticality.HIGH,
        "owner": "Marketing",
    },
    {
        "ip_address": "192.0.2.101",
        "hostname": "demo-reception-pc.example",
        "os_name": "Windows 11",
        "device_type": DeviceType.WORKSTATION,
        "criticality": Criticality.MEDIUM,
        "owner": "Front desk",
    },
    {
        "ip_address": "192.0.2.102",
        "hostname": "demo-accounting-laptop.example",
        "os_name": "macOS 15",
        "device_type": DeviceType.LAPTOP,
        "criticality": Criticality.HIGH,
        "owner": "Accounting",
    },
    {
        "ip_address": "192.0.2.150",
        "hostname": "demo-printer.example",
        "device_type": DeviceType.PRINTER,
        "criticality": Criticality.LOW,
        "owner": "Office",
    },
    {
        "ip_address": "198.51.100.25",
        "hostname": "demo-camera.example",
        "device_type": DeviceType.IOT,
        "criticality": Criticality.MEDIUM,
        "owner": "Facilities",
    },
    {
        "ip_address": "203.0.113.5",
        "hostname": "demo-mail.example",
        "os_name": "Debian 12",
        "device_type": DeviceType.SERVER,
        "criticality": Criticality.CRITICAL,
        "owner": "IT",
    },
]


@dataclass(frozen=True)
class DemoFinding:
    asset_ip: str
    cve_id: str
    port: int
    service_name: str
    product: str
    version: str
    cpe23: str
    confidence: Confidence = Confidence.HIGH
    evidence_note: str | None = None
    status: FindingStatus = FindingStatus.OPEN
    status_note: str | None = None


_DEBIAN_SSH_NOTE = (
    "The service reports a distribution build (9.2p1 Debian 2+deb12u2). Distributions "
    "often fix vulnerabilities without changing the upstream version number, so check "
    "the vendor's security advisory for this CVE before acting."
)

# Each CVE's NVD record lists the product version used here as affected.
DEMO_FINDINGS: list[DemoFinding] = [
    DemoFinding(
        asset_ip="192.0.2.20",
        cve_id="CVE-2021-41773",
        port=80,
        service_name="http",
        product="Apache httpd",
        version="2.4.49",
        cpe23="cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
    ),
    DemoFinding(
        asset_ip="192.0.2.20",
        cve_id="CVE-2021-42013",
        port=80,
        service_name="http",
        product="Apache httpd",
        version="2.4.49",
        cpe23="cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
    ),
    DemoFinding(
        asset_ip="192.0.2.20",
        cve_id="CVE-2022-22719",
        port=80,
        service_name="http",
        product="Apache httpd",
        version="2.4.49",
        cpe23="cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
    ),
    DemoFinding(
        asset_ip="203.0.113.5",
        cve_id="CVE-2024-6387",
        port=22,
        service_name="ssh",
        product="OpenSSH",
        version="9.2p1 Debian 2+deb12u2",
        cpe23="cpe:2.3:a:openbsd:openssh:9.2:p1:*:*:*:*:*:*",
        confidence=Confidence.MEDIUM,
        evidence_note=_DEBIAN_SSH_NOTE,
    ),
    DemoFinding(
        asset_ip="203.0.113.5",
        cve_id="CVE-2023-51385",
        port=22,
        service_name="ssh",
        product="OpenSSH",
        version="9.2p1 Debian 2+deb12u2",
        cpe23="cpe:2.3:a:openbsd:openssh:9.2:p1:*:*:*:*:*:*",
        confidence=Confidence.MEDIUM,
        evidence_note=_DEBIAN_SSH_NOTE,
    ),
    DemoFinding(
        asset_ip="203.0.113.5",
        cve_id="CVE-2023-48795",
        port=22,
        service_name="ssh",
        product="OpenSSH",
        version="9.2p1 Debian 2+deb12u2",
        cpe23="cpe:2.3:a:openbsd:openssh:9.2:p1:*:*:*:*:*:*",
        confidence=Confidence.MEDIUM,
        evidence_note=_DEBIAN_SSH_NOTE,
    ),
    DemoFinding(
        asset_ip="203.0.113.5",
        cve_id="CVE-2023-38408",
        port=22,
        service_name="ssh",
        product="OpenSSH",
        version="9.2p1 Debian 2+deb12u2",
        cpe23="cpe:2.3:a:openbsd:openssh:9.2:p1:*:*:*:*:*:*",
        confidence=Confidence.MEDIUM,
        evidence_note=_DEBIAN_SSH_NOTE,
        status=FindingStatus.ACCEPTED_RISK,
        status_note=(
            "DEMO DATA: example of an accepted risk. Only affects ssh-agent forwarding, "
            "which is disabled on this server."
        ),
    ),
]


def load_demo_cve(cve_id: str) -> CveRecord:
    """The saved NVD record for one of the demo CVEs."""
    path = NVD_DATA_DIR / f"{cve_id}.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    return parse_cve(payload["vulnerabilities"][0]["cve"])


def seed_demo_data(db: Session) -> tuple[int, int]:
    """Add demo assets and demo findings. Returns (assets added, findings added)."""
    return seed_demo_assets(db), seed_demo_findings(db)


def seed_demo_assets(db: Session) -> int:
    """Add the demo assets that are not already present. Returns the number added."""
    existing = set(db.scalars(select(Asset.ip_address)))
    added = 0
    for spec in DEMO_ASSETS:
        if spec["ip_address"] in existing:
            continue
        create_asset(db, AssetCreate(**spec, notes=DEMO_NOTE), source=DataSource.DEMO)
        added += 1
    return added


def seed_demo_findings(db: Session) -> int:
    """Add the demo findings whose demo asset exists. Returns the number added.

    A CVE already in the database (for example from a real assessment) is left
    as it is, so the saved demo copy never replaces fresher NVD data.
    """
    assets = {
        a.ip_address: a for a in db.scalars(select(Asset).where(Asset.source == DataSource.DEMO))
    }
    added = 0
    for spec in DEMO_FINDINGS:
        asset = assets.get(spec.asset_ip)
        if asset is None:
            continue
        vulnerability = db.scalar(select(Vulnerability).where(Vulnerability.cve_id == spec.cve_id))
        if vulnerability is None:
            vulnerability = upsert_vulnerability(db, load_demo_cve(spec.cve_id))
        exists = db.scalar(
            select(Finding.id).where(
                Finding.asset_id == asset.id,
                Finding.vulnerability_id == vulnerability.id,
                Finding.protocol == "tcp",
                Finding.port == spec.port,
            )
        )
        if exists is not None:
            continue
        db.add(
            Finding(
                asset_id=asset.id,
                vulnerability_id=vulnerability.id,
                source=DataSource.DEMO,
                port=spec.port,
                protocol="tcp",
                service_name=spec.service_name,
                product=spec.product,
                version=spec.version,
                cpe23=spec.cpe23,
                confidence=spec.confidence,
                evidence_note=spec.evidence_note,
                status=spec.status,
                status_note=spec.status_note,
            )
        )
        added += 1
    db.commit()
    return added


def clear_demo_assets(db: Session) -> int:
    """Delete every asset whose source is ``demo``, and so their findings.

    Returns the number of assets removed. The CVE records stay: they are
    genuine NVD data and may be shared with real findings.
    """
    db.execute(delete(Finding).where(Finding.source == DataSource.DEMO))
    result = db.execute(delete(Asset).where(Asset.source == DataSource.DEMO))
    db.commit()
    return result.rowcount or 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Manage SecureStart demonstration data.")
    parser.add_argument("action", choices=["seed", "clear"])
    args = parser.parse_args(argv)

    engine = build_engine(get_settings())
    try:
        with build_session_factory(engine)() as db:
            if args.action == "seed":
                assets, findings = seed_demo_data(db)
                print(f"Added {assets} demo assets and {findings} demo findings (source = 'demo').")
            else:
                print(f"Removed {clear_demo_assets(db)} demo assets.")
    finally:
        engine.dispose()
    return 0


if __name__ == "__main__":
    sys.exit(main())
