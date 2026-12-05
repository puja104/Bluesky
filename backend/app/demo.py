"""Demonstration data for trying SecureStart without scanning anything.

Usage (from the backend/ directory, after ``alembic upgrade head``)::

    python -m app.demo seed     # add demo assets
    python -m app.demo clear    # remove all demo assets (and nothing else)

Every record created here:

- has ``source = "demo"``, which the API and UI always show;
- uses IP addresses from the ranges reserved for documentation
  (RFC 5737: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), which never
  belong to real devices;
- uses ``.example`` hostnames (RFC 2606) and says "DEMO DATA" in its notes.

No scope entries are created: demo data never authorizes a real scan.
"""

import argparse
import sys

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.session import build_engine, build_session_factory
from app.models.asset import Asset
from app.models.enums import Criticality, DataSource, DeviceType
from app.schemas.asset import AssetCreate
from app.services.asset_service import create_asset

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


def clear_demo_assets(db: Session) -> int:
    """Delete every asset whose source is ``demo``. Returns the number removed."""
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
                print(f"Added {seed_demo_assets(db)} demo assets (source = 'demo').")
            else:
                print(f"Removed {clear_demo_assets(db)} demo assets.")
    finally:
        engine.dispose()
    return 0


if __name__ == "__main__":
    sys.exit(main())
