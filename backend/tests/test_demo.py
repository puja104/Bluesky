import ipaddress

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.demo import DEMO_ASSETS, clear_demo_assets, seed_demo_assets
from app.models.asset import Asset
from app.models.enums import DataSource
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
