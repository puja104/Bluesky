"""Shared test fixtures.

Every test gets its own application backed by a temporary SQLite file, so
tests never touch your development database.
"""

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

import app.models  # noqa: F401  (registers every table)
from app.core.config import Settings
from app.db.base import Base
from app.db.session import build_engine, build_session_factory
from app.main import create_app
from app.scanning.executor import ScanExecutor
from app.scanning.runner import EngineInfo, ScanExecutionError

FIXTURES = Path(__file__).parent / "fixtures" / "nmap"


def fixture_xml(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


class FakeRunner:
    """Stands in for Nmap: records commands and replays recorded output."""

    def __init__(self, output: str | None = None, *, available: bool = True) -> None:
        self.output = output
        self.available = available
        self.error: str | None = None
        self.commands: list[list[str]] = []

    def info(self) -> EngineInfo:
        if not self.available:
            return EngineInfo(available=False, path=None, version=None)
        return EngineInfo(available=True, path="/usr/bin/nmap", version="7.94SVN")

    def run(self, args: list[str], timeout: int) -> str:
        self.commands.append(args)
        if self.error:
            raise ScanExecutionError(self.error)
        assert self.output is not None, "FakeRunner has no output configured"
        return self.output


@pytest.fixture
def test_settings(tmp_path: Path) -> Settings:
    return Settings(
        environment="test",
        database_url=f"sqlite:///{tmp_path / 'test.db'}",
        scan_output_dir=tmp_path / "scans",
        _env_file=None,
    )


@pytest.fixture
def client(test_settings: Settings) -> Iterator[TestClient]:
    app = create_app(test_settings)
    Base.metadata.create_all(app.state.engine)
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def db_session(test_settings: Settings) -> Iterator[Session]:
    engine = build_engine(test_settings)
    Base.metadata.create_all(engine)
    with build_session_factory(engine)() as session:
        yield session
    engine.dispose()


@pytest.fixture
def fake_runner() -> FakeRunner:
    return FakeRunner(fixture_xml("localhost_quick.xml"))


@pytest.fixture
def scan_client(test_settings: Settings, fake_runner: FakeRunner) -> Iterator[TestClient]:
    """An app whose scans use the fake runner and finish before the response."""
    app = create_app(test_settings)
    Base.metadata.create_all(app.state.engine)
    app.state.scan_runner = fake_runner
    app.state.scan_executor = ScanExecutor(
        app.state.session_factory, fake_runner, test_settings, synchronous=True
    )
    with TestClient(app) as test_client:
        yield test_client
