"""Shared test fixtures.

Every test gets its own application backed by a temporary SQLite file, so
tests never touch your development database.
"""

from collections.abc import Iterator
from pathlib import Path

import httpx2
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

import app.models  # noqa: F401  (registers every table)
from app.core.background import BackgroundExecutor
from app.core.config import Settings
from app.db.base import Base
from app.db.session import build_engine, build_session_factory
from app.main import create_app
from app.scanning.runner import EngineInfo, ScanExecutionError
from app.vulnerabilities.nvd import NvdClient

FIXTURES = Path(__file__).parent / "fixtures" / "nmap"
NVD_FIXTURES = Path(__file__).parent / "fixtures" / "nvd"

# Real NVD responses by the CPE they were requested for (see fixtures/nvd/README.md).
NVD_RESPONSES = {
    "cpe:2.3:a:openbsd:openssh:9.6p1:*:*:*:*:*:*:*": "openssh_9.6p1.json",
    "cpe:2.3:a:python:simplehttpserver:0.6:*:*:*:*:*:*:*": "simplehttpserver_0.6_empty.json",
}
EMPTY_NVD_RESPONSE = '{"resultsPerPage":0,"startIndex":0,"totalResults":0,"vulnerabilities":[]}'


def fixture_xml(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


class FakeNvd:
    """Mock NVD API: replays recorded responses and records the requests."""

    def __init__(self) -> None:
        self.requests: list[httpx2.Request] = []
        self.fail_with: int | None = None

    def handler(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        if self.fail_with is not None:
            return httpx2.Response(self.fail_with)
        cpe = request.url.params.get("cpeName")
        name = NVD_RESPONSES.get(cpe)
        body = (NVD_FIXTURES / name).read_text(encoding="utf-8") if name else EMPTY_NVD_RESPONSE
        return httpx2.Response(200, text=body, headers={"Content-Type": "application/json"})

    def client(self) -> NvdClient:
        return NvdClient(
            base_url="https://nvd.test/rest/json/cves/2.0",
            transport=httpx2.MockTransport(self.handler),
            min_interval=0,
            sleep=lambda _seconds: None,
        )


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
def fake_nvd() -> FakeNvd:
    return FakeNvd()


@pytest.fixture
def scan_client(
    test_settings: Settings, fake_runner: FakeRunner, fake_nvd: FakeNvd
) -> Iterator[TestClient]:
    """An app using the fake Nmap runner and fake NVD; jobs finish before responding."""
    app = create_app(test_settings)
    Base.metadata.create_all(app.state.engine)
    app.state.scan_runner = fake_runner
    app.state.scan_executor = BackgroundExecutor(1, synchronous=True)
    app.state.nvd_client = fake_nvd.client()
    app.state.assessment_executor = BackgroundExecutor(1, synchronous=True)

    with TestClient(app) as test_client:
        yield test_client
