from fastapi import APIRouter
from fastapi.testclient import TestClient
from sqlalchemy import create_engine

from app.core.config import Settings
from app.db.session import build_session_factory
from app.main import create_app


def test_home(client: TestClient) -> None:
    response = client.get("/")
    assert response.status_code == 200
    assert response.json() == {
        "message": "Welcome to SecureStart!",
        "status": "API is running",
    }


def test_health_ok(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "healthy", "database": "ok"}


def test_health_reports_database_failure(test_settings: Settings, tmp_path) -> None:
    app = create_app(test_settings)
    # Point the app at a database file inside a directory that does not exist.
    broken_engine = create_engine(f"sqlite:///{tmp_path / 'missing' / 'x.db'}")
    app.state.session_factory = build_session_factory(broken_engine)

    with TestClient(app) as client:
        response = client.get("/health")

    assert response.status_code == 503
    assert response.json() == {"status": "unhealthy", "database": "unavailable"}


def test_unexpected_errors_do_not_leak_details(test_settings: Settings) -> None:
    app = create_app(test_settings)
    router = APIRouter()

    @router.get("/boom")
    def boom() -> None:
        raise RuntimeError("secret internal detail")

    app.include_router(router)

    with TestClient(app, raise_server_exceptions=False) as client:
        response = client.get("/boom")

    assert response.status_code == 500
    assert response.json() == {"detail": "An internal error occurred."}
    assert "secret" not in response.text


def test_cors_allows_only_configured_origins(client: TestClient) -> None:
    allowed = client.get("/health", headers={"Origin": "http://localhost:5173"})
    assert allowed.headers.get("access-control-allow-origin") == "http://localhost:5173"

    blocked = client.get("/health", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in blocked.headers
