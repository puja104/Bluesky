"""SecureStart API entry point.

Run locally from the ``backend/`` directory with::

    uvicorn app.main:app --reload
"""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.exc import SQLAlchemyError

from app import __version__
from app.api.routes import (
    assessments,
    assets,
    findings,
    health,
    overview,
    reports,
    risk,
    scans,
    scope,
)
from app.core.background import BackgroundExecutor
from app.core.config import Settings, get_settings
from app.core.errors import register_exception_handlers
from app.core.logging import configure_logging
from app.db.session import build_engine, build_session_factory
from app.scanning.runner import NmapRunner
from app.services.scan_service import mark_interrupted_scans
from app.services.vulnerability_service import mark_interrupted_assessments
from app.vulnerabilities.nvd import NvdClient

logger = logging.getLogger("securestart")

API_PREFIX = "/api/v1"


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build a configured application instance.

    Tests pass their own ``Settings`` (for example a temporary database);
    the server uses the settings read from the environment.
    """
    settings = settings or get_settings()
    configure_logging(settings.log_level)

    engine = build_engine(settings)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        logger.info("Starting %s (%s)", settings.app_name, settings.environment)
        _recover_interrupted_jobs(app)
        yield
        app.state.scan_executor.shutdown()
        app.state.assessment_executor.shutdown()
        engine.dispose()

    app = FastAPI(
        title=settings.app_name,
        description="Cybersecurity assessment platform for small businesses",
        version=__version__,
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.engine = engine
    app.state.session_factory = build_session_factory(engine)
    app.state.scan_runner = NmapRunner(settings.nmap_path)
    app.state.scan_executor = BackgroundExecutor(settings.max_concurrent_scans)
    app.state.nvd_client = NvdClient(
        base_url=settings.nvd_base_url,
        api_key=settings.nvd_api_key.get_secret_value() if settings.nvd_api_key else None,
        timeout=settings.nvd_timeout_seconds,
    )
    # One assessment at a time keeps NVD requests within the rate limit.
    app.state.assessment_executor = BackgroundExecutor(max_workers=1)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        allow_headers=["Content-Type", "Authorization"],
    )
    register_exception_handlers(app)

    app.include_router(health.router)
    app.include_router(scope.router, prefix=API_PREFIX)
    app.include_router(assets.router, prefix=API_PREFIX)
    app.include_router(scans.router, prefix=API_PREFIX)
    app.include_router(assessments.router, prefix=API_PREFIX)
    app.include_router(findings.router, prefix=API_PREFIX)
    app.include_router(risk.router, prefix=API_PREFIX)
    app.include_router(overview.router, prefix=API_PREFIX)
    app.include_router(reports.router, prefix=API_PREFIX)

    return app


def _recover_interrupted_jobs(app: FastAPI) -> None:
    """Mark scans and assessments left unfinished by a previous process as failed."""
    try:
        with app.state.session_factory() as db:
            scans = mark_interrupted_scans(db)
            assessments = mark_interrupted_assessments(db)
    except SQLAlchemyError:
        logger.warning(
            "Could not check for interrupted jobs. Has the database been created? "
            "Run 'alembic upgrade head' in the backend/ folder."
        )
        return
    if scans or assessments:
        logger.warning(
            "Marked %s interrupted scan(s) and %s assessment(s) as failed", scans, assessments
        )


app = create_app()
