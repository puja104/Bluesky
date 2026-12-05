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
from app.api.routes import assets, health, scans, scope
from app.core.config import Settings, get_settings
from app.core.errors import register_exception_handlers
from app.core.logging import configure_logging
from app.db.session import build_engine, build_session_factory
from app.scanning.executor import ScanExecutor
from app.scanning.runner import NmapRunner
from app.services.scan_service import mark_interrupted_scans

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
        _recover_interrupted_scans(app)
        yield
        app.state.scan_executor.shutdown()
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
    app.state.scan_executor = ScanExecutor(
        app.state.session_factory, app.state.scan_runner, settings
    )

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

    return app


def _recover_interrupted_scans(app: FastAPI) -> None:
    try:
        with app.state.session_factory() as db:
            count = mark_interrupted_scans(db)
    except SQLAlchemyError:
        logger.warning(
            "Could not check for interrupted scans. Has the database been created? "
            "Run 'alembic upgrade head' in the backend/ folder."
        )
        return
    if count:
        logger.warning("Marked %s interrupted scan(s) as failed", count)


app = create_app()
