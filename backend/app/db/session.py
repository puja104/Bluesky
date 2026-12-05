"""Database engine and session handling.

The engine is created per application instance (see ``app.main.create_app``)
and stored on ``app.state``. Routes get a session through the ``get_db``
dependency, which always closes it afterwards. Switching from SQLite to
PostgreSQL only requires changing ``SECURESTART_DATABASE_URL``.
"""

from collections.abc import Iterator
from typing import Annotated

from fastapi import Depends, Request
from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings


def build_engine(settings: Settings) -> Engine:
    connect_args: dict = {}
    if settings.is_sqlite:
        # FastAPI may use a session from a different thread than the one
        # that created it; SQLAlchemy's pool keeps each connection safe.
        connect_args["check_same_thread"] = False

    engine = create_engine(settings.database_url, connect_args=connect_args)

    if settings.is_sqlite:
        # SQLite does not enforce foreign keys unless asked to, per connection.
        @event.listens_for(engine, "connect")
        def _enable_sqlite_foreign_keys(dbapi_connection, _record) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

    return engine


def build_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def get_db(request: Request) -> Iterator[Session]:
    """FastAPI dependency that yields a database session for one request."""
    session_factory: sessionmaker[Session] = request.app.state.session_factory
    with session_factory() as session:
        yield session


# Shorthand for route signatures: ``def route(db: DbSession): ...``
DbSession = Annotated[Session, Depends(get_db)]
