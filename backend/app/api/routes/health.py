"""Service status endpoints."""

import logging
from typing import Annotated

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.db.session import get_db

logger = logging.getLogger("securestart.health")

router = APIRouter(tags=["health"])


@router.get("/")
def home() -> dict[str, str]:
    return {
        "message": "Welcome to SecureStart!",
        "status": "API is running",
    }


@router.get("/health")
def health_check(db: Annotated[Session, Depends(get_db)]):
    """Report whether the API and its database are working.

    Returns 200 when healthy and 503 when the database cannot be reached,
    so monitoring tools can rely on the status code alone.
    """
    try:
        db.execute(text("SELECT 1"))
    except SQLAlchemyError:
        logger.exception("Database health check failed")
        return JSONResponse(
            status_code=503,
            content={"status": "unhealthy", "database": "unavailable"},
        )
    return {"status": "healthy", "database": "ok"}
