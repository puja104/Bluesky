"""Central error handling.

Unexpected exceptions are logged in full on the server but the client only
receives a generic message, so stack traces, file paths, SQL or other
internal details are never leaked in API responses.
"""

import logging

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.core.exceptions import SecureStartError

logger = logging.getLogger("securestart.errors")


async def domain_error_handler(request: Request, exc: SecureStartError) -> JSONResponse:
    # Messages of domain errors are written to be shown to users.
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.message})


async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    logger.exception("Unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse(
        status_code=500,
        content={"detail": "An internal error occurred."},
    )


def register_exception_handlers(app: FastAPI) -> None:
    app.add_exception_handler(SecureStartError, domain_error_handler)
    app.add_exception_handler(Exception, unhandled_exception_handler)
