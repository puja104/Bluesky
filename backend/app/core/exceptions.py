"""Domain errors raised by the service layer.

Services raise these instead of HTTP exceptions so business logic does not
depend on FastAPI; ``app.core.errors`` turns them into HTTP responses.
"""


class SecureStartError(Exception):
    status_code = 400

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class NotFoundError(SecureStartError):
    status_code = 404


class ConflictError(SecureStartError):
    status_code = 409


class InvalidInputError(SecureStartError):
    status_code = 422


class ServiceUnavailableError(SecureStartError):
    """A required external component (such as Nmap) is not available."""

    status_code = 503
