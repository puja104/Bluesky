"""Logging setup shared by the whole application."""

import logging

LOG_FORMAT = "%(asctime)s %(levelname)-8s %(name)s: %(message)s"


def configure_logging(level: str = "INFO") -> None:
    """Configure the root logger once, at application start-up."""
    logging.basicConfig(level=level, format=LOG_FORMAT, force=True)
    # fontTools (used for PDF reports) logs every font-subsetting step at INFO.
    logging.getLogger("fontTools").setLevel(logging.WARNING)
