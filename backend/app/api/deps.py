"""Dependencies shared by API routes."""

from typing import Annotated

from fastapi import Depends, Request

from app.core.config import Settings


def get_app_settings(request: Request) -> Settings:
    """Settings of the running app (tests may use their own)."""
    return request.app.state.settings


AppSettings = Annotated[Settings, Depends(get_app_settings)]
