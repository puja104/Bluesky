"""Authorized scope: the networks the user is permitted to scan."""

from datetime import datetime

from sqlalchemy import Boolean, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.db.types import UTCDateTime, utc_now


class ScopeTarget(Base):
    __tablename__ = "scope_targets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(100))
    # Canonical CIDR text, e.g. "192.168.1.0/24" or "10.0.0.5/32".
    cidr: Mapped[str] = mapped_column(String(64), unique=True)
    description: Mapped[str | None] = mapped_column(Text)

    # Authorization record. These fields cannot be changed after creation.
    authorized_by: Mapped[str] = mapped_column(String(200))
    authorization_reference: Mapped[str | None] = mapped_column(String(200))
    authorized_at: Mapped[datetime] = mapped_column(UTCDateTime)
    expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime)

    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now, onupdate=utc_now)
