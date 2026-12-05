"""Asset inventory: devices known on the user's networks."""

from datetime import datetime

from sqlalchemy import Enum, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.db.types import UTCDateTime, utc_now
from app.models.enums import Criticality, DataSource, DeviceType


def _enum(enum_cls: type) -> Enum:
    # Stored as plain strings (with a CHECK constraint) so the schema is
    # portable between SQLite and PostgreSQL.
    return Enum(
        enum_cls,
        native_enum=False,
        validate_strings=True,
        length=32,
        values_callable=lambda members: [m.value for m in members],
    )


class Asset(Base):
    __tablename__ = "assets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ip_address: Mapped[str] = mapped_column(String(45), unique=True)
    hostname: Mapped[str | None] = mapped_column(String(253), index=True)
    mac_address: Mapped[str | None] = mapped_column(String(17))
    os_name: Mapped[str | None] = mapped_column(String(200))
    device_type: Mapped[DeviceType] = mapped_column(_enum(DeviceType), default=DeviceType.UNKNOWN)
    criticality: Mapped[Criticality] = mapped_column(_enum(Criticality), default=Criticality.MEDIUM)
    owner: Mapped[str | None] = mapped_column(String(200))
    notes: Mapped[str | None] = mapped_column(Text)
    source: Mapped[DataSource] = mapped_column(_enum(DataSource), index=True)

    first_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now)
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now, onupdate=utc_now)
