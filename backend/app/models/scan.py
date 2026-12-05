"""Network scans and their results."""

from datetime import datetime

from sqlalchemy import JSON, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.db.types import UTCDateTime, db_enum, utc_now
from app.models.asset import Asset
from app.models.enums import ScanStatus
from app.scanning.profiles import ScanProfile


class Scan(Base):
    """One Nmap run against one target, and its audit trail."""

    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    target: Mapped[str] = mapped_column(String(64))
    profile: Mapped[ScanProfile] = mapped_column(db_enum(ScanProfile))
    status: Mapped[ScanStatus] = mapped_column(
        db_enum(ScanStatus), default=ScanStatus.PENDING, index=True
    )

    # The scope entry that authorized this scan. Copied as text too, so the
    # record survives if the scope entry is later deleted.
    scope_target_id: Mapped[int | None] = mapped_column(
        ForeignKey("scope_targets.id", ondelete="SET NULL")
    )
    scope_cidr: Mapped[str] = mapped_column(String(64))
    scope_authorized_by: Mapped[str] = mapped_column(String(200))

    command_line: Mapped[str | None] = mapped_column(Text)
    nmap_version: Mapped[str | None] = mapped_column(String(32))
    raw_output_file: Mapped[str | None] = mapped_column(String(255))
    error_message: Mapped[str | None] = mapped_column(Text)

    hosts_up: Mapped[int | None] = mapped_column(Integer)
    hosts_down: Mapped[int | None] = mapped_column(Integer)
    open_ports: Mapped[int | None] = mapped_column(Integer)

    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now)
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime)

    hosts: Mapped[list["ScanHost"]] = relationship(
        back_populates="scan",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="ScanHost.id",
    )


class ScanHost(Base):
    """A host that was up during a scan."""

    __tablename__ = "scan_hosts"
    __table_args__ = (UniqueConstraint("scan_id", "ip_address"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    asset_id: Mapped[int | None] = mapped_column(
        ForeignKey("assets.id", ondelete="SET NULL"), index=True
    )
    ip_address: Mapped[str] = mapped_column(String(45))
    hostname: Mapped[str | None] = mapped_column(String(253))
    mac_address: Mapped[str | None] = mapped_column(String(17))
    mac_vendor: Mapped[str | None] = mapped_column(String(200))
    os_guess: Mapped[str | None] = mapped_column(String(200))
    status_reason: Mapped[str | None] = mapped_column(String(64))

    scan: Mapped[Scan] = relationship(back_populates="hosts")
    asset: Mapped[Asset | None] = relationship()
    ports: Mapped[list["ScanPort"]] = relationship(
        back_populates="host",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="(ScanPort.protocol, ScanPort.port)",
    )


class ScanPort(Base):
    """A port Nmap reported on a host, with any service it identified."""

    __tablename__ = "scan_ports"
    __table_args__ = (UniqueConstraint("host_id", "protocol", "port"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    host_id: Mapped[int] = mapped_column(
        ForeignKey("scan_hosts.id", ondelete="CASCADE"), index=True
    )
    port: Mapped[int] = mapped_column(Integer)
    protocol: Mapped[str] = mapped_column(String(8))
    state: Mapped[str] = mapped_column(String(32))
    reason: Mapped[str | None] = mapped_column(String(64))
    service_name: Mapped[str | None] = mapped_column(String(100))
    product: Mapped[str | None] = mapped_column(String(200))
    version: Mapped[str | None] = mapped_column(String(100))
    extra_info: Mapped[str | None] = mapped_column(String(255))
    detection_method: Mapped[str | None] = mapped_column(String(16))
    confidence: Mapped[int | None] = mapped_column(Integer)
    cpes: Mapped[list[str]] = mapped_column(JSON, default=list)

    host: Mapped[ScanHost] = relationship(back_populates="ports")
