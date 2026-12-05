"""Scan lifecycle: request, authorization check, execution and results.

Flow:

1. ``create_scan`` validates the target and checks it is inside the
   authorized scope. The scan is saved as ``pending``.
2. The executor (``app.scanning.executor``) calls ``execute_scan`` in a
   background thread. Scope is checked again, because it may have been
   deactivated or expired while the scan was waiting.
3. Nmap runs with the profile's fixed arguments. Its XML output is saved
   to the scans/ folder and parsed.
4. Hosts and ports are stored, and the asset inventory is updated: new
   hosts are added with ``source = "scan"``; existing assets get
   ``last_seen`` updated and empty fields filled in, but values entered by
   a person are never overwritten.
"""

import logging
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload, sessionmaker

from app.core.config import Settings
from app.core.exceptions import (
    ConflictError,
    InvalidInputError,
    NotFoundError,
    ServiceUnavailableError,
)
from app.core.validators import normalize_hostname, normalize_mac_address, parse_network
from app.models.asset import Asset
from app.models.enums import DataSource, ScanStatus
from app.models.scan import Scan, ScanHost, ScanPort
from app.scanning.parser import NmapParseError, ParsedHost, parse_nmap_xml
from app.scanning.profiles import PROFILES, build_command
from app.scanning.runner import ScanExecutionError, ScanRunner
from app.schemas.scan import ScanCreate
from app.services import scope_service

logger = logging.getLogger("securestart.scans")

INTERRUPTED_MESSAGE = "The server stopped before this scan finished"


# --- Requesting scans -------------------------------------------------------


def create_scan(db: Session, data: ScanCreate, settings: Settings, runner: ScanRunner) -> Scan:
    try:
        network = parse_network(data.target, settings.max_scan_addresses)
    except ValueError as exc:
        raise InvalidInputError(str(exc)) from None

    target = str(network) if network.num_addresses > 1 else str(network.network_address)
    scope = scope_service.effective_scope_containing(db, network)
    if scope is None:
        raise InvalidInputError(
            f"{target} is not inside an active, unexpired authorized scope entry. "
            "Add it to the authorized scope before scanning."
        )

    if not runner.info().available:
        raise ServiceUnavailableError(
            "Nmap is not installed on the server, or SECURESTART_NMAP_PATH is wrong"
        )

    scan = Scan(
        target=target,
        profile=data.profile,
        status=ScanStatus.PENDING,
        scope_target_id=scope.id,
        scope_cidr=scope.cidr,
        scope_authorized_by=scope.authorized_by,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    logger.info("Scan %s queued: %s (%s)", scan.id, scan.target, scan.profile)
    return scan


# --- Running scans ----------------------------------------------------------


def execute_scan(
    session_factory: sessionmaker[Session],
    scan_id: int,
    runner: ScanRunner,
    settings: Settings,
) -> None:
    """Run a pending scan to completion. Never raises: failures are recorded."""
    with session_factory() as db:
        scan = db.get(Scan, scan_id)
        if scan is None or scan.status != ScanStatus.PENDING:
            return
        try:
            _run(db, scan, runner, settings)
        except (ScanExecutionError, NmapParseError, InvalidInputError) as exc:
            _fail(db, scan, str(exc))
        except Exception:
            logger.exception("Scan %s failed unexpectedly", scan_id)
            _fail(db, scan, "An internal error occurred while running the scan")


def _run(db: Session, scan: Scan, runner: ScanRunner, settings: Settings) -> None:
    network = parse_network(scan.target, settings.max_scan_addresses)
    if scope_service.effective_scope_containing(db, network) is None:
        raise InvalidInputError(
            "The target is no longer inside an active authorized scope entry; scan not run"
        )

    engine = runner.info()
    if not engine.available or engine.path is None:
        raise ScanExecutionError("Nmap is not installed or could not be found")

    command = build_command(engine.path, scan.profile, scan.target)
    scan.status = ScanStatus.RUNNING
    scan.started_at = datetime.now(UTC)
    scan.command_line = " ".join(command)
    scan.nmap_version = engine.version
    db.commit()

    xml_output = runner.run(command, timeout=settings.scan_timeout_seconds)
    scan.raw_output_file = _save_raw_output(settings.scan_output_dir, scan.id, xml_output)

    result = parse_nmap_xml(xml_output)
    if result.exit_status == "error":
        raise ScanExecutionError(result.error_message or "Nmap reported an error")

    finished_at = result.finished_at or datetime.now(UTC)
    open_ports = 0
    for parsed_host in result.hosts:
        host = _store_host(db, scan, parsed_host, finished_at)
        open_ports += sum(1 for port in host.ports if port.state == "open")

    scan.nmap_version = result.nmap_version or scan.nmap_version
    scan.hosts_up = result.hosts_up
    scan.hosts_down = result.hosts_down
    scan.open_ports = open_ports
    scan.status = ScanStatus.COMPLETED
    scan.finished_at = datetime.now(UTC)
    db.commit()
    logger.info("Scan %s completed: %s hosts up, %s open ports", scan.id, scan.hosts_up, open_ports)


def _fail(db: Session, scan: Scan, message: str) -> None:
    db.rollback()
    scan.status = ScanStatus.FAILED
    scan.error_message = message[:1000]
    scan.finished_at = datetime.now(UTC)
    db.commit()
    logger.warning("Scan %s failed: %s", scan.id, message)


def _save_raw_output(directory: Path, scan_id: int, xml_output: str) -> str | None:
    """Keep Nmap's original XML as evidence. Returns the file name."""
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    name = f"scan_{scan_id}_{stamp}.xml"
    try:
        directory.mkdir(parents=True, exist_ok=True)
        (directory / name).write_text(xml_output, encoding="utf-8")
    except OSError:
        logger.exception("Could not save raw output of scan %s", scan_id)
        return None
    return name


def _store_host(db: Session, scan: Scan, parsed: ParsedHost, seen_at: datetime) -> ScanHost:
    hostname = _clean(normalize_hostname, parsed.hostname)
    mac_address = _clean(normalize_mac_address, parsed.mac_address)

    asset = _update_inventory(db, parsed, hostname, mac_address, seen_at)

    host = ScanHost(
        scan=scan,
        asset=asset,
        ip_address=parsed.ip_address,
        hostname=hostname,
        mac_address=mac_address,
        mac_vendor=_truncate(parsed.mac_vendor, 200),
        os_guess=_truncate(parsed.os_guess, 200),
        status_reason=_truncate(parsed.status_reason, 64),
    )
    for service in parsed.services:
        host.ports.append(
            ScanPort(
                port=service.port,
                protocol=_truncate(service.protocol, 8) or "tcp",
                state=_truncate(service.state, 32) or "unknown",
                reason=_truncate(service.reason, 64),
                service_name=_truncate(service.service_name, 100),
                product=_truncate(service.product, 200),
                version=_truncate(service.version, 100),
                extra_info=_truncate(service.extra_info, 255),
                detection_method=_truncate(service.detection_method, 16),
                confidence=service.confidence,
                cpes=service.cpes,
            )
        )
    db.add(host)
    return host


def _update_inventory(
    db: Session,
    parsed: ParsedHost,
    hostname: str | None,
    mac_address: str | None,
    seen_at: datetime,
) -> Asset:
    asset = db.scalar(select(Asset).where(Asset.ip_address == parsed.ip_address))
    os_name = _truncate(parsed.os_guess, 200)
    if asset is None:
        asset = Asset(
            ip_address=parsed.ip_address,
            hostname=hostname,
            mac_address=mac_address,
            os_name=os_name,
            source=DataSource.SCAN,
            first_seen=seen_at,
            last_seen=seen_at,
        )
        db.add(asset)
        return asset

    # Fill gaps only; never overwrite what a person entered.
    asset.hostname = asset.hostname or hostname
    asset.mac_address = asset.mac_address or mac_address
    asset.os_name = asset.os_name or os_name
    if asset.last_seen is None or seen_at > asset.last_seen:
        asset.last_seen = seen_at
    return asset


def _clean(normalizer, value: str | None) -> str | None:
    if not value:
        return None
    try:
        return normalizer(value)
    except ValueError:
        return None


def _truncate(value: str | None, length: int) -> str | None:
    return value[:length] if value else None


def mark_interrupted_scans(db: Session) -> int:
    """Fail scans left pending or running by a previous server process."""
    stale = list(
        db.scalars(select(Scan).where(Scan.status.in_([ScanStatus.PENDING, ScanStatus.RUNNING])))
    )
    for scan in stale:
        scan.status = ScanStatus.FAILED
        scan.error_message = INTERRUPTED_MESSAGE
        scan.finished_at = datetime.now(UTC)
    db.commit()
    return len(stale)


# --- Reading results ----------------------------------------------------------


def list_scans(
    db: Session, *, limit: int, offset: int, status: ScanStatus | None = None
) -> tuple[list[Scan], int]:
    query = select(Scan)
    if status is not None:
        query = query.where(Scan.status == status)
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    items = db.scalars(query.order_by(Scan.id.desc()).limit(limit).offset(offset))
    return list(items), total


def get_scan(db: Session, scan_id: int, *, with_results: bool = False) -> Scan:
    query = select(Scan).where(Scan.id == scan_id)
    if with_results:
        query = query.options(selectinload(Scan.hosts).selectinload(ScanHost.ports))
    scan = db.scalar(query)
    if scan is None:
        raise NotFoundError("Scan not found")
    return scan


def delete_scan(db: Session, scan_id: int) -> None:
    """Delete a finished scan and its results. Assets are kept."""
    scan = get_scan(db, scan_id)
    if scan.status in (ScanStatus.PENDING, ScanStatus.RUNNING):
        raise ConflictError("A scan cannot be deleted while it is pending or running")
    db.delete(scan)
    db.commit()


def latest_services_for_asset(db: Session, asset_id: int) -> ScanHost | None:
    """The asset's host record from its most recent completed port scan."""
    port_profiles = [name for name, spec in PROFILES.items() if spec.detects_services]
    return db.scalar(
        select(ScanHost)
        .join(Scan)
        .where(
            ScanHost.asset_id == asset_id,
            Scan.status == ScanStatus.COMPLETED,
            Scan.profile.in_(port_profiles),
        )
        .options(selectinload(ScanHost.ports), selectinload(ScanHost.scan))
        .order_by(Scan.finished_at.desc(), Scan.id.desc())
        .limit(1)
    )
