"""Parsing Nmap XML output.

Only information that is actually present in Nmap's output is extracted;
nothing is guessed or filled in. ``defusedxml`` is used so malicious XML
(entity expansion and similar attacks) cannot harm the server.

Hosts that Nmap reports as down are skipped.
"""

from dataclasses import dataclass, field
from datetime import UTC, datetime
from xml.etree.ElementTree import Element  # noqa: S405  (type only; parsing uses defusedxml)

from defusedxml import ElementTree
from defusedxml.common import DefusedXmlException


class NmapParseError(Exception):
    """The output is not valid Nmap XML."""


@dataclass
class ParsedService:
    port: int
    protocol: str
    state: str
    reason: str | None = None
    service_name: str | None = None
    product: str | None = None
    version: str | None = None
    extra_info: str | None = None
    os_type: str | None = None
    # "probed": Nmap confirmed the service by talking to it.
    # "table": only a guess from the port number.
    detection_method: str | None = None
    confidence: int | None = None
    cpes: list[str] = field(default_factory=list)


@dataclass
class ParsedHost:
    ip_address: str
    hostname: str | None = None
    mac_address: str | None = None
    mac_vendor: str | None = None
    os_guess: str | None = None
    status_reason: str | None = None
    services: list[ParsedService] = field(default_factory=list)


@dataclass
class ParsedScan:
    nmap_version: str | None
    command_line: str | None
    started_at: datetime | None
    finished_at: datetime | None
    exit_status: str | None
    error_message: str | None
    hosts_up: int
    hosts_down: int
    hosts: list[ParsedHost]


def parse_nmap_xml(xml_text: str) -> ParsedScan:
    try:
        root = ElementTree.fromstring(xml_text)
    except (ElementTree.ParseError, DefusedXmlException) as exc:
        raise NmapParseError(f"Could not read Nmap output: {exc}") from None
    if root.tag != "nmaprun":
        raise NmapParseError("Output is not Nmap XML (missing <nmaprun>)")

    finished = root.find("runstats/finished")
    totals = root.find("runstats/hosts")

    hosts = [parsed for host in root.findall("host") if (parsed := _parse_host(host)) is not None]

    return ParsedScan(
        nmap_version=root.get("version"),
        command_line=root.get("args"),
        started_at=_timestamp(root.get("start")),
        finished_at=_timestamp(finished.get("time")) if finished is not None else None,
        exit_status=finished.get("exit") if finished is not None else None,
        error_message=finished.get("errormsg") if finished is not None else None,
        hosts_up=(_int(totals.get("up")) or 0) if totals is not None else len(hosts),
        hosts_down=(_int(totals.get("down")) or 0) if totals is not None else 0,
        hosts=hosts,
    )


def _parse_host(host: Element) -> ParsedHost | None:
    status = host.find("status")
    if status is None or status.get("state") != "up":
        return None

    ip_address = None
    mac_address = mac_vendor = None
    for address in host.findall("address"):
        kind = address.get("addrtype")
        if kind in ("ipv4", "ipv6") and ip_address is None:
            ip_address = address.get("addr")
        elif kind == "mac":
            mac_address = address.get("addr")
            mac_vendor = address.get("vendor")
    if not ip_address:
        return None

    hostname = None
    for name in host.findall("hostnames/hostname"):
        # Prefer the name the user typed, then the reverse-DNS (PTR) name.
        if name.get("type") == "user" or hostname is None:
            hostname = name.get("name")

    services = [_parse_port(port) for port in host.findall("ports/port")]

    return ParsedHost(
        ip_address=ip_address,
        hostname=hostname,
        mac_address=mac_address,
        mac_vendor=mac_vendor,
        os_guess=_os_guess(host, services),
        status_reason=status.get("reason"),
        services=services,
    )


def _parse_port(port: Element) -> ParsedService:
    state = port.find("state")
    service = port.find("service")
    parsed = ParsedService(
        port=int(port.get("portid", "0")),
        protocol=port.get("protocol", "tcp"),
        state=state.get("state", "unknown") if state is not None else "unknown",
        reason=state.get("reason") if state is not None else None,
    )
    if service is not None:
        parsed.service_name = service.get("name")
        parsed.product = service.get("product")
        parsed.version = service.get("version")
        parsed.extra_info = service.get("extrainfo")
        parsed.os_type = service.get("ostype")
        parsed.detection_method = service.get("method")
        parsed.confidence = _int(service.get("conf"))
        parsed.cpes = [cpe.text for cpe in service.findall("cpe") if cpe.text]
    return parsed


def _os_guess(host: Element, services: list[ParsedService]) -> str | None:
    """Best OS information Nmap reported, or None.

    Uses OS detection results (``-O``) when present, otherwise the operating
    system that service detection reported for an open port.
    """
    best_match = None
    best_accuracy = -1
    for match in host.findall("os/osmatch"):
        accuracy = _int(match.get("accuracy")) or 0
        if accuracy > best_accuracy:
            best_match, best_accuracy = match.get("name"), accuracy
    if best_match:
        return best_match
    for service in services:
        if service.state == "open" and service.os_type:
            return service.os_type
    return None


def _timestamp(value: str | None) -> datetime | None:
    seconds = _int(value)
    return datetime.fromtimestamp(seconds, UTC) if seconds is not None else None


def _int(value: str | None) -> int | None:
    try:
        return int(value) if value is not None else None
    except ValueError:
        return None
