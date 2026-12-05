"""Enumerations shared by models and API schemas."""

from enum import StrEnum


class DataSource(StrEnum):
    """Where a record came from. Shown everywhere so real and demo data never mix."""

    MANUAL = "manual"  # entered by a user
    SCAN = "scan"  # created by a real scan (Phase 2); never settable through the API
    IMPORT = "import"  # imported from a file (future)
    DEMO = "demo"  # demonstration data from the seed command; not real


class DeviceType(StrEnum):
    SERVER = "server"
    WORKSTATION = "workstation"
    LAPTOP = "laptop"
    NETWORK_DEVICE = "network_device"
    FIREWALL = "firewall"
    PRINTER = "printer"
    IOT = "iot"
    MOBILE = "mobile"
    VIRTUAL_MACHINE = "virtual_machine"
    OTHER = "other"
    UNKNOWN = "unknown"


class Criticality(StrEnum):
    """How important an asset is to the business; used for risk scoring (Phase 4)."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ScanStatus(StrEnum):
    PENDING = "pending"  # accepted, waiting for a free worker
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class JobStatus(StrEnum):
    """Status of a background job such as a vulnerability assessment."""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class Severity(StrEnum):
    """Severity as published by NVD for the CVE's CVSS score."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    NONE = "none"
    UNKNOWN = "unknown"  # NVD has not scored this CVE yet


# Highest first; used to sort findings.
SEVERITY_ORDER = [
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.NONE,
    Severity.UNKNOWN,
]


class FindingStatus(StrEnum):
    OPEN = "open"
    RESOLVED = "resolved"  # fixed, or no longer detected
    ACCEPTED_RISK = "accepted_risk"  # known and deliberately accepted
    FALSE_POSITIVE = "false_positive"  # checked and found not to apply


class Confidence(StrEnum):
    """How strong the evidence for a finding is."""

    # Nmap confirmed the exact upstream version (probe confidence 8-10) and
    # the service shows no sign of being a Linux distribution's own build.
    HIGH = "high"
    # The version may not tell the whole story: Nmap was less certain, or the
    # service is a distribution build that may contain back-ported fixes.
    MEDIUM = "medium"
