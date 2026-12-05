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
