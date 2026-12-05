"""SQLAlchemy database models.

Every model is imported here so that ``Base.metadata`` knows about all
tables (Alembic relies on this when generating migrations).
"""

from app.models.asset import Asset
from app.models.enums import (
    Confidence,
    Criticality,
    DataSource,
    DeviceType,
    FindingStatus,
    JobStatus,
    ScanStatus,
    Severity,
)
from app.models.scan import Scan, ScanHost, ScanPort
from app.models.scope import ScopeTarget
from app.models.vulnerability import Assessment, CpeLookup, Finding, Vulnerability

__all__ = [
    "Assessment",
    "Asset",
    "Confidence",
    "CpeLookup",
    "Criticality",
    "DataSource",
    "DeviceType",
    "Finding",
    "FindingStatus",
    "JobStatus",
    "Scan",
    "ScanHost",
    "ScanPort",
    "ScanStatus",
    "ScopeTarget",
    "Severity",
    "Vulnerability",
]
