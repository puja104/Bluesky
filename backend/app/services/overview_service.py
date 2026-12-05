"""Counts for the dashboard header: what data SecureStart holds and where it came from.

``demo_data_present`` lets the UI show a "Demo data" banner whenever any
demonstration record exists, so demo and real results are never confused.
"""

from collections import Counter

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.models.enums import DataSource, JobStatus, ScanStatus
from app.models.scan import Scan
from app.models.scope import ScopeTarget
from app.models.vulnerability import Assessment, Finding


def _counts(db: Session, column) -> Counter:
    rows = db.execute(select(column, func.count()).group_by(column))
    return Counter({value: count for value, count in rows})


def overview(db: Session) -> dict:
    assets_by_source = _counts(db, Asset.source)
    findings_by_source = _counts(db, Finding.source)
    scans_by_status = _counts(db, Scan.status)
    return {
        "assets_total": sum(assets_by_source.values()),
        "assets_by_source": {s.value: assets_by_source.get(s, 0) for s in DataSource},
        "findings_total": sum(findings_by_source.values()),
        "findings_by_source": {s.value: findings_by_source.get(s, 0) for s in DataSource},
        "scope_entries": db.scalar(select(func.count()).select_from(ScopeTarget)) or 0,
        "scans_total": sum(scans_by_status.values()),
        "scans_by_status": {s.value: scans_by_status.get(s, 0) for s in ScanStatus},
        "last_scan_finished_at": db.scalar(
            select(func.max(Scan.finished_at)).where(Scan.status == ScanStatus.COMPLETED)
        ),
        "assessments_completed": db.scalar(
            select(func.count())
            .select_from(Assessment)
            .where(Assessment.status == JobStatus.COMPLETED)
        )
        or 0,
        "last_assessment_finished_at": db.scalar(
            select(func.max(Assessment.finished_at)).where(Assessment.status == JobStatus.COMPLETED)
        ),
        "demo_data_present": bool(
            assets_by_source.get(DataSource.DEMO) or findings_by_source.get(DataSource.DEMO)
        ),
    }
