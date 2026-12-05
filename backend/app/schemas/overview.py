"""Response schema for the dashboard overview."""

from datetime import datetime

from pydantic import Field

from app.schemas.common import OutputModel


class OverviewRead(OutputModel):
    assets_total: int
    assets_by_source: dict[str, int] = Field(description="manual, scan, import and demo.")
    findings_total: int
    findings_by_source: dict[str, int]
    scope_entries: int
    scans_total: int
    scans_by_status: dict[str, int]
    last_scan_finished_at: datetime | None
    assessments_completed: int
    last_assessment_finished_at: datetime | None
    demo_data_present: bool = Field(
        description="True if any demonstration (non-real) assets or findings exist."
    )
