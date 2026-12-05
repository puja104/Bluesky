"""Downloadable security reports."""

from datetime import UTC, datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Query, Response

from app.db.session import DbSession
from app.reports.builder import ReportOptions, build_report
from app.reports.csv_export import render_csv
from app.reports.html_report import render_html
from app.reports.pdf_report import render_pdf

router = APIRouter(prefix="/reports", tags=["reports"])

_MEDIA_TYPES = {
    "pdf": "application/pdf",
    "html": "text/html; charset=utf-8",
    "csv": "text/csv; charset=utf-8",
}


@router.get(
    "/security",
    response_class=Response,
    responses={200: {"content": {media: {} for media in _MEDIA_TYPES.values()}}},
)
def security_report(
    db: DbSession,
    format: Literal["pdf", "html", "csv"] = "pdf",
    include_demo: Annotated[
        bool, Query(description="Include demonstration data (always clearly marked).")
    ] = False,
    organisation: Annotated[
        str | None,
        Query(
            max_length=100,
            pattern=r"^[^\x00-\x1f\x7f]*$",
            description="Name printed on the report.",
        ),
    ] = None,
) -> Response:
    """The security assessment report, built from the current data.

    ``pdf`` and ``html`` give the full report; ``csv`` lists every finding for
    spreadsheets. Demo data is left out unless ``include_demo=true``.
    """
    now = datetime.now(UTC)
    report = build_report(
        db,
        ReportOptions(include_demo=include_demo, organisation=(organisation or "").strip() or None),
        now,
    )
    if format == "pdf":
        body: bytes | str = render_pdf(report)
    elif format == "html":
        body = render_html(report)
    else:
        body = render_csv(report)

    filename = f"securestart-report-{now:%Y%m%d-%H%M}.{format}"
    return Response(
        content=body,
        media_type=_MEDIA_TYPES[format],
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            # Reports describe weaknesses: do not let browsers or proxies keep copies.
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )
