"""Self-contained HTML report (one file, no external resources, printable).

Rendered with Jinja2 with autoescaping on: text from NVD records and from
scanned devices is untrusted and is always escaped. Links are only rendered
if they are http(s).
"""

from pathlib import Path
from urllib.parse import urlparse

from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape

from app.reports import text
from app.reports.builder import SecurityReport

_TEMPLATES = Path(__file__).parent / "templates"


def safe_url(url: str) -> str | None:
    try:
        parsed = urlparse(url)
    except ValueError:
        return None
    return url if parsed.scheme in ("http", "https") and parsed.netloc else None


_env = Environment(
    loader=FileSystemLoader(_TEMPLATES),
    autoescape=select_autoescape(["html"]),
    undefined=StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
)
_env.filters["level_label"] = text.level_label
_env.filters["status_label"] = lambda s: text.STATUS_LABELS.get(str(s), str(s))
_env.filters["basis_label"] = lambda b: text.BASIS_LABELS.get(b, b)
_env.filters["datetime"] = text.fmt_datetime
_env.filters["date"] = text.fmt_date
_env.filters["safe_url"] = safe_url


def render_html(report: SecurityReport) -> str:
    return _env.get_template("report.html").render(
        report=report,
        text=text,
        colours=text.LEVEL_COLOURS,
        levels=list(text.LEVEL_LABELS),
        methodology=text.methodology(report),
        demo_note=text.demo_exclusion_note(report),
    )
