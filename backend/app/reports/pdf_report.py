"""PDF report, built with fpdf2 (pure Python, so it works on every OS).

Uses the bundled DejaVu Sans font so any character in NVD text or device
banners can be shown. Risk levels are printed as a shape plus a word, never
colour alone, so the report also reads correctly in black and white.
"""

from pathlib import Path

from fpdf import FPDF
from fpdf.enums import TableBordersLayout, XPos, YPos
from fpdf.fonts import FontFace

from app.reports import text
from app.reports.builder import SecurityReport
from app.reports.html_report import safe_url

FONT_DIR = Path(__file__).parent / "fonts"
FONT = "DejaVu"

INK = (25, 25, 25)
MUTED = (102, 102, 102)
RULE = (194, 194, 194)
DEMO_FILL = (255, 244, 214)
HEADING_FILL = (243, 243, 243)
HEADINGS = FontFace(emphasis="BOLD", color=MUTED, size_pt=8, fill_color=HEADING_FILL)

# A shape per level, mirroring the dashboard's icons, for black-and-white printing.
LEVEL_SYMBOLS = {
    "critical": "■",
    "high": "▲",
    "medium": "◆",
    "low": "●",
    "none": "✓",
    "not_assessed": "○",
}


def level_text(level: str) -> str:
    return f"{LEVEL_SYMBOLS.get(level, '')} {text.level_label(level)}".strip()


def _hex_to_rgb(colour: str) -> tuple[int, int, int]:
    return int(colour[1:3], 16), int(colour[3:5], 16), int(colour[5:7], 16)


class ReportPDF(FPDF):
    def __init__(self, report: SecurityReport) -> None:
        super().__init__(format="A4")
        self.report = report
        self.add_font(FONT, "", FONT_DIR / "DejaVuSans.ttf")
        self.add_font(FONT, "B", FONT_DIR / "DejaVuSans-Bold.ttf")
        self.set_margins(18, 18, 18)
        self.set_auto_page_break(True, margin=18)
        self.set_title(text.TITLE)
        self.set_creator(f"SecureStart {report.app_version}")
        self.set_text_color(*INK)

    # Page furniture -------------------------------------------------------
    def header(self) -> None:
        if self.page_no() == 1:
            return
        self.set_font(FONT, "", 8)
        self.set_text_color(*MUTED)
        title = text.TITLE + (f": {self.report.organisation}" if self.report.organisation else "")
        self.cell(0, 5, title, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        if self.report.includes_demo:
            self.set_fill_color(*DEMO_FILL)
            self.set_text_color(*INK)
            self.set_font(FONT, "B", 8)
            self.cell(
                0, 5, "CONTAINS DEMONSTRATION DATA", fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT
            )
        self.ln(3)
        self.set_text_color(*INK)

    def footer(self) -> None:
        self.set_y(-12)
        self.set_font(FONT, "", 8)
        self.set_text_color(*MUTED)
        self.cell(0, 5, f"{text.fmt_datetime(self.report.generated_at)} · Confidential", align="L")
        self.set_x(self.l_margin)
        self.cell(0, 5, f"Page {self.page_no()} of {{nb}}", align="R")
        self.set_text_color(*INK)

    # Building blocks ------------------------------------------------------
    def h1(self, value: str) -> None:
        self.set_font(FONT, "B", 22)
        self.multi_cell(0, 10, value, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    def h2(self, value: str) -> None:
        # Keep a heading with at least some of its content.
        if self.get_y() > self.h - 70:
            self.add_page()
        self.ln(4)
        self.set_font(FONT, "B", 14)
        self.cell(0, 8, value, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.set_draw_color(*RULE)
        self.line(self.l_margin, self.get_y(), self.w - self.r_margin, self.get_y())
        self.ln(3)

    def h3(self, value: str) -> None:
        if self.get_y() > self.h - 55:
            self.add_page()
        self.ln(2)
        self.set_font(FONT, "B", 11)
        self.multi_cell(0, 6, value, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    def label(self, value: str) -> None:
        self.ln(1)
        self.set_font(FONT, "B", 9)
        self.cell(0, 5, value, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    def para(self, value: str, size: float = 10, colour=INK, bold: bool = False) -> None:
        self.set_font(FONT, "B" if bold else "", size)
        self.set_text_color(*colour)
        self.multi_cell(0, size * 0.5, value, align="L", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.set_text_color(*INK)
        self.ln(1)

    def bullet(self, value: str, size: float = 9.5, indent: float = 4) -> None:
        self.set_font(FONT, "", size)
        self.set_x(self.l_margin + indent)
        self.cell(4, size * 0.5, "•")
        self.multi_cell(0, size * 0.5, value, align="L", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    def link_line(self, url: str, indent: float = 8) -> None:
        self.set_font(FONT, "", 8)
        self.set_x(self.l_margin + indent)
        href = safe_url(url)
        self.set_text_color(27, 100, 190) if href else self.set_text_color(*MUTED)
        self.multi_cell(
            0, 4, url, align="L", link=href or None, new_x=XPos.LMARGIN, new_y=YPos.NEXT
        )
        self.set_text_color(*INK)

    def level_marker(self, level: str, size: float = 3) -> None:
        """A small filled shape in the level's colour, before a heading."""
        x, y = self.get_x(), self.get_y() + 1.5
        self.set_fill_color(*_hex_to_rgb(text.LEVEL_COLOURS.get(level, "#c2c2c2")))
        self.set_draw_color(*_hex_to_rgb(text.LEVEL_COLOURS.get(level, "#c2c2c2")))
        if level == "high":
            self.polygon([(x + size / 2, y), (x + size, y + size), (x, y + size)], style="F")
        elif level == "medium":
            half = size / 2
            pts = [(x + half, y), (x + size, y + half), (x + half, y + size), (x, y + half)]
            self.polygon(pts, style="F")
        elif level == "critical":
            self.rect(x, y, size, size, style="F")
        else:
            self.circle(x + size / 2, y + size / 2, size / 2, style="F")
        self.set_x(x + size + 2)

    def table_rows(self, headings: list[str], rows: list[list[str]], widths: list[float]) -> None:
        self.set_font(FONT, "", 8.5)
        self.set_draw_color(*RULE)
        # Tables use the current fill colour; reset it so no earlier colour leaks in.
        self.set_fill_color(255, 255, 255)
        with self.table(
            col_widths=widths,
            text_align="LEFT",
            headings_style=HEADINGS,
            borders_layout=TableBordersLayout.HORIZONTAL_LINES,
            line_height=4.6,
            padding=(1.2, 1.5),
            width=self.epw,
        ) as table:
            table.row(headings)
            for values in rows:
                table.row([str(v) for v in values])
        self.ln(2)


def render_pdf(report: SecurityReport) -> bytes:
    pdf = ReportPDF(report)
    pdf.add_page()

    # Cover ----------------------------------------------------------------
    pdf.h1(text.TITLE)
    if report.organisation:
        pdf.para(report.organisation, size=13, bold=True)
    pdf.para(
        f"Generated {text.fmt_datetime(report.generated_at)} by SecureStart {report.app_version}",
        size=9,
        colour=MUTED,
    )
    pdf.para(text.CONFIDENTIAL, size=8.5, colour=MUTED)
    if report.includes_demo:
        pdf.set_fill_color(*DEMO_FILL)
        pdf.set_font(FONT, "B", 10)
        pdf.multi_cell(
            0,
            5.5,
            text.DEMO_WARNING,
            fill=True,
            padding=3,
            align="L",
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )
        pdf.ln(2)
    note = text.demo_exclusion_note(report)
    if note:
        pdf.para(note, size=9, colour=MUTED)

    # 1. Executive summary -------------------------------------------------
    pdf.h2("1. Executive summary")
    pdf.set_font(FONT, "B", 12)
    pdf.cell(pdf.get_string_width("Overall risk: ") + 1, 7, "Overall risk: ")
    pdf.level_marker(report.overall_level, size=4)
    pdf.cell(0, 7, text.level_label(report.overall_level), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(1)
    for line in report.summary_sentences():
        pdf.para(line)
    pdf.table_rows(
        ["Open findings", "Actively exploited", "Assets assessed", "Completed scans"],
        [
            [
                str(len(report.open_findings)),
                str(report.known_exploited_open),
                f"{report.assets_assessed} of {len(report.assets)}",
                str(len(report.scans)),
            ]
        ],
        [1, 1, 1, 1],
    )
    pdf.table_rows(
        ["Risk level", "Open findings", "Assets"],
        [
            [
                level_text(level),
                str(report.open_by_level[level]) if level in report.open_by_level else "—",
                str(report.assets_by_level.get(level, 0)),
            ]
            for level in text.LEVEL_LABELS
        ],
        [2, 1, 1],
    )

    # 2. Priority actions --------------------------------------------------
    pdf.h2("2. Priority actions")
    if report.priority_actions:
        pdf.para(
            "Each action is one update that addresses every listed vulnerability in that "
            "service. Highest risk first.",
            size=9,
            colour=MUTED,
        )
        pdf.table_rows(
            ["#", "Action", "Highest risk", "Exploited", "CVEs"],
            [
                [
                    str(i),
                    a.action
                    + (f" Found: {a.product} {a.version}." if a.version else "")
                    + (" [DEMO]" if a.is_demo else ""),
                    f"{level_text(a.highest_level)} {a.highest_score:.1f}",
                    str(a.known_exploited),
                    ", ".join(a.cve_ids) + (f" and {a.more_cves} more" if a.more_cves else ""),
                ]
                for i, a in enumerate(report.priority_actions, start=1)
            ],
            [0.5, 5, 2.2, 1.3, 3],
        )
    else:
        pdf.para("No open findings, so no actions are needed.")

    # 3. Assets ------------------------------------------------------------
    pdf.h2("3. Assets")
    if report.assets:
        pdf.table_rows(
            ["Asset", "Type", "Importance", "Risk", "Open", "Exploited"],
            [
                [
                    (e["hostname"] or e["ip_address"])
                    + (f"\n{e['ip_address']}" if e["hostname"] else "")
                    + ("\n[DEMO]" if e["source"] == "demo" else ""),
                    e["asset"].device_type.value.replace("_", " "),
                    e["criticality"].value,
                    level_text(e["risk_level"])
                    + (f" {e['risk_score']:.1f}" if e["risk_score"] is not None else ""),
                    str(e["open_findings"]),
                    str(e["known_exploited_open"]),
                ]
                for e in report.assets
            ],
            [4, 2, 1.6, 3, 1, 1.4],
        )
    else:
        pdf.para("No assets recorded.")

    # 4. Findings ----------------------------------------------------------
    pdf.h2("4. Findings in detail")
    if not report.open_findings:
        pdf.para("No open findings.")
    for i, d in enumerate(report.open_findings, start=1):
        f, v = d.finding, d.finding.vulnerability
        if pdf.get_y() > pdf.h - 70:
            pdf.add_page()
        pdf.ln(2)
        pdf.level_marker(d.risk.level.value, size=3.5)
        tags = (" · ACTIVELY EXPLOITED" if v.known_exploited else "") + (
            " · [DEMO]" if d.is_demo else ""
        )
        pdf.set_font(FONT, "B", 11)
        pdf.multi_cell(0, 6, f"{i}. {v.cve_id}{tags}", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        product = " ".join(filter(None, [f.product, f.version])) or "Unknown software"
        host = f.asset.hostname or f.asset.ip_address
        pdf.para(
            f"{text.level_label(d.risk.level.value)} risk {d.risk.score:.1f} · {product} on "
            f"{host} ({f.asset.ip_address}), port {f.port}/{f.protocol}",
            size=9,
            colour=MUTED,
        )
        pdf.label("Why it matters")
        for line in d.explanation:
            pdf.bullet(line)
        pdf.label("How the risk score was worked out")
        pdf.table_rows(
            ["Factor", "Effect"],
            [[f"{x.name}: {x.explanation}", x.effect] for x in d.risk.factors],
            [8, 1],
        )
        pdf.label("What to do")
        for n, rec in enumerate(d.recommendations, start=1):
            pdf.set_font(FONT, "", 7.5)
            pdf.set_text_color(*MUTED)
            pdf.cell(
                0,
                4,
                text.BASIS_LABELS.get(rec.basis, rec.basis).upper(),
                new_x=XPos.LMARGIN,
                new_y=YPos.NEXT,
            )
            pdf.set_text_color(*INK)
            pdf.para(f"{n}. {rec.action}", size=9.5, bold=True)
            pdf.para(rec.detail, size=9)
            for url in rec.links:
                pdf.link_line(url)
        pdf.label("NVD record")
        pdf.para(v.description or "NVD has not published a description.", size=8.5)
        cvss = (
            f"CVSS {v.cvss_score} (v{v.cvss_version}) {v.cvss_vector or ''}"
            if v.cvss_score is not None
            else "Not scored by NVD yet"
        )
        pdf.para(
            f"{cvss} · Weakness: {', '.join(v.cwe_ids) or '—'} · Evidence: {f.cpe23}, "
            f"{f.confidence.value} confidence, first seen {text.fmt_date(f.first_detected_at)}",
            size=8,
            colour=MUTED,
        )
        pdf.link_line(v.nvd_url, indent=0)
        pdf.set_draw_color(*RULE)
        pdf.ln(2)
        pdf.line(pdf.l_margin, pdf.get_y(), pdf.w - pdf.r_margin, pdf.get_y())

    # 5. Accepted risks ----------------------------------------------------
    pdf.h2("5. Accepted risks and false positives")
    if report.accepted_or_dismissed:
        pdf.table_rows(
            ["CVE", "Asset", "Status", "Reason given"],
            [
                [
                    f.vulnerability.cve_id
                    + (" [DEMO]" if "demo" in (f.source, f.asset.source) else ""),
                    f"{f.asset.hostname or f.asset.ip_address} port {f.port}",
                    text.STATUS_LABELS[f.status.value],
                    f.status_note or "—",
                ]
                for f in report.accepted_or_dismissed
            ],
            [2.2, 2.5, 1.6, 5],
        )
    else:
        pdf.para("None.")
    pdf.para(
        f"Resolved findings (fixed, or no longer detected): {report.resolved_count}.",
        size=9,
        colour=MUTED,
    )

    # 6. Scope and scans ---------------------------------------------------
    pdf.h2("6. Scope and scans")
    pdf.h3("Authorized scope")
    if report.scope:
        pdf.table_rows(
            ["Network", "Name", "Authorized by", "Reference", "Authorized on"],
            [
                [
                    s.cidr,
                    s.name,
                    s.authorized_by,
                    s.authorization_reference or "—",
                    text.fmt_date(s.authorized_at),
                ]
                for s in report.scope
            ],
            [2.2, 2.5, 2.5, 2.5, 1.8],
        )
    else:
        pdf.para("No networks are in the authorized scope.")
    pdf.h3("Completed scans")
    if report.scans:
        pdf.table_rows(
            ["#", "Target", "Profile", "Finished", "Hosts up", "Open ports", "Command"],
            [
                [
                    str(s.id),
                    s.target,
                    s.profile.value,
                    text.fmt_datetime(s.finished_at),
                    "—" if s.hosts_up is None else str(s.hosts_up),
                    "—" if s.open_ports is None else str(s.open_ports),
                    s.command_line or "—",
                ]
                for s in report.scans
            ],
            [0.6, 2, 1.4, 2.4, 1.2, 1.2, 5],
        )
    else:
        pdf.para("No scans have been completed.")

    # 7. Methodology -------------------------------------------------------
    pdf.h2("7. Methodology and limitations")
    for heading, paragraph in text.methodology(report):
        pdf.label(heading)
        pdf.para(paragraph, size=9.5)

    return bytes(pdf.output())
