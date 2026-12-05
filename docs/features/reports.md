# Downloadable security reports

SecureStart produces a security assessment report from the data it holds
right now: what was scanned, what was found, how risky it is and what to do.
The report is built when you ask for it and is not stored, so it is never
out of date.

![First page of a PDF report](../screenshots/report-pdf.png)

## Getting a report

In the web interface, open **Reports**, optionally enter your organisation's
name, and download the format you need. Or call the API directly:

```
GET /api/v1/reports/security?format=pdf
```

| Parameter | Values | Default |
|---|---|---|
| `format` | `pdf`, `html` or `csv` | `pdf` |
| `include_demo` | `true` or `false` | `false` |
| `organisation` | Up to 100 characters, printed on the report | none |

The response is a file download (`Content-Disposition: attachment`) named
`securestart-report-YYYYMMDD-HHMM.<format>`. It is sent with
`Cache-Control: no-store`, because a report describes weaknesses in your
systems and should not be kept by browsers or proxies.

## Formats

| Format | Use it for |
|---|---|
| **PDF** | Printing or sending to a manager, client or insurer |
| **HTML** | The same report as one self-contained web page with clickable links (no external files or scripts) |
| **CSV** | One row per finding (open, resolved, accepted and false positives) for spreadsheets and tracking work |

## What the report contains

1. **Executive summary.** The overall risk level (that of the riskiest open
   finding), a few plain-language sentences, the key figures, and open
   findings and assets by risk level.
2. **Priority actions.** Open findings grouped by the single update that
   fixes them: the same software on the same asset and port. For example,
   "Update OpenSSH on fileserver (port 22/tcp): addresses 31 known
   vulnerabilities" rather than 31 separate rows. Highest risk first.
3. **Assets.** Every asset with its importance, risk level and number of
   open and actively exploited findings. Assets that were never assessed
   are listed as **not assessed**.
4. **Findings in detail.** For each open finding, highest risk first: why it
   matters, how the risk score was worked out (every factor), what to do
   (each step labelled with its source), NVD's description, CVSS vector,
   weakness type and the scan evidence. These are the same explanations as
   in the web interface ([risk.md](risk.md)). Up to five advisory links are
   listed per recommendation; the NVD record has the rest.
5. **Accepted risks and false positives**, with the reason given for each,
   and the number of resolved findings.
6. **Scope and scans.** The authorized networks (who authorized them, the
   reference and the date) and every completed scan with its exact Nmap
   command: an audit trail of what was done and with whose permission.
7. **Methodology and limitations.** How the results were produced and what
   they cannot show. For example, this is not a penetration test, version
   matching cannot see back-ported fixes, and "not assessed" does not mean
   secure.

Nothing in the report is written by hand or estimated: every number and
sentence comes from scan evidence, NVD and CISA data, or SecureStart's
documented risk logic.

## Demo data

Demo data is **left out by default**, so a real report never contains
fictional devices. If demo data exists but was left out, the report says how
much.

With `include_demo=true`:

- the PDF and HTML open with a warning that the report contains
  demonstration data;
- every PDF page header says **CONTAINS DEMONSTRATION DATA**;
- every demo asset, finding and action is tagged **[DEMO]**;
- the CSV's `data_source` column says `demo` for any finding on a demo asset.

## Security of the output

- **HTML:** rendered with Jinja2 with autoescaping, so text that comes from
  outside SecureStart (NVD descriptions, software names reported by scanned
  devices, notes) can never inject markup or scripts. Links are only output
  if they are `http(s)`.
- **CSV:** a cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage
  return is prefixed with `'`, so spreadsheet programs show it as text
  instead of running it as a formula (CSV injection, as described by OWASP).
- **Options** are validated: unknown formats, names over 100 characters and
  control characters are rejected.
- **PDF:** generated with fpdf2 in pure Python (no external programs), using
  the bundled DejaVu Sans font so any character can be shown. Risk levels
  are printed as a shape and a word (■ Critical, ▲ High, ◆ Medium, ● Low),
  so they read correctly in black and white.

## Where the code is

| Part | File |
|---|---|
| Collecting the report data | `backend/app/reports/builder.py` |
| Shared wording (methodology, labels) | `backend/app/reports/text.py` |
| PDF | `backend/app/reports/pdf_report.py` |
| HTML | `backend/app/reports/html_report.py`, `backend/app/reports/templates/report.html` |
| CSV | `backend/app/reports/csv_export.py` |
| Font (DejaVu Sans, with licence) | `backend/app/reports/fonts/` |
| Route | `backend/app/api/routes/reports.py` |
| Web page | `frontend/src/pages/ReportsPage.tsx` |
| Tests | `backend/tests/test_reports.py`, `frontend/src/pages/ReportsPage.test.tsx` |

The tests check the report's contents for demo data and for a recorded real
scan. They also check that untrusted text is escaped in the HTML, that
`javascript:` links are dropped, that CSV cells cannot become formulas, that
invalid options are rejected, and that every format works with an empty
database. PDF text is checked by extracting it with `pypdf`.
