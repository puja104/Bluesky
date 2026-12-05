# Vulnerability assessment

SecureStart matches the software versions found by a scan against known
vulnerabilities (CVEs) published in the NIST
[National Vulnerability Database](https://nvd.nist.gov) (NVD), and records
each match as a **finding** with the evidence behind it.

## How it works

1. Run a `quick` or `standard` [scan](scanning.md).
2. `POST /api/v1/assessments` with `{"scan_id": 1}`. The assessment runs in
   the background; poll `GET /api/v1/assessments/{id}`.
3. For every **open** port in the scan:
   - The service must have been **probed** by Nmap (confirmed by talking to
     it, not guessed from the port number) and must have a **CPE with a
     version**, such as `cpe:/a:openbsd:openssh:9.6p1`. Anything else is
     counted as `services_skipped`: SecureStart does not guess.
   - The CPE is looked up in NVD with `isVulnerable`, which returns only
     CVEs in which that exact product version is the vulnerable component.
4. Each matching CVE becomes a finding for that asset and port.
5. Browse results at `GET /api/v1/findings`.

## Findings

A finding links an asset, a CVE and a port, and keeps the evidence:

| Field | Meaning |
|---|---|
| `asset` | The affected asset |
| `vulnerability` | The CVE: description, severity, CVSS score and vector, CWE weaknesses, references, CISA KEV status, link to NVD |
| `port`, `protocol`, `service_name`, `product`, `version` | Where the vulnerable software was found, as Nmap reported it |
| `cpe23` | The product identifier that was matched |
| `scan_id`, `assessment_id` | Which scan and assessment produced it |
| `confidence` | `high` or `medium` (see below) |
| `evidence_note` | Caveats about the evidence |
| `status`, `status_note` | Where the finding stands, and why |
| `first_detected_at`, `last_detected_at`, `resolved_at` | History |

### Severity

Severity is **NVD's published severity** for the CVE's CVSS score. NVD's own
score is used when available, in the order CVSS 4.0, 3.1, 3.0, 2.0.

| Severity | CVSS 3.x / 4.0 score |
|---|---|
| `critical` | 9.0–10.0 |
| `high` | 7.0–8.9 |
| `medium` | 4.0–6.9 |
| `low` | 0.1–3.9 |
| `none` | 0.0 |
| `unknown` | NVD has not scored the CVE yet |

CVSS 2.0 has no "critical" level, so older CVEs with only a 2.0 score are at
most `high`. SecureStart reports NVD's value rather than recalculating it.

**Known exploited:** `known_exploited` is true when the CVE is in CISA's
[Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
catalogue, meaning attackers are actively using it. These deserve attention
first, whatever their score. Findings are listed most severe first, with
known-exploited CVEs first within each severity, then by CVSS score.

### Confidence and its limits

Matching is based on the **version number the service reports**. That is
real evidence, but not proof:

| `confidence` | When |
|---|---|
| `high` | Nmap confirmed the upstream version (probe confidence 8–10) and the service shows no sign of a distribution build |
| `medium` | The service is a Linux/BSD **distribution build** (for example `9.6p1 Ubuntu 3ubuntu13.20`, `Debian 10+deb10u2`, `el9`), or Nmap was less certain of the version |

Distributions such as Ubuntu, Debian and Red Hat **back-port security fixes
without changing the upstream version number**. For example, Ubuntu 24.04's
OpenSSH reports `9.6p1` even after CVE-2024-6387 was fixed in its package.
For `medium` findings, check the vendor's security advisory. If the fix is
installed, mark the finding `false_positive` and say why.

NVD's product data can also be broad (for example, CVEs that affect only
particular builds or configurations of a product). Treat findings as
leads to verify, not as confirmed compromises.

### Status

| `status` | Meaning |
|---|---|
| `open` | Needs attention (default) |
| `resolved` | Fixed, or no longer detected |
| `accepted_risk` | Known and deliberately accepted. **Requires a `status_note`** |
| `false_positive` | Checked and does not apply. **Requires a `status_note`** |

Change it with `PATCH /api/v1/findings/{id}`:

```json
{"status": "false_positive", "status_note": "Fixed by Ubuntu USN-6859-1; package 1:9.6p1-3ubuntu13.4 installed"}
```

### Keeping findings current

Run an assessment on each new scan:

- A finding detected again gets `last_detected_at` updated. If it had been
  marked `resolved`, it is **reopened**.
- An `open` finding on a service that was assessed again but **no longer
  matches** (for example after an upgrade) is marked `resolved`
  automatically, with a note saying which assessment found the change.
- `accepted_risk` and `false_positive` decisions are kept.
- If an NVD lookup fails, findings for that service are left unchanged.
- Findings on a port that is closed or missing in the new scan are left as
  they are; resolve them yourself once you have confirmed the service is
  gone.

## NVD access and API key

SecureStart queries `https://services.nvd.nist.gov/rest/json/cves/2.0`.
Without an API key, NVD allows about one request every 6 seconds, so
SecureStart spaces its requests out. Assessments of scans with many
different products will take a few minutes.

A free API key raises the limit (requests are then 0.6 seconds apart):

1. Request one at <https://nvd.nist.gov/developers/request-an-api-key>.
2. Put it in `backend/.env` (which is gitignored):
   `SECURESTART_NVD_API_KEY=your-key`

The key is sent only to NVD, in the `apiKey` header, and is never logged or
returned by the API.

NVD answers are cached for `SECURESTART_NVD_CACHE_HOURS` (default 24), so
assessing several scans of the same software does not repeat lookups.
Temporary NVD errors and rate-limit responses are retried with back-off.

## OpenVAS / Greenbone

Not included yet. Integrating Greenbone requires a running Greenbone
Community Edition installation (several services, normally run with Docker)
to develop and test against. It is planned as an optional connector once the
core platform is complete; the finding model already records each finding's
evidence so a second source can be added alongside NVD matching.

## Endpoints

| Method | Path | Description |
|---|---|---|
| POST | `/api/v1/assessments` | Start an assessment: `{"scan_id": 1}` |
| GET | `/api/v1/assessments` | List assessments (`limit`, `offset`, `scan_id`) |
| GET | `/api/v1/assessments/{id}` | Progress and counts |
| GET | `/api/v1/findings` | Findings, most severe first. Filters: `status`, `severity`, `asset_id`, `known_exploited`, `cve_id` |
| GET | `/api/v1/findings/{id}` | One finding with full CVE details |
| PATCH | `/api/v1/findings/{id}` | Change `status` and `status_note` |
| GET | `/api/v1/vulnerabilities/{cve_id}` | A CVE that has appeared in an assessment |

An assessment reports: `services_total` (open ports), `services_assessed`
(with a confirmed version), `services_skipped` (without one),
`lookups_failed`, and how many findings were new, updated, reopened and
resolved.

## Testing

Tests never contact NVD. They replay **real** NVD responses
(`backend/tests/fixtures/nvd/`) and a **real** Nmap scan of Ubuntu 24.04's
OpenSSH server running inside the development container
(`backend/tests/fixtures/nmap/localhost_ssh_quick.xml`). The feature was
also checked end to end against the live NVD API.

## Where the code is

| Part | File |
|---|---|
| Nmap CPE to NVD CPE 2.3 conversion | `backend/app/vulnerabilities/cpe.py` |
| NVD API client | `backend/app/vulnerabilities/nvd.py` |
| Matching, findings and status logic | `backend/app/services/vulnerability_service.py` |
| Routes | `backend/app/api/routes/assessments.py`, `findings.py` |
| Database models | `backend/app/models/vulnerability.py` |
| Tests | `backend/tests/test_assessments_api.py`, `test_nvd_client.py` |
