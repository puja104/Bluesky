# Risk assessment and remediation

A list of CVEs is not a plan. SecureStart turns [findings](vulnerabilities.md)
into a **risk score** that reflects your situation, explains **why each one
matters** in plain language, and gives **remediation steps** with their
sources.

Risk is calculated whenever it is read (it is not stored), so it always
reflects the current asset details and finding status.

## Risk score

Each open finding gets a score from 0 to 100:

```
risk = CVSS base score x 10
       x asset criticality      (critical 1.25, high 1.1, medium 1.0, low 0.85)
       x 1.2  if the asset has a public (internet-routable) IP address
       x 1.1  if the port is a remote-access or database service
       x 0.85 if the evidence confidence is "medium"
       + 20   if CISA lists the CVE as actively exploited
       limited to 0-100
```

| Risk level | Score |
|---|---|
| `critical` | 90–100 |
| `high` | 70–89.9 |
| `medium` | 40–69.9 |
| `low` | below 40 |

The bands match CVSS severity bands, so **a finding with no adjustments has
the same level as NVD's severity**. Context then moves it up or down. For
example, a CVSS 8.1 ("high") CVE that CISA lists as actively exploited on an
SSH server becomes `critical`.

CVEs that NVD has not scored yet start at 50 (medium) until they are scored.

**Remote-access and database ports** that raise the score: 21 FTP, 22 SSH,
23 Telnet, 139/445 SMB, 1433 SQL Server, 3306 MySQL, 3389 RDP, 5432
PostgreSQL, 5900 VNC, 5985/5986 WinRM, 6379 Redis, 9200 Elasticsearch,
11211 Memcached, 27017 MongoDB.

Every adjustment is returned as a **factor** with an explanation, so the
score is never a black box.

> These weights are SecureStart's own, chosen to help a small business decide
> what to fix first. They are not an industry standard. The CVSS score and
> CISA's KEV listing they start from are.

Set each asset's `criticality` (`PATCH /api/v1/assets/{id}`) to reflect how
important it is to your business; this changes its findings' risk straight
away.

## Why it matters

`GET /api/v1/findings/{id}/risk` returns an `explanation` built only from
data SecureStart holds:

- NVD's severity and CVSS score.
- **How it can be attacked**, from the CVSS vector: over the network or
  locally, whether a login or user action is needed, whether special
  conditions are required, and what is affected (confidentiality,
  integrity, availability).
- **What kind of weakness** it is, from its CWE IDs, summarised from MITRE's
  definitions (for example CWE-364: "a signal handler race condition, which
  attackers can sometimes exploit to run code"). CWEs without a summary are
  not guessed at.
- Whether CISA lists it as **actively exploited**, and since when.
- **Where it was found**: product, version, host, port and the asset's
  importance.
- The **evidence caveat**, if any (for example distribution builds).

## What to do

The same endpoint returns `recommendations`, most important first. Each one
has a `basis` that says where it comes from:

| `basis` | Source |
|---|---|
| `cisa_kev` | CISA's required action for an actively exploited CVE, quoted word for word, with its deadline for US federal agencies (a useful benchmark for everyone) |
| `nvd_reference` | Links that NVD tags as **Vendor Advisory**, **Patch**, **Mitigation**, **Release Notes** or **Third Party Advisory** (where distributions such as Red Hat publish their fixes). Links tagged **Exploit**, broken or not applicable are never included |
| `scan_evidence` | Steps that follow from what was found, e.g. "Update OpenSSH on fileserver", with the right update command for Debian/Ubuntu or Red Hat-family builds, and "verify the finding" when the evidence is uncertain |
| `general_practice` | Standard measures: restrict access to exposed remote-access services with a firewall or VPN until patched, and turn off services that are not needed |

SecureStart does not claim to know the fixed version unless NVD's
references say so; it points you to the vendor's guidance instead.

Advisory links were added in this phase. CVEs looked up before upgrading
show them after their next refresh from NVD (within
`SECURESTART_NVD_CACHE_HOURS`, default 24 hours).

## Asset risk

`GET /api/v1/assets/{id}/risk`:

| Field | Meaning |
|---|---|
| `risk_level` | Level of the asset's highest-risk **open** finding; `none` if it has been assessed and has no open findings; `not_assessed` if its services have never been scanned and assessed |
| `risk_score` | Score of that finding |
| `open_findings`, `open_by_risk_level` | Counts of open findings |
| `known_exploited_open` | Open findings that CISA lists as actively exploited |
| `top_findings` | The ten highest-risk open findings |

`not_assessed` matters: an asset with no findings because it was never
checked is not the same as a clean one.

Findings marked `accepted_risk`, `false_positive` or `resolved` do not count
towards risk.

## Organisation summary

`GET /api/v1/risk/summary` gives the overall picture used by the dashboard:
asset counts by risk level (including `none` and `not_assessed`), open
findings by risk level, actively exploited findings, findings by status, the
ten findings to **fix first**, and the riskiest assets. Each finding in it
also carries the asset's hostname and IP address and its `source`, so the
dashboard can mark demo data.

## Findings list

`GET /api/v1/findings` now includes `risk_score` and `risk_level` on every
finding. Add `sort=risk` to list the highest risk first (the default,
`sort=severity`, follows NVD severity).

## Endpoints

| Method | Path | Description |
|---|---|---|
| GET | `/api/v1/findings/{id}/risk` | Score, factors, explanation and recommendations |
| GET | `/api/v1/assets/{id}/risk` | An asset's overall risk and top findings |
| GET | `/api/v1/risk/summary` | Organisation-wide risk overview |
| GET | `/api/v1/findings?sort=risk` | Findings ordered by risk |

## Where the code is

| Part | File |
|---|---|
| Scoring formula | `backend/app/risk/scoring.py` |
| Explanations (CVSS vector, CWE summaries) | `backend/app/risk/explain.py` |
| Recommendations | `backend/app/risk/remediation.py` |
| Asset and summary views | `backend/app/services/risk_service.py` |
| Routes | `backend/app/api/routes/risk.py` |
| Tests | `backend/tests/test_risk_scoring.py`, `test_risk_api.py` |
