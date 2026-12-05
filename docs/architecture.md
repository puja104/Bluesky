# SecureStart architecture

This document explains how SecureStart is organised and why. It is updated
as each development phase adds features.

```
Browser ──▶ frontend/ (React, Vite)  ──/api/v1──▶  backend/ (FastAPI)  ──▶ SQLite
                                                      │
                                                      ├─▶ Nmap (local process)
                                                      └─▶ NVD CVE API (HTTPS)
```

The frontend only talks to the backend's JSON API; it holds no data of its
own. In development, Vite serves the UI on port 5173 and forwards `/api`
requests to the backend on port 8000. See
[features/dashboard.md](features/dashboard.md).

## Layers

```
HTTP request
   │
   ▼
api/routes/      FastAPI routers: parse and validate input, return responses.
   │             No business logic and no SQL here.
   ▼
services/        Business logic: scanning, vulnerability matching, risk scoring.
   │             Plain Python, testable without HTTP.
   ▼
models/ + db/    SQLAlchemy models and database sessions.

scanning/        Nmap integration: fixed scan profiles, the process runner
                 and the XML parser.
vulnerabilities/ CPE conversion and the NVD API client.
risk/            Risk scoring, plain-language explanations and remediation
                 recommendations (pure functions, no database access).
reports/         Security reports: a builder collects the data once, then
                 PDF, HTML and CSV renderers format it.
schemas/         Pydantic models describing what the API accepts and returns.
core/            Configuration, logging, error handling.
```

Keeping these layers apart means, for example, that the Nmap result parser
can be unit-tested with a saved XML file, without starting the API or a
real scan.

## Background jobs

Scans and vulnerability assessments run in small thread pools inside the
API process (`app/core/background.py`), so the API responds immediately:
up to `SECURESTART_MAX_CONCURRENT_SCANS` scans, and one assessment at a
time (which keeps NVD requests within its rate limit). On start-up, jobs
left `pending` or `running` by a previous process are marked `failed`. This keeps the project simple to run; a dedicated job queue could
replace the executor later without changing the API.

## Application factory

`app/main.py` exposes `create_app(settings)`, which builds a fully configured
application. The server calls it with settings read from the environment;
tests call it with their own settings (a temporary database). The database
engine and session factory live on `app.state`, and routes get a session
through the `get_db` dependency, which always closes it afterwards.

## Configuration

`app/core/config.py` reads settings from environment variables prefixed with
`SECURESTART_`, or from `backend/.env`. `backend/.env.example` lists them all
with safe placeholder values. Real `.env` files are gitignored.

| Setting | Default | Purpose |
|---|---|---|
| `SECURESTART_ENVIRONMENT` | `development` | `development`, `test` or `production` |
| `SECURESTART_LOG_LEVEL` | `INFO` | Logging verbosity |
| `SECURESTART_DATABASE_URL` | `backend/securestart.db` (SQLite) | Any SQLAlchemy URL, e.g. PostgreSQL later |
| `SECURESTART_MAX_SCOPE_ADDRESSES` | `65536` | Largest network allowed in the authorized scope |
| `SECURESTART_NMAP_PATH` | found on `PATH` | Location of the nmap executable |
| `SECURESTART_MAX_SCAN_ADDRESSES` | `4096` | Largest target a single scan may cover |
| `SECURESTART_SCAN_TIMEOUT_SECONDS` | `3600` | A scan is stopped after this long |
| `SECURESTART_MAX_CONCURRENT_SCANS` | `1` | Scans that may run at the same time |
| `SECURESTART_SCAN_OUTPUT_DIR` | `scans/` | Where raw Nmap XML is saved |
| `SECURESTART_NVD_API_KEY` | none | Optional NVD API key (secret; keep it in `.env`) |
| `SECURESTART_NVD_CACHE_HOURS` | `24` | How long NVD answers are reused |
| `SECURESTART_NVD_TIMEOUT_SECONDS` | `30` | Timeout for each NVD request |
| `SECURESTART_CORS_ORIGINS` | `["http://localhost:5173"]` | Browser origins allowed to call the API |

## Database

SQLAlchemy 2.x is used for all database access, so moving from SQLite to
PostgreSQL is a configuration change rather than a rewrite. On SQLite,
foreign-key enforcement is switched on for every connection (it is off by
default).

- **Timestamps** use the `UTCDateTime` column type (`app/db/types.py`): always
  timezone-aware and in UTC, on SQLite as well as PostgreSQL.
- **Enumerations** (device type, criticality, data source) are stored as
  plain strings, which keeps the schema portable.
- **Constraint names** follow a fixed naming convention (`app/db/base.py`),
  so future migrations can alter them reliably.

### Migrations

The database schema is managed with Alembic (`backend/migrations/`).

```bash
alembic upgrade head                                  # create or update the database
alembic revision --autogenerate -m "describe change"  # after changing a model
```

A test (`tests/test_migrations.py`) fails if the models and migrations ever
drift apart, and checks that migrations can be rolled back.

## Errors

Services raise domain errors (`app/core/exceptions.py`) rather than HTTP
errors, so business logic does not depend on FastAPI:

| Error | HTTP status |
|---|---|
| `NotFoundError` | 404 |
| `ConflictError` (for example a duplicate IP address) | 409 |
| `InvalidInputError` | 422 |
| `ServiceUnavailableError` (for example Nmap not installed) | 503 |

All errors are returned as `{"detail": ...}`. Request validation errors
(wrong types, unknown fields, values too long) are also 422.

## Security measures in place

- **No secrets in code.** All configuration comes from the environment;
  `.env`, database files, `scans/` and `reports/` are gitignored because
  they may contain real network data.
- **No internal details in errors.** Unexpected exceptions are logged on the
  server; the client only receives `{"detail": "An internal error occurred."}`.
- **Strict input validation.** Request bodies reject unknown fields; IP
  addresses, networks, hostnames and MAC addresses are validated and
  normalised; text fields have length limits.
- **Authorized scope.** Networks must be registered, with an explicit
  authorization confirmation, before they can be scanned (see
  [features/scope.md](features/scope.md)).
- **Data provenance.** Every asset records its `source`; the API can only
  create `manual` assets, so scan results cannot be faked.
- **Safe scanning.** Targets must be inside the authorized scope (checked
  when requested and again before running). Nmap runs with fixed profile
  arguments only, without a shell, with a timeout. Nmap XML is parsed with
  `defusedxml`. See [features/scanning.md](features/scanning.md).
- **Evidence-based findings.** Vulnerabilities are only matched to versions
  Nmap confirmed, each finding keeps its evidence, and uncertain matches are
  labelled `medium` confidence with an explanation. Dismissing or accepting a
  finding requires a written reason. See
  [features/vulnerabilities.md](features/vulnerabilities.md).
- **Transparent risk.** Every risk score lists the factors behind it, and
  every recommendation names its source; links NVD tags as exploit code are
  never offered. See [features/risk.md](features/risk.md).
- **Secrets stay secret.** The NVD API key is a `SecretStr` setting, sent
  only to NVD and never logged or returned.
- **Restricted CORS.** Only configured origins, methods and headers are allowed.
- **Safe rendering in the UI.** React escapes all text; the UI never injects
  HTML. Links from NVD data are rendered only if they are `http(s)` and open
  with `rel="noopener noreferrer"`.
- **Safe report output.** HTML reports are autoescaped and only link to
  `http(s)` URLs; CSV cells that could run as spreadsheet formulas are
  neutralised; reports are sent with `Cache-Control: no-store`. See
  [features/reports.md](features/reports.md).
- **Demo data is always visible as such.** The UI shows a banner whenever
  demo data exists and a *Demo* badge on every demo asset and finding.
- **Security linting.** Ruff runs the Bandit (`S`) rule set in CI.
- **Health checks that tell the truth.** `/health` returns 503 if the
  database is unreachable.

## Endpoints

| Method | Path | Description |
|---|---|---|
| GET | `/` | Welcome message |
| GET | `/health` | `200 {"status": "healthy", "database": "ok"}`, or `503` if the database is unavailable |
| GET | `/docs` | Interactive API documentation (Swagger UI) |
| | `/api/v1/scope...` | Authorized scope, see [features/scope.md](features/scope.md) |
| | `/api/v1/assets...` | Asset inventory, see [features/assets.md](features/assets.md) |
| | `/api/v1/scans...` | Network scanning, see [features/scanning.md](features/scanning.md) |
| | `/api/v1/assessments...`, `/api/v1/findings...`, `/api/v1/vulnerabilities/{cve}` | Vulnerability assessment, see [features/vulnerabilities.md](features/vulnerabilities.md) |
| | `/api/v1/findings/{id}/risk`, `/api/v1/assets/{id}/risk`, `/api/v1/risk/summary` | Risk assessment, see [features/risk.md](features/risk.md) |
| GET | `/api/v1/reports/security` | Security report as PDF, HTML or CSV, see [features/reports.md](features/reports.md) |
| GET | `/api/v1/overview` | Data counts and the demo-data flag for the dashboard, see [features/dashboard.md](features/dashboard.md) |
