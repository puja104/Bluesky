# SecureStart

SecureStart is a cybersecurity assessment platform for small businesses. It
helps identify, assess and manage security vulnerabilities in an IT
environment: discovering network assets, scanning for exposed services,
matching them to known vulnerabilities, scoring risk and recommending fixes.

> **Status:** early development. Phases 0–4 (backend foundation, asset
> inventory, authorized scope, Nmap scanning, vulnerability assessment, and
> risk assessment with remediation guidance) are complete. See the
> [roadmap](#roadmap).

## ⚠️ Authorized use only

Only scan networks and systems that you own or have written permission to
assess. Unauthorized scanning may be illegal and can disrupt services.
SecureStart requires networks to be registered in the authorized scope,
with an explicit authorization confirmation, before they can be scanned.

SecureStart never fabricates findings. Every record carries a `source`
(`manual`, `scan`, `import` or `demo`), so real data and demonstration data
are always distinguishable.

## Tech stack

| Area | Technology |
|---|---|
| Backend API | Python 3.11+, FastAPI |
| Database | SQLAlchemy 2.x, SQLite (PostgreSQL later) |
| Scanning | Nmap; OpenVAS/Greenbone where practical (planned) |
| Vulnerability data | NIST NVD CVE API 2.0, including CISA KEV status |
| Frontend | React (planned) |
| Quality | pytest, Ruff (including Bandit security rules), GitHub Actions |

## Project structure

```
backend/
  app/
    main.py          Application factory and entry point
    demo.py          Demo data command (seed / clear)
    api/routes/      HTTP endpoints
    core/            Configuration, logging, error handling
    db/              Database base class and sessions
    models/          Database tables
    schemas/         Request/response validation
    services/        Business logic
    scanning/        Nmap profiles, runner and XML parser
    vulnerabilities/ CPE conversion and the NVD API client
    risk/            Risk scoring, explanations and remediation guidance
  migrations/        Database schema migrations (Alembic)
  tests/             Automated tests
  requirements.txt   Runtime dependencies
  requirements-dev.txt  Test and lint tools
  .env.example       Configuration template
docs/                Architecture and feature documentation
scans/               Raw Nmap XML output (gitignored)
frontend/            React app (planned)
```

See [docs/architecture.md](docs/architecture.md) for how the pieces fit together.

## Features

| Feature | Documentation |
|---|---|
| Authorized scope: the networks you may scan | [docs/features/scope.md](docs/features/scope.md) |
| Asset inventory | [docs/features/assets.md](docs/features/assets.md) |
| Network scanning with Nmap | [docs/features/scanning.md](docs/features/scanning.md) |
| Vulnerability assessment (CVE matching via NVD) | [docs/features/vulnerabilities.md](docs/features/vulnerabilities.md) |
| Risk assessment and remediation guidance | [docs/features/risk.md](docs/features/risk.md) |

## Getting started

Requires Python 3.11 or newer, [Nmap](https://nmap.org/download.html)
for scanning, and internet access to the NVD API for vulnerability
assessment (an optional free
[NVD API key](https://nvd.nist.gov/developers/request-an-api-key) makes it
faster; put it in `backend/.env`). Commands are run from the `backend/` folder.

```bash
cd backend
python -m venv ../venv
source ../venv/bin/activate        # Windows: ..\venv\Scripts\activate
pip install -r requirements-dev.txt
cp .env.example .env               # optional: adjust settings
alembic upgrade head               # create the database
uvicorn app.main:app --reload
```

Then open:

- http://127.0.0.1:8000/health: service and database status
- http://127.0.0.1:8000/docs: interactive API documentation

To explore with sample data (clearly labelled `demo`, using reserved
documentation IP addresses):

```bash
python -m app.demo seed     # add demo assets
python -m app.demo clear    # remove them again
```

After pulling changes that touch `backend/migrations/`, run
`alembic upgrade head` again.

### Running tests and checks

```bash
pytest
ruff check .
ruff format --check .
```

The same checks run automatically on GitHub for every push and pull request.

## Roadmap

| Phase | Feature | Status |
|---|---|---|
| 0 | Foundation: configuration, database layer, error handling, tests, CI | ✅ Done |
| 1 | Asset inventory and authorized-scope registry | ✅ Done |
| 2 | Network scanning with Nmap | ✅ Done |
| 3 | Vulnerability assessment (CVE matching via NVD) | ✅ Done |
| 4 | Risk assessment and remediation guidance | ✅ Done |
| 5 | Security dashboard (React) | Planned |
| 6 | Downloadable assessment reports | Planned |
| Later | Optional OpenVAS/Greenbone connector | Planned |
