# Bluesky

Bluesky is a cybersecurity assessment platform for small businesses. It
helps identify, assess and manage security vulnerabilities in an IT
environment: discovering network assets, scanning for exposed services,
matching them to known vulnerabilities, scoring risk and recommending fixes.

> **Status:** Phases 0–6 are complete: backend foundation, asset inventory,
> authorized scope, Nmap scanning, vulnerability assessment, risk assessment
> with remediation guidance, the web dashboard and downloadable reports. See
> the [roadmap](#roadmap).

![Bluesky dashboard, with demo data and a real scan of localhost](docs/screenshots/dashboard.png)

## ⚠️ Authorized use only

Only scan networks and systems that you own or have written permission to
assess. Unauthorized scanning may be illegal and can disrupt services.
Bluesky requires networks to be registered in the authorized scope,
with an explicit authorization confirmation, before they can be scanned.

Bluesky never fabricates findings. Every record carries a `source`
(`manual`, `scan`, `import` or `demo`), so real data and demonstration data
are always distinguishable.

## Tech stack

| Area | Technology |
|---|---|
| Backend API | Python 3.11+, FastAPI |
| Database | SQLAlchemy 2.x, SQLite (PostgreSQL later) |
| Scanning | Nmap; OpenVAS/Greenbone where practical (planned) |
| Vulnerability data | NIST NVD CVE API 2.0, including CISA KEV status |
| Frontend | React 19, TypeScript, Vite, Recharts |
| Reports | fpdf2 (PDF), Jinja2 (HTML), CSV |
| Quality | pytest, Ruff (including Bandit security rules), Vitest, Testing Library, GitHub Actions |

## Project structure

```
backend/
  app/
    main.py          Application factory and entry point
    demo.py          Demo data command (seed / clear)
    demo_data/nvd/   Real NVD records used by the demo findings
    api/routes/      HTTP endpoints
    core/            Configuration, logging, error handling
    db/              Database base class and sessions
    models/          Database tables
    schemas/         Request/response validation
    services/        Business logic
    scanning/        Nmap profiles, runner and XML parser
    vulnerabilities/ CPE conversion and the NVD API client
    risk/            Risk scoring, explanations and remediation guidance
    reports/         PDF, HTML and CSV security reports
  migrations/        Database schema migrations (Alembic)
  tests/             Automated tests
  requirements.txt   Runtime dependencies
  requirements-dev.txt  Test and lint tools
  .env.example       Configuration template
docs/                Architecture and feature documentation
scans/               Raw Nmap XML output (gitignored)
frontend/
  src/
    api/             API client, data hook and response types
    components/      Charts, badges and shared UI
    pages/           Dashboard, findings, assets, scans, scope, reports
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
| Security dashboard (web interface) | [docs/features/dashboard.md](docs/features/dashboard.md) |
| Downloadable security reports (PDF, HTML, CSV) | [docs/features/reports.md](docs/features/reports.md) |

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

### Web interface

Requires [Node.js](https://nodejs.org/) 22 or newer. With the backend
running, in a second terminal:

```bash
cd frontend
npm install
npm run dev
```

Then open http://localhost:5173.

To explore with sample data (clearly labelled `demo`, using reserved
documentation IP addresses):

```bash
python -m app.demo seed     # add demo assets and demo findings
python -m app.demo clear    # remove them again
```

Demo findings pair the fictional devices with real CVE records saved from
NVD; the web interface marks all of it as *Demo*. See
[docs/features/assets.md](docs/features/assets.md#demo-data).

After pulling changes that touch `backend/migrations/`, run
`alembic upgrade head` again.

**Upgrading from SecureStart** (the project's earlier name): settings now
use the `BLUESKY_` prefix and the default database file is `bluesky.db`.
From `backend/`, carry over an existing setup with:

```bash
sed -i.bak 's/SECURESTART_/BLUESKY_/g' .env   # only if you have a .env
mv securestart.db bluesky.db                  # keeps your existing data
```

### Running tests and checks

```bash
pytest
ruff check .
ruff format --check .
```

And for the web interface, from `frontend/`:

```bash
npm test
npm run typecheck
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
| 5 | Security dashboard (React) | ✅ Done |
| 6 | Downloadable assessment reports | ✅ Done |
| Later | Optional OpenVAS/Greenbone connector | Planned |
