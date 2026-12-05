# SecureStart

SecureStart is a cybersecurity assessment platform for small businesses. It
helps identify, assess and manage security vulnerabilities in an IT
environment: discovering network assets, scanning for exposed services,
matching them to known vulnerabilities, scoring risk and recommending fixes.

> **Status:** early development (v0.1.0). Phase 0, the backend foundation,
> is complete. See the [roadmap](#roadmap).

## ⚠️ Authorized use only

Only scan networks and systems that you own or have written permission to
assess. Unauthorized scanning may be illegal and can disrupt services.
SecureStart will require targets to be registered as in scope before any
scan runs.

SecureStart never fabricates findings. Real scan results and demonstration
data are always labelled separately.

## Tech stack

| Area | Technology |
|---|---|
| Backend API | Python 3.11+, FastAPI |
| Database | SQLAlchemy 2.x, SQLite (PostgreSQL later) |
| Scanning | Nmap, OpenVAS/Greenbone where practical (planned) |
| Frontend | React (planned) |
| Quality | pytest, Ruff (including Bandit security rules), GitHub Actions |

## Project structure

```
backend/
  app/
    main.py          Application factory and entry point
    api/routes/      HTTP endpoints
    core/            Configuration, logging, error handling
    db/              Database base class and sessions
    models/          Database tables (from Phase 1)
    schemas/         Request/response validation (from Phase 1)
    services/        Business logic (from Phase 1)
  tests/             Automated tests
  requirements.txt   Runtime dependencies
  requirements-dev.txt  Test and lint tools
  .env.example       Configuration template
docs/                Architecture and feature documentation
frontend/            React app (planned)
```

See [docs/architecture.md](docs/architecture.md) for how the pieces fit together.

## Getting started

Requires Python 3.11 or newer. Commands are run from the `backend/` folder.

```bash
cd backend
python -m venv ../venv
source ../venv/bin/activate        # Windows: ..\venv\Scripts\activate
pip install -r requirements-dev.txt
cp .env.example .env               # optional: adjust settings
uvicorn app.main:app --reload
```

Then open:

- http://127.0.0.1:8000/health: service and database status
- http://127.0.0.1:8000/docs: interactive API documentation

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
| 1 | Asset inventory and authorized-scope registry | Planned |
| 2 | Network scanning with Nmap | Planned |
| 3 | Vulnerability assessment (CVE matching, OpenVAS/Greenbone) | Planned |
| 4 | Risk assessment and remediation guidance | Planned |
| 5 | Security dashboard (React) | Planned |
| 6 | Downloadable assessment reports | Planned |
