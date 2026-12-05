# SecureStart architecture

This document explains how the backend is organised and why. It is updated
as each development phase adds features.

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

schemas/         Pydantic models describing what the API accepts and returns.
core/            Configuration, logging, error handling.
```

Keeping these layers apart means, for example, that the Nmap result parser
can be unit-tested with a saved XML file, without starting the API or a
real scan.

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
| `SECURESTART_CORS_ORIGINS` | `["http://localhost:5173"]` | Browser origins allowed to call the API |

## Database

SQLAlchemy 2.x is used for all database access, so moving from SQLite to
PostgreSQL is a configuration change rather than a rewrite. On SQLite,
foreign-key enforcement is switched on for every connection (it is off by
default). Schema migrations (Alembic) will be introduced in Phase 1, together
with the first tables.

## Security measures in place

- **No secrets in code.** All configuration comes from the environment;
  `.env`, database files, `scans/` and `reports/` are gitignored because
  they may contain real network data.
- **No internal details in errors.** Unexpected exceptions are logged on the
  server; the client only receives `{"detail": "An internal error occurred."}`.
- **Restricted CORS.** Only configured origins, methods and headers are allowed.
- **Security linting.** Ruff runs the Bandit (`S`) rule set in CI.
- **Health checks that tell the truth.** `/health` returns 503 if the
  database is unreachable.

## Endpoints

| Method | Path | Description |
|---|---|---|
| GET | `/` | Welcome message |
| GET | `/health` | `200 {"status": "healthy", "database": "ok"}`, or `503` if the database is unavailable |
| GET | `/docs` | Interactive API documentation (Swagger UI) |
