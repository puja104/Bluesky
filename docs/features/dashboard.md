# Security dashboard (web interface)

The React web interface in `frontend/` presents everything the API holds:
an overview dashboard, findings with their risk explanations, assets, scans
and the authorized scope. It reads and changes data only through the
backend's `/api/v1` endpoints.

![Dashboard](../screenshots/dashboard.png)

## Running it

The backend must be running first (see the README). Then, in another
terminal:

```bash
cd frontend
npm install
npm run dev
```

Open http://localhost:5173. Vite forwards `/api` requests to the backend at
`http://127.0.0.1:8000`; set `SECURESTART_API_URL` (in the environment or in
`frontend/.env.local`) if it runs elsewhere.

`npm run build` produces static files in `frontend/dist/`.

## Pages

| Page | What it shows | API used |
|---|---|---|
| **Dashboard** (`/`) | Key figures, a warning if any open finding is actively exploited, open findings and assets by risk level, the ten findings to fix first, the riskiest assets and findings by status | `GET /risk/summary`, `GET /overview` |
| **Findings** (`/findings`) | All findings, filtered by status or active exploitation, ordered by risk or by NVD severity | `GET /findings` |
| **Finding detail** (`/findings/{id}`) | The risk score and every factor behind it, why it matters, what to do (each step labelled with its source), NVD's description and the scan evidence. Change the status here; accepted risk and false positive need a reason | `GET /findings/{id}/risk`, `PATCH /findings/{id}` |
| **Assets** (`/assets`) | The inventory, searchable and filterable by source and importance | `GET /assets` |
| **Asset detail** (`/assets/{id}`) | The asset's open findings, risk, details and the services from its latest scan. Changing its importance re-scores its findings immediately | `GET /assets/{id}`, `GET /assets/{id}/risk`, `GET /assets/{id}/services`, `PATCH /assets/{id}` |
| **Scans** (`/scans`) | Start a scan of a target inside the authorized scope, follow its progress, then start a vulnerability assessment of the results | `GET/POST /scans`, `GET/POST /assessments` |
| **Reports** (`/reports`) | Download the security report as PDF, HTML or CSV, with an optional organisation name; demo data only if you tick the box. See [reports.md](reports.md) | `GET /reports/security` |
| **Authorized scope** (`/scope`) | The networks you may scan, and a form to add one, which requires ticking the authorization confirmation | `GET/POST /scope` |

Running scans and assessments are checked every three seconds until they
finish.

## Real data and demo data

SecureStart never shows invented results as real ones:

- When any demo data exists, a **banner** at the top of every page says so
  and explains how to remove it (`python -m app.demo clear`).
- Every demo asset and finding has a **Demo** badge; real scan results have a
  **Scan** badge. The finding detail page for a demo finding says the device
  is fictional and that the CVE details are NVD's real record.
- `GET /api/v1/overview` reports `demo_data_present`, with counts of assets
  and findings by source.

See [assets.md](assets.md#demo-data) for what the demo data contains.

## Charts and colours

The two charts show counts per risk level as horizontal bars. They follow
these rules:

- **Risk levels are never shown by colour alone.** Each level has its own
  icon shape (critical: octagon with "!", high: triangle, medium: diamond,
  low: small dot, no open findings: tick, not assessed: hollow circle) and is
  always named in words.
- Risk levels use a fixed status palette (critical `#dc3c3d`, high
  `#f18a59`, medium `#fbb315`, low grey, none green), the same in light and
  dark mode. Text always uses the text colours, never the status colours.
- Levels stay in their natural order (critical first) rather than sorted by
  size, and every bar shows its count, zero included.
- Hovering a bar shows a tooltip, and **Show table** switches any chart to a
  table with the same numbers, for screen readers and for copying.
- Light and dark mode follow the operating system setting; both were
  checked.

The palette and chart rules come from a validated data-visualisation
reference (colour-vision-deficiency separation and contrast are checked with
a script, not by eye). The amber and orange status colours have low contrast
on white; the icon and label pairing is what makes them readable.

## How it is built

| Part | File |
|---|---|
| Routes and layout | `frontend/src/App.tsx` |
| API client (errors, query strings) | `frontend/src/api/client.ts` |
| Data loading hook | `frontend/src/api/useApi.ts` |
| Response types | `frontend/src/api/types.ts` |
| Risk-level chart | `frontend/src/components/LevelBarChart.tsx` |
| Badges, icons, banner | `frontend/src/components/` |
| Pages | `frontend/src/pages/` |
| Styles and colour tokens | `frontend/src/styles.css` |
| Overview endpoint | `backend/app/api/routes/overview.py`, `backend/app/services/overview_service.py` |

- **Errors** from the API are shown as the API's own message (it never
  includes internal details), with a *Try again* button. If the backend
  cannot be reached, the UI says so.
- **Reloading** keeps the previous data on screen, dimmed, instead of
  flashing a loading state.
- **Security:** all text is rendered by React, which escapes it; no HTML is
  injected. Links taken from NVD records are shown only if they are
  `http(s)`, and open in a new tab with `rel="noopener noreferrer"`.
- **Forms** check required fields before sending, and the backend validates
  everything again.

## Tests

```bash
cd frontend
npm test            # Vitest + Testing Library
npm run typecheck   # TypeScript
npm run build
```

The tests use responses shaped like the real API's (`src/test/fixtures.ts`)
and cover the API client's error handling, the dashboard (figures, warning,
table view, empty and error states), the demo banner, safe links, the
requirement for a reason when accepting a risk, and the scope form's
authorization confirmation. The same checks run on GitHub
(`.github/workflows/frontend-ci.yml`).
