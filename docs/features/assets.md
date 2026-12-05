# Asset inventory

The asset inventory is the list of devices on your networks: servers,
workstations, network equipment, printers, IoT devices and so on. Later
phases attach scan results, vulnerabilities and risk scores to these assets.

## Fields

| Field | Notes |
|---|---|
| `ip_address` | Required and unique. IPv4 or IPv6, stored in canonical form. Cannot be changed after creation |
| `hostname` | Optional. Validated as a DNS name and stored in lower case |
| `mac_address` | Optional. Accepts `aa:bb:..`, `AA-BB-..`, `aabb.ccdd.eeff` or plain hex; stored as `AA:BB:CC:DD:EE:FF` |
| `os_name` | Optional, free text |
| `device_type` | `server`, `workstation`, `laptop`, `network_device`, `firewall`, `printer`, `iot`, `mobile`, `virtual_machine`, `other` or `unknown` (default) |
| `criticality` | How important the asset is to the business: `low`, `medium` (default), `high`, `critical`. Used for risk scoring in Phase 4 |
| `owner`, `notes` | Optional, free text |
| `source` | Where the record came from (see below). Read-only |
| `first_seen`, `last_seen` | When the asset was first and most recently seen. Scans will update `last_seen` |

Blank optional text is stored as empty (`null`). Unknown fields are rejected.

## Data sources: real versus demo

Every asset records where it came from, and this cannot be changed:

| `source` | Created by |
|---|---|
| `manual` | `POST /api/v1/assets`. This is the only source the API accepts |
| `scan` | Real Nmap scans (see [scanning.md](scanning.md)). Cannot be set through the API |
| `import` | File import (future) |
| `demo` | The demo seed command. Clearly fictional data |

Because the API rejects a `source` field, nobody can create records that
pretend to be scan results.

## Endpoints

| Method | Path | Description |
|---|---|---|
| POST | `/api/v1/assets` | Add an asset (source `manual`) |
| GET | `/api/v1/assets` | List assets, one page at a time |
| GET | `/api/v1/assets/{id}` | One asset |
| PATCH | `/api/v1/assets/{id}` | Edit fields other than `ip_address` and `source` |
| DELETE | `/api/v1/assets/{id}` | Remove an asset |
| GET | `/api/v1/assets/{id}/services` | Ports and services from the latest port scan |

Listing supports these query parameters:

| Parameter | Description |
|---|---|
| `limit` | Page size, 1–200 (default 50) |
| `offset` | Number of assets to skip (default 0) |
| `search` | Part of an IP address or hostname. `%` and `_` are matched literally |
| `device_type`, `criticality`, `source` | Exact filters |

The response is `{"items": [...], "total": 42, "limit": 50, "offset": 0}`.

## Demo data

To try SecureStart without scanning anything:

```bash
python -m app.demo seed     # add 8 demo assets and 7 demo findings
python -m app.demo clear    # remove demo assets and their findings only
```

Demo assets use only IP ranges reserved for documentation (RFC 5737:
`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), `.example`
hostnames, and the note "DEMO DATA". They never create scope entries, so
they cannot authorize a scan.

**Demo findings** pair two of these fictional devices with **real CVE
records** (Apache httpd 2.4.49 on `demo-web`, an OpenSSH Debian build on
`demo-mail`). The records are NVD API responses saved word for word in
`backend/app/demo_data/nvd/`, and a test checks that NVD's own
affected-version ranges cover each demo version. So the descriptions, scores,
CISA KEV status and advisory links are genuine; only the claim that a demo
device runs that software is invented. Demo findings have `source = "demo"`.
One is marked as an accepted risk to show how statuses work.

- A CVE that is already in the database (for example from a real
  assessment) is left as it is, so demo seeding never replaces fresher NVD
  data.
- Demo assets were never scanned or assessed, so the dashboard reports the
  ones without findings as **not assessed**.
- `clear` removes demo findings and demo assets; the CVE records stay,
  because they are real data that real findings may share.

## Where the code is

| Part | File |
|---|---|
| Routes | `backend/app/api/routes/assets.py` |
| Logic | `backend/app/services/asset_service.py` |
| Request/response schemas | `backend/app/schemas/asset.py` |
| Database model and enums | `backend/app/models/asset.py`, `backend/app/models/enums.py` |
| Demo data | `backend/app/demo.py` |
| Tests | `backend/tests/test_assets_api.py`, `backend/tests/test_demo.py` |
