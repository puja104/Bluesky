# Authorized scope

The authorized scope is the list of networks you are allowed to assess. It is
SecureStart's main safety control: from Phase 2 onwards, **no scan runs
unless every target is inside an effective scope entry**.

## Why it exists

Scanning networks without permission can be illegal and can disrupt
services. Recording what you are authorized to scan, who authorized it and
until when protects you and makes assessments auditable.

## Creating a scope entry

`POST /api/v1/scope`

```json
{
  "name": "Office LAN",
  "cidr": "192.168.1.0/24",
  "authorized_by": "Jane Owner",
  "authorization_reference": "Signed engagement letter 2026-01",
  "expires_at": "2027-01-01T00:00:00Z",
  "authorization_confirmed": true
}
```

| Field | Required | Notes |
|---|---|---|
| `name` | yes | A label, up to 100 characters |
| `cidr` | yes | A network such as `192.168.1.0/24`, or a single address (stored as `/32` or `/128`) |
| `authorized_by` | yes | The person who gave permission |
| `authorization_confirmed` | yes | Must be `true`: you confirm you own the network or have permission to assess it |
| `authorization_reference` | no | A contract, ticket or document reference |
| `authorized_at` | no | When permission was given. Defaults to now and cannot be in the future |
| `expires_at` | no | End of the authorization period. Must be after `authorized_at` |
| `description` | no | Up to 2,000 characters |

Dates must include a timezone (for example `Z` for UTC).

### Validation rules

- **Host bits must be zero.** `192.168.1.5/24` is rejected with a suggestion
  (`did you mean '192.168.1.0/24'?`) rather than silently changed, so the
  record says exactly what was meant.
- **Size limit.** Ranges larger than `SECURESTART_MAX_SCOPE_ADDRESSES`
  (default 65,536, an IPv4 `/16`) are rejected. Split bigger networks into
  several entries.
- **Unusable ranges are rejected:** `0.0.0.0` / `::`, multicast and reserved
  ranges.
- **No duplicates.** The same network cannot be added twice (409 Conflict).

## Editing and deleting

`PATCH /api/v1/scope/{id}` can change only `name`, `description`,
`is_active` and `expires_at`. The network and the authorization details are
fixed once recorded; to change them, create a new entry. This keeps the
authorization history accurate.

`DELETE /api/v1/scope/{id}` removes an entry.

## Effective scope

An entry is **effective** when it is active and not expired. The API returns
this as `is_effective`, along with `is_expired`, `num_addresses` and
`is_private` (whether the range is a private network such as `192.168.0.0/16`).

## Checking an address

`GET /api/v1/scope/check?ip=192.168.1.50`

```json
{"ip_address": "192.168.1.50", "in_scope": true, "matching_scope_ids": [1]}
```

Only effective entries count. The scanner in Phase 2 will use the same check.

## Where the code is

| Part | File |
|---|---|
| Routes | `backend/app/api/routes/scope.py` |
| Logic and the scope check | `backend/app/services/scope_service.py` |
| Request/response schemas | `backend/app/schemas/scope.py` |
| Database model | `backend/app/models/scope.py` |
| Network validation | `backend/app/core/validators.py` |
| Tests | `backend/tests/test_scope_api.py`, `backend/tests/test_validators.py` |
