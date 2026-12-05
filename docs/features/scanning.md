# Network scanning (Nmap)

SecureStart uses [Nmap](https://nmap.org) to find live hosts, open ports
and the services running on them. Results are stored, linked to the asset
inventory, and will be used for vulnerability assessment in Phase 3.

> **Only scan networks you own or have written permission to assess.**
> SecureStart refuses to scan anything outside the
> [authorized scope](scope.md).

## Requirements

Nmap must be installed on the machine that runs the SecureStart backend:

| System | Install |
|---|---|
| Windows | Installer from <https://nmap.org/download.html> (includes Npcap) |
| macOS | `brew install nmap` |
| Debian/Ubuntu | `sudo apt install nmap` |

If `nmap` is not on your `PATH`, set `SECURESTART_NMAP_PATH` in
`backend/.env`. `GET /api/v1/scans/engine` shows whether SecureStart can
find it. No administrator rights are needed: every profile uses scan types
that work as a normal user.

## How a scan works

1. **Request.** `POST /api/v1/scans` with a target and a profile.
2. **Authorization check.** The whole target must be inside one active,
   unexpired scope entry. A target that is only partly authorized is
   refused. The target is limited to `SECURESTART_MAX_SCAN_ADDRESSES`
   addresses (default 4,096, an IPv4 `/20`).
3. **Queued.** The API replies at once with status `pending` (HTTP 202).
4. **Second check.** Just before running, the scope is checked again, in
   case authorization was withdrawn or expired while the scan waited.
5. **Run.** Nmap runs in the background with the profile's fixed arguments
   (status `running`). At most `SECURESTART_MAX_CONCURRENT_SCANS` scans run
   at once (default 1); a scan is stopped after
   `SECURESTART_SCAN_TIMEOUT_SECONDS` (default 1 hour).
6. **Evidence.** Nmap's raw XML is saved to the `scans/` folder (gitignored)
   and its file name is recorded on the scan.
7. **Results.** Hosts, ports and services are stored and the inventory is
   updated (status `completed`). Problems are recorded as `failed` with an
   explanation.

Poll `GET /api/v1/scans/{id}` to follow progress. If the server stops while
a scan is pending or running, that scan is marked `failed` the next time
the server starts.

## Scan profiles

You choose a profile; you cannot pass your own Nmap options. This prevents
options such as `--script` or file output from being slipped in, and keeps
scans predictable and gentle on small-business networks.

| Profile | Nmap arguments | Finds |
|---|---|---|
| `discovery` | `-sn` | Which hosts are online. No port scan |
| `quick` (default) | `-sT -F -sV --version-light` | 100 most common TCP ports, with service versions |
| `standard` | `-sT --top-ports 1000 -sV` | 1,000 most common TCP ports, with service versions |

Every scan also uses `-oX - --noninteractive -T3 --max-retries 2
--host-timeout 15m`: XML output to SecureStart, normal timing, limited
retries, and a 15-minute limit per host. `GET /api/v1/scans/profiles`
lists the profiles with their exact arguments.

Nmap is always started directly (never through a shell), with the
validated target as the last argument.

## What is stored

**Scan:** target, profile, status, the exact command line, Nmap version,
the scope entry that authorized it (including a copy of its network and
`authorized_by`, kept even if the scope entry is later deleted), counts of
hosts up/down and open ports, timestamps, the raw output file name, and any
error message.

**Host** (for each host that was up): IP address, hostname, MAC address and
vendor (only on the local network segment), OS information when Nmap
reported any, and a link to the asset.

**Port** (for each port Nmap reported): number, protocol, state, service
name, product, version, extra information, CPE identifiers, and how the
service was identified:

| `detection_method` | Meaning |
|---|---|
| `probed` | Nmap talked to the service and confirmed it |
| `table` | Only a guess based on the port number |

Phase 3 will use this to match vulnerabilities only against confirmed
versions.

Nothing is guessed or filled in by SecureStart: every value comes from
Nmap's output.

## Effect on the asset inventory

| Situation | What happens |
|---|---|
| Host not in the inventory | Added with `source = "scan"` |
| Host already in the inventory | Linked to the existing asset. `last_seen` is updated; empty hostname, MAC or OS fields are filled in. Values entered by a person are never overwritten, and the asset's `source` does not change |

`GET /api/v1/assets/{id}/services` returns the ports and services from the
asset's most recent completed `quick` or `standard` scan.

## Endpoints

| Method | Path | Description |
|---|---|---|
| POST | `/api/v1/scans` | Start a scan: `{"target": "192.168.1.0/24", "profile": "quick"}` |
| GET | `/api/v1/scans` | List scans, newest first (`limit`, `offset`, `status`) |
| GET | `/api/v1/scans/{id}` | A scan with all hosts, ports and services |
| DELETE | `/api/v1/scans/{id}` | Delete a finished scan and its results. Assets are kept |
| GET | `/api/v1/scans/profiles` | Available profiles and their Nmap arguments |
| GET | `/api/v1/scans/engine` | Whether Nmap is available, and its version |
| GET | `/api/v1/assets/{id}/services` | Latest known services on an asset |

## Example

```bash
# 1. Authorize your network (once)
curl -X POST http://127.0.0.1:8000/api/v1/scope -H "Content-Type: application/json" \
  -d '{"name": "Office LAN", "cidr": "192.168.1.0/24", "authorized_by": "Your Name", "authorization_confirmed": true}'

# 2. Start a quick scan
curl -X POST http://127.0.0.1:8000/api/v1/scans -H "Content-Type: application/json" \
  -d '{"target": "192.168.1.0/24", "profile": "quick"}'

# 3. Check progress and results
curl http://127.0.0.1:8000/api/v1/scans/1
```

The interactive docs at <http://127.0.0.1:8000/docs> are an easier way to
try these.

## Limitations

- Scans run inside the API process. They are interrupted if the server
  restarts, and cannot be cancelled once started.
- TCP only. UDP scanning and Nmap OS detection (`-O`) need administrator
  rights and are not offered.
- MAC addresses are only visible for hosts on the same local network
  segment as the machine running SecureStart.

## Testing

The test suite never runs Nmap. It replays real Nmap output recorded from
the development container's own loopback interface (see
`backend/tests/fixtures/nmap/README.md`), plus small labelled synthetic
snippets for edge cases.

## Where the code is

| Part | File |
|---|---|
| Profiles and command building | `backend/app/scanning/profiles.py` |
| Running Nmap | `backend/app/scanning/runner.py` |
| Parsing XML | `backend/app/scanning/parser.py` |
| Background execution | `backend/app/scanning/executor.py` |
| Scan logic and inventory updates | `backend/app/services/scan_service.py` |
| Routes | `backend/app/api/routes/scans.py` |
| Database models | `backend/app/models/scan.py` |
| Tests | `backend/tests/test_scans_api.py`, `test_nmap_parser.py`, `test_scan_runner.py` |
