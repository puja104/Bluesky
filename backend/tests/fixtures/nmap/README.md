# Nmap test fixtures

These files are **real, unedited Nmap output**, recorded on 2026-12-05 with
Nmap 7.94SVN inside the development container, using the exact commands
SecureStart builds (`app.scanning.profiles.build_command`):

| File | Profile | Target | What was there |
|---|---|---|---|
| `localhost_quick.xml` | `quick` | `127.0.0.1` | A test web server (`python -m http.server 8080`) |
| `loopback_discovery.xml` | `discovery` | `127.0.0.0/30` | The container's loopback interface (all four addresses answer on Linux) |
| `localhost_ssh_quick.xml` | `quick` | `127.0.0.1` | Ubuntu 24.04's OpenSSH server (bound to 127.0.0.1 only) and the test web server |

Only the container's own loopback interface was scanned. Tests replay these
files instead of running Nmap, so the test suite never scans anything.

Parser edge cases that cannot be produced on loopback (MAC addresses, OS
detection, hosts that are down, Nmap errors) are covered by small
hand-written XML snippets inside `tests/test_nmap_parser.py`, which use
documentation-only addresses (RFC 5737) and are labelled as synthetic.
