# NVD test fixtures

**Real, unmodified responses** from the NVD CVE API 2.0
(`https://services.nvd.nist.gov/rest/json/cves/2.0`), downloaded on
2026-12-05 and saved byte for byte:

| File | Request |
|---|---|
| `openssh_9.6p1.json` | `?cpeName=cpe:2.3:a:openbsd:openssh:9.6p1:*:*:*:*:*:*:*&isVulnerable&resultsPerPage=2000` |
| `simplehttpserver_0.6_empty.json` | `?cpeName=cpe:2.3:a:python:simplehttpserver:0.6:*:*:*:*:*:*:*&isVulnerable&resultsPerPage=2000` (no results) |

Tests replay these through a mock HTTP transport, so the test suite never
contacts NVD. NVD data changes over time, so CVE counts in a live lookup
will differ from these files.
