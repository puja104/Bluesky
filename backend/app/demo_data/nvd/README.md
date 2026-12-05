# Real NVD records used by the demo data

These files are responses from the NVD CVE API 2.0
(`https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=<CVE>`), saved
byte for byte on 2026-12-05.

`tests/test_demo.py` checks that NVD's own affected-version ranges in each
file cover the version given to the demo device. They are **not** fabricated or edited.

`python -m app.demo seed` uses them to create demo findings: fictional demo
devices (documentation-only IP addresses, `.example` hostnames) paired with
real vulnerabilities. Only the claim that a demo device runs the affected
software is invented; everything about the CVE itself is NVD's data as of the
date above. A real assessment refreshes a CVE from live NVD.

| File | Why it is here |
|---|---|
| `CVE-2021-41773.json` | Apache httpd 2.4.49 path traversal (CISA KEV) on `demo-web` |
| `CVE-2021-42013.json` | Apache httpd 2.4.49/2.4.50 path traversal (CISA KEV) on `demo-web` |
| `CVE-2022-22719.json` | Apache httpd up to 2.4.52, mod_lua issue, on `demo-web` |
| `CVE-2024-6387.json` | OpenSSH "regreSSHion" on `demo-mail` |
| `CVE-2023-51385.json` | OpenSSH before 9.6, hostname command injection, on `demo-mail` |
| `CVE-2023-48795.json` | OpenSSH before 9.6, "Terrapin" SSH attack, on `demo-mail` |
| `CVE-2023-38408.json` | OpenSSH ssh-agent issue on `demo-mail`, shown as an accepted risk |
