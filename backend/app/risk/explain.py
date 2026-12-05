"""Plain-language explanations of why a finding matters.

Everything here is derived from data SecureStart holds: NVD's CVSS vector
and CWE weakness IDs, CISA's KEV entry, the asset record and the scan
evidence. The CWE descriptions summarise MITRE's published definitions
(https://cwe.mitre.org); unknown CWEs are listed without a description
rather than guessed.
"""

from app.models.vulnerability import Finding

# What an attacker could achieve, by weakness type (summarised from MITRE CWE).
CWE_IMPACT: dict[str, str] = {
    "CWE-20": "improper input validation, which can let crafted input cause unexpected behaviour",
    "CWE-22": "path traversal, which can let an attacker read or write files outside the "
    "intended folder",
    "CWE-23": "relative path traversal, which can let an attacker reach files outside the "
    "intended folder",
    "CWE-77": "command injection, which can let an attacker run commands on the system",
    "CWE-78": "OS command injection, which can let an attacker run commands on the system",
    "CWE-79": "cross-site scripting, which can let an attacker run scripts in users' browsers",
    "CWE-89": "SQL injection, which can let an attacker read or change database data",
    "CWE-94": "code injection, which can let an attacker run their own code",
    "CWE-119": "memory corruption, which can crash the service or let an attacker run code",
    "CWE-120": "a buffer overflow, which can crash the service or let an attacker run code",
    "CWE-121": "a stack buffer overflow, which can crash the service or let an attacker run code",
    "CWE-122": "a heap buffer overflow, which can crash the service or let an attacker run code",
    "CWE-125": "an out-of-bounds read, which can leak memory contents or crash the service",
    "CWE-190": "an integer overflow, which can lead to memory corruption",
    "CWE-200": "information exposure, which can reveal sensitive data to an attacker",
    "CWE-269": "improper privilege management, which can let an attacker gain higher privileges",
    "CWE-276": "incorrect default permissions, which can expose files or settings",
    "CWE-281": "improper preservation of permissions, which can leave files more accessible "
    "than intended",
    "CWE-287": "improper authentication, which can let an attacker bypass login",
    "CWE-306": "missing authentication, which can let anyone use a sensitive function",
    "CWE-327": "a weak or broken cryptographic algorithm, which can expose protected data",
    "CWE-352": "cross-site request forgery, which can make users perform unwanted actions",
    "CWE-362": "a race condition, which attackers can sometimes exploit to corrupt memory or "
    "bypass checks",
    "CWE-364": "a signal handler race condition, which attackers can sometimes exploit to run code",
    "CWE-400": "uncontrolled resource consumption, which can make the service unavailable",
    "CWE-416": "use after free, which can crash the service or let an attacker run code",
    "CWE-434": "unrestricted file upload, which can let an attacker upload malicious files",
    "CWE-476": "a NULL pointer dereference, which can crash the service",
    "CWE-502": "unsafe deserialisation, which can let an attacker run code",
    "CWE-611": "XML external entity processing, which can expose files or internal systems",
    "CWE-669": "incorrect resource transfer between spheres, which can expose or alter data "
    "across a security boundary",
    "CWE-670": "always-incorrect control flow, which can make security checks behave unexpectedly",
    "CWE-732": "incorrect permission assignment, which can expose sensitive resources",
    "CWE-770": "resource allocation without limits, which can make the service unavailable",
    "CWE-787": "an out-of-bounds write, which can crash the service or let an attacker run code",
    "CWE-798": "hard-coded credentials, which attackers can use to log in",
    "CWE-862": "missing authorisation checks, which can let users do things they should not",
    "CWE-863": "incorrect authorisation checks, which can let users do things they should not",
    "CWE-918": "server-side request forgery, which can let an attacker reach internal systems",
}

_ATTACK_VECTOR = {
    "N": "over the network",
    "A": "from the same local network",
    "L": "only with local access to the system",
    "P": "only with physical access to the device",
}
_PRIVILEGES = {
    "N": "no login needed",
    "L": "needs a low-privilege account",
    "H": "needs an administrator account",
}
_IMPACT_NAMES = {"C": "confidentiality", "I": "integrity", "A": "availability"}


def explain_finding(finding: Finding) -> list[str]:
    """Sentences explaining what the finding is and why it matters."""
    vulnerability = finding.vulnerability
    asset = finding.asset
    lines: list[str] = []

    if vulnerability.cvss_score is not None:
        lines.append(
            f"{vulnerability.cve_id} is rated {vulnerability.severity} by NVD "
            f"(CVSS {vulnerability.cvss_version} score {vulnerability.cvss_score})."
        )
    else:
        lines.append(f"{vulnerability.cve_id} has not been scored by NVD yet.")

    vector = describe_vector(vulnerability.cvss_vector)
    if vector:
        lines.append(vector)

    weaknesses = [CWE_IMPACT[c] for c in vulnerability.cwe_ids if c in CWE_IMPACT]
    if weaknesses:
        lines.append("The weakness is " + "; also ".join(weaknesses) + ".")

    if vulnerability.known_exploited:
        added = f" (added {vulnerability.kev_date_added})" if vulnerability.kev_date_added else ""
        lines.append(
            "CISA lists this vulnerability in its Known Exploited Vulnerabilities catalogue"
            f"{added}: attackers are actively using it."
        )

    host = asset.hostname or asset.ip_address
    product = " ".join(filter(None, [finding.product, finding.version])) or "the service"
    lines.append(
        f"It affects {product} on {host} ({asset.ip_address}), port "
        f"{finding.port}/{finding.protocol}, an asset marked as {asset.criticality} "
        "importance."
    )
    if finding.evidence_note:
        lines.append(finding.evidence_note)
    return lines


def describe_vector(vector: str | None) -> str | None:
    """Summarise a CVSS vector, e.g. 'Can be attacked over the network (no login...)'."""
    if not vector:
        return None
    metrics = dict(part.split(":", 1) for part in vector.split("/") if ":" in part)

    conditions = []
    # CVSS 3.x/4.0 use PR; CVSS 2.0 uses Au (N = no authentication).
    if metrics.get("PR") in _PRIVILEGES:
        conditions.append(_PRIVILEGES[metrics["PR"]])
    elif metrics.get("Au") == "N":
        conditions.append(_PRIVILEGES["N"])
    if metrics.get("UI") == "N":
        conditions.append("no user action needed")
    elif metrics.get("UI") in ("R", "P", "A"):
        conditions.append("a user must be tricked into an action")
    if metrics.get("AC") == "H":
        conditions.append("specific conditions required")

    # CVSS 3.x: C/I/A; CVSS 4.0: VC/VI/VA. 2.0 uses C (complete) for full impact.
    impacted = [
        name
        for key, name in _IMPACT_NAMES.items()
        if metrics.get(key) in ("H", "C") or metrics.get("V" + key) == "H"
    ]

    sentences = []
    if metrics.get("AV") in _ATTACK_VECTOR:
        sentence = f"Can be attacked {_ATTACK_VECTOR[metrics['AV']]}"
        if conditions:
            sentence += f" ({', '.join(conditions)})"
        sentences.append(sentence + ".")
    if impacted:
        sentences.append(f"If exploited, high impact on {_join(impacted)}.")
    return " ".join(sentences) or None


def _join(items: list[str]) -> str:
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]
