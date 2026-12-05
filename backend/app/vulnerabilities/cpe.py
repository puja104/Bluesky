"""Converting Nmap's CPE identifiers to the format NVD expects.

Nmap reports CPE 2.2 URIs such as ``cpe:/a:openbsd:openssh:9.6p1``. The NVD
API needs CPE 2.3 formatted strings such as
``cpe:2.3:a:openbsd:openssh:9.6p1:*:*:*:*:*:*:*``.

Only CPEs that name a specific version can be matched to vulnerabilities:
``cpe:/a:openbsd:openssh`` (no version) would match every OpenSSH CVE ever
published, so such CPEs are not used.
"""

import re
from urllib.parse import unquote

# Characters that may appear unescaped in a CPE 2.3 formatted string value.
_UNESCAPED = re.compile(r"[A-Za-z0-9._\-]")

# Parts: a = application, o = operating system, h = hardware.
_MATCHABLE_PARTS = {"a", "o"}


def nmap_cpe_to_cpe23(cpe: str) -> str | None:
    """Return the CPE 2.3 string, or None if the CPE has no usable version."""
    if not cpe.startswith("cpe:/"):
        return None
    components = cpe[len("cpe:/") :].split(":")
    components += [""] * (7 - len(components))
    part, vendor, product, version, update, edition, language = components[:7]

    if part not in _MATCHABLE_PARTS or not vendor or not product:
        return None
    if not version or version in ("-", "*"):
        return None

    # CPE 2.2 "packs" extra 2.3 fields into the edition, e.g. "~~~~x64~".
    sw_edition = target_sw = target_hw = other = ""
    if edition.startswith("~"):
        packed = edition[1:].split("~") + [""] * 5
        edition, sw_edition, target_sw, target_hw, other = packed[:5]

    values = [
        vendor,
        product,
        version,
        update,
        edition,
        language,
        sw_edition,
        target_sw,
        target_hw,
        other,
    ]
    return "cpe:2.3:" + ":".join([part, *(_format_value(v) for v in values)])


def _format_value(value: str) -> str:
    value = unquote(value)
    if value in ("", "*"):
        return "*"
    if value == "-":
        return "-"
    return "".join(ch if _UNESCAPED.match(ch) else "\\" + ch for ch in value.lower())
