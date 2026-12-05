"""Client for the NIST National Vulnerability Database (NVD) CVE API 2.0.

Documentation: https://nvd.nist.gov/developers/vulnerabilities

- Uses ``cpeName`` with ``isVulnerable``, so only CVEs in which the product
  itself is the vulnerable component are returned (not CVEs where it merely
  appears as a platform).
- Respects NVD's rate limits: requests are spaced out (6 seconds without an
  API key, 0.6 seconds with one) and retried with back-off when NVD answers
  "too many requests" or is temporarily unavailable.
- The optional API key is sent in the ``apiKey`` header and never logged.
"""

import logging
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime

import httpx2

logger = logging.getLogger("securestart.nvd")

DEFAULT_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE = 2000
_RETRY_STATUSES = {403, 429, 500, 502, 503, 504}
_MAX_ATTEMPTS = 4

# Preference order when a CVE has several CVSS scores.
_METRIC_KEYS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")
_MAX_REFERENCES = 20


class NvdError(Exception):
    """NVD could not be queried. The message is safe to show to users."""


@dataclass
class CveRecord:
    cve_id: str
    description: str | None
    severity: str  # critical, high, medium, low, none or unknown
    cvss_score: float | None
    cvss_version: str | None
    cvss_vector: str | None
    published_at: datetime | None
    last_modified_at: datetime | None
    nvd_status: str | None
    cwe_ids: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    advisories: list[dict] = field(default_factory=list)
    known_exploited: bool = False
    kev_date_added: str | None = None
    kev_due_date: str | None = None
    kev_required_action: str | None = None


class NvdClient:
    def __init__(
        self,
        *,
        base_url: str = DEFAULT_BASE_URL,
        api_key: str | None = None,
        timeout: float = 30.0,
        min_interval: float | None = None,
        transport: httpx2.BaseTransport | None = None,
        sleep=time.sleep,
    ) -> None:
        self._base_url = base_url
        self._api_key = api_key
        self._timeout = timeout
        self._min_interval = min_interval if min_interval is not None else (0.6 if api_key else 6.0)
        self._transport = transport
        self._sleep = sleep
        self._lock = threading.Lock()
        self._last_request = 0.0

    @property
    def has_api_key(self) -> bool:
        return bool(self._api_key)

    def cves_for_cpe(self, cpe23: str) -> list[CveRecord]:
        """All CVEs NVD lists as affecting this exact product version."""
        records: list[CveRecord] = []
        start = 0
        while True:
            data = self._get(
                {
                    "cpeName": cpe23,
                    "isVulnerable": "",
                    "resultsPerPage": PAGE_SIZE,
                    "startIndex": start,
                }
            )
            items = data.get("vulnerabilities", [])
            records.extend(parse_cve(item["cve"]) for item in items if "cve" in item)
            start += len(items)
            if not items or start >= int(data.get("totalResults", 0)):
                return records

    def _get(self, params: dict) -> dict:
        headers = {"User-Agent": "SecureStart vulnerability assessment"}
        if self._api_key:
            headers["apiKey"] = self._api_key

        with httpx2.Client(timeout=self._timeout, transport=self._transport) as client:
            for attempt in range(1, _MAX_ATTEMPTS + 1):
                self._wait_for_slot()
                try:
                    response = client.get(self._base_url, params=params, headers=headers)
                except httpx2.HTTPError as exc:
                    logger.warning("NVD request failed (attempt %s): %s", attempt, exc)
                    if attempt == _MAX_ATTEMPTS:
                        raise NvdError("Could not connect to the NVD API") from None
                    self._sleep(self._backoff(attempt))
                    continue

                if response.status_code == 200:
                    try:
                        return response.json()
                    except ValueError:
                        raise NvdError("NVD returned a response that is not valid JSON") from None
                if response.status_code in _RETRY_STATUSES and attempt < _MAX_ATTEMPTS:
                    logger.warning(
                        "NVD answered %s (attempt %s); retrying", response.status_code, attempt
                    )
                    self._sleep(self._backoff(attempt))
                    continue
                if response.status_code == 404:
                    # NVD uses 404 for CPE names it does not recognise.
                    return {"totalResults": 0, "vulnerabilities": []}
                raise NvdError(f"NVD API returned HTTP {response.status_code}")
        raise NvdError("NVD API did not respond successfully")  # pragma: no cover

    def _wait_for_slot(self) -> None:
        with self._lock:
            wait = self._last_request + self._min_interval - time.monotonic()
            if wait > 0:
                self._sleep(wait)
            self._last_request = time.monotonic()

    def _backoff(self, attempt: int) -> float:
        return max(self._min_interval, 2.0) * (2 ** (attempt - 1))


def parse_cve(cve: dict) -> CveRecord:
    """Extract the fields SecureStart uses from one NVD CVE object."""
    score, version, vector, severity = _best_metric(cve.get("metrics", {}))
    return CveRecord(
        cve_id=cve["id"],
        description=_english(cve.get("descriptions", [])),
        severity=severity,
        cvss_score=score,
        cvss_version=version,
        cvss_vector=vector,
        published_at=_nvd_time(cve.get("published")),
        last_modified_at=_nvd_time(cve.get("lastModified")),
        nvd_status=cve.get("vulnStatus"),
        cwe_ids=_cwe_ids(cve.get("weaknesses", [])),
        references=_references(cve.get("references", [])),
        advisories=_advisories(cve.get("references", [])),
        known_exploited="cisaExploitAdd" in cve,
        kev_date_added=cve.get("cisaExploitAdd"),
        kev_due_date=cve.get("cisaActionDue"),
        kev_required_action=cve.get("cisaRequiredAction"),
    )


def _best_metric(metrics: dict) -> tuple[float | None, str | None, str | None, str]:
    for key in _METRIC_KEYS:
        entries = metrics.get(key) or []
        if not entries:
            continue
        # NVD's own ("Primary") score is preferred over other sources.
        entry = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        data = entry.get("cvssData", {})
        severity = data.get("baseSeverity") or entry.get("baseSeverity") or "unknown"
        return (
            data.get("baseScore"),
            data.get("version"),
            data.get("vectorString"),
            severity.lower(),
        )
    return None, None, None, "unknown"


def _english(descriptions: list[dict]) -> str | None:
    for description in descriptions:
        if description.get("lang") == "en":
            return description.get("value")
    return None


def _cwe_ids(weaknesses: list[dict]) -> list[str]:
    ids: list[str] = []
    for weakness in weaknesses:
        for description in weakness.get("description", []):
            value = description.get("value", "")
            if value.startswith("CWE-") and value not in ids:
                ids.append(value)
    return ids


def _references(references: list[dict]) -> list[str]:
    urls: list[str] = []
    for reference in references:
        url = reference.get("url")
        if url and url.startswith("https://") and url not in urls:
            urls.append(url)
        if len(urls) >= _MAX_REFERENCES:
            break
    return urls


# Reference tags that point to fixes or official guidance, most useful first.
_ADVISORY_TAGS = ("Vendor Advisory", "Patch", "Mitigation", "Release Notes", "Third Party Advisory")
# Never recommend links to exploit code or dead links as remediation.
_EXCLUDED_TAGS = {"Exploit", "Broken Link", "Not Applicable"}
_MAX_ADVISORIES = 10


def _advisories(references: list[dict]) -> list[dict]:
    """Links to patches and advisories, with NVD's tags, best first."""
    candidates = []
    for reference in references:
        url = reference.get("url") or ""
        tags = reference.get("tags") or []
        if not url.startswith("https://") or _EXCLUDED_TAGS.intersection(tags):
            continue
        ranks = [_ADVISORY_TAGS.index(t) for t in tags if t in _ADVISORY_TAGS]
        if ranks:
            candidates.append((min(ranks), url, [t for t in tags if t in _ADVISORY_TAGS]))
    candidates.sort(key=lambda c: c[0])
    seen: set[str] = set()
    advisories = []
    for _rank, url, tags in candidates:
        if url not in seen:
            seen.add(url)
            advisories.append({"url": url, "tags": tags})
    return advisories[:_MAX_ADVISORIES]


def _nvd_time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
