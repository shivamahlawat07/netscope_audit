"""Read-only NVD REST API v2.0 client for mapping Nmap CPE strings to known CVEs."""

from __future__ import annotations

import threading
import time
from typing import Callable, Dict, List, Optional, Tuple

import requests

from netscope.config import (
    NVD_API_BASE_URL,
    NVD_DELAY_NO_KEY_SEC,
    NVD_DELAY_WITH_KEY_SEC,
    NVD_MAX_RESULTS_PER_CPE,
    NVD_REQUEST_TIMEOUT_SEC,
)
from netscope.models import CVEEntry

LogCallback = Callable[[str], None]
ProgressCallback = Callable[[int, str], None]


def cpe22_to_cpe23(cpe: str) -> str:
    """Convert an Nmap CPE 2.2 URI (e.g., 'cpe:/a:apache:http_server:2.4.52') into CPE 2.3 format."""
    cleaned = (cpe or "").strip()
    if not cleaned:
        return ""

    if cleaned.startswith("cpe:2.3:"):
        parts = cleaned.split(":")
        while len(parts) < 13:
            parts.append("*")
        return ":".join(parts[:13])

    if cleaned.startswith("cpe:/"):
        body = cleaned[5:]  # strip "cpe:/"
        raw_parts = body.split(":")
        # CPE 2.2 has up to 7 parts: part, vendor, product, version, update, edition, language
        fields = [p if p else "*" for p in raw_parts[:7]]
        while len(fields) < 7:
            fields.append("*")
        # Map into 11 CPE 2.3 attribute fields (part..other)
        cpe23_attrs = fields + ["*", "*", "*", "*"]
        return "cpe:2.3:" + ":".join(cpe23_attrs[:11])

    return ""


def _cpe_has_version(cpe23: str) -> bool:
    """Return True if the CPE 2.3 string specifies a concrete version (index 5)."""
    parts = cpe23.split(":")
    return len(parts) >= 6 and parts[5] not in ("*", "-", "")


def _cpe_to_keyword(cpe23: str) -> str:
    """Derive a clean vendor + product + version search string from a CPE 2.3 string."""
    parts = cpe23.split(":")
    if len(parts) < 6:
        return ""
    tokens = []
    for idx in (3, 4, 5):  # vendor, product, version
        val = parts[idx]
        if val not in ("*", "-", ""):
            tokens.append(val.replace("_", " "))
    return " ".join(tokens)


def _severity_rank(severity: str) -> int:
    order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0}
    return order.get((severity or "").upper(), -1)


class NVDClient:
    """Thread-safe, rate-limited, read-only NVD CVE 2.0 lookup service."""

    def __init__(self, api_key: str = "", db_store=None) -> None:
        self._api_key = (api_key or "").strip()
        self._db_store = db_store
        self._cache: Dict[str, List[CVEEntry]] = {}
        self._lock = threading.Lock()
        self._last_request_ts = 0.0
        self._session = requests.Session()
        self._session.headers.update({"User-Agent": "NetScope-Audit/1.0 (Defensive Security Scanner)"})

    def set_db_store(self, db_store) -> None:
        self._db_store = db_store

    def set_api_key(self, api_key: str) -> None:
        self._api_key = (api_key or "").strip()

    def _respect_rate_limit(self, stop_event: Optional[threading.Event]) -> None:
        min_delay = NVD_DELAY_WITH_KEY_SEC if self._api_key else NVD_DELAY_NO_KEY_SEC
        with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_request_ts
            wait_for = min_delay - elapsed
            if wait_for > 0:
                if stop_event is not None:
                    if stop_event.wait(wait_for):
                        raise InterruptedError("CVE lookup cancelled by user.")
                else:
                    time.sleep(wait_for)
            self._last_request_ts = time.monotonic()

    @staticmethod
    def parse_nvd_response(payload: dict, cpe_label: str) -> List[CVEEntry]:
        """Parse NVD REST API v2.0 JSON payload into sorted CVEEntry objects."""
        entries: List[CVEEntry] = []
        for item in payload.get("vulnerabilities", []):
            cve = item.get("cve", {})
            cve_id = cve.get("id", "")
            if not cve_id:
                continue

            # English description
            desc = ""
            for d in cve.get("descriptions", []):
                if d.get("lang") == "en":
                    desc = d.get("value", "")
                    break

            # Extract highest available CVSS metric (v3.1 -> v3.0 -> v2.0)
            metrics = cve.get("metrics", {})
            score: Optional[float] = None
            severity = "UNKNOWN"
            vector = ""

            for metric_key in ("cvssMetricV31", "cvssMetricV30"):
                metric_list = metrics.get(metric_key) or []
                if metric_list:
                    cvss_data = metric_list[0].get("cvssData", {})
                    score = cvss_data.get("baseScore")
                    severity = cvss_data.get("baseSeverity", "UNKNOWN").upper()
                    vector = cvss_data.get("vectorString", "")
                    break

            if score is None and metrics.get("cvssMetricV2"):
                m2 = metrics["cvssMetricV2"][0]
                cvss_data = m2.get("cvssData", {})
                score = cvss_data.get("baseScore")
                severity = (m2.get("baseSeverity") or "UNKNOWN").upper()
                vector = cvss_data.get("vectorString", "")

            # Prioritize remediation / patch / vendor advisory references
            preferred_tags = {"Patch", "Vendor Advisory", "Mitigation", "Release Notes"}
            patch_urls: List[str] = []
            other_urls: List[str] = []
            for ref in cve.get("references", []):
                url = ref.get("url", "")
                if not url:
                    continue
                tags = set(ref.get("tags", []))
                if tags & preferred_tags:
                    if url not in patch_urls:
                        patch_urls.append(url)
                elif url not in other_urls:
                    other_urls.append(url)

            remediation_urls = (patch_urls + other_urls)[:3]

            entries.append(
                CVEEntry(
                    cve_id=cve_id,
                    cpe_matched=cpe_label,
                    severity=severity,
                    cvss_score=float(score) if score is not None else None,
                    cvss_vector=vector,
                    description=desc,
                    published=(cve.get("published") or "")[:10],
                    remediation_urls=remediation_urls,
                )
            )

        entries.sort(
            key=lambda e: (_severity_rank(e.severity), e.cvss_score or 0.0),
            reverse=True,
        )
        return entries

    def _query_nvd(
        self,
        params: dict,
        stop_event: Optional[threading.Event],
    ) -> Tuple[int, dict]:
        self._respect_rate_limit(stop_event)
        headers = {}
        if self._api_key:
            headers["apiKey"] = self._api_key

        resp = self._session.get(
            NVD_API_BASE_URL,
            params=params,
            headers=headers,
            timeout=NVD_REQUEST_TIMEOUT_SEC,
        )
        if resp.status_code == 403 or resp.status_code == 429:
            raise RuntimeError(
                f"NVD API rate limit or authorization error (HTTP {resp.status_code}). "
                "Wait 30 seconds or provide a free NVD API key in the sidebar."
            )
        if resp.status_code == 404:
            return 404, {}
        resp.raise_for_status()
        return resp.status_code, resp.json()

    def lookup_cpes(
        self,
        cpes: List[str],
        stop_event: Optional[threading.Event] = None,
        on_log: Optional[LogCallback] = None,
        on_progress: Optional[ProgressCallback] = None,
    ) -> List[CVEEntry]:
        """Look up known CVEs across a list of Nmap CPE strings (with deduplication and caching)."""
        if not cpes:
            return []

        all_cves: Dict[str, CVEEntry] = {}
        total = len(cpes)

        for idx, raw_cpe in enumerate(cpes, start=1):
            if stop_event and stop_event.is_set():
                raise InterruptedError("CVE lookup cancelled by user.")

            cpe23 = cpe22_to_cpe23(raw_cpe)
            if not cpe23:
                continue

            if not _cpe_has_version(cpe23):
                if on_log:
                    on_log(
                        f"[NVD] Skipping unversioned CPE '{raw_cpe}' to avoid noisy false positives. "
                        "Run Standard Audit (-sV) for version-specific matching."
                    )
                continue

            if on_progress:
                on_progress(int(((idx - 1) / total) * 100), f"Querying NVD for {raw_cpe} ({idx}/{total})...")

            with self._lock:
                cached = self._cache.get(cpe23)
            if cached is None and self._db_store is not None:
                cached = self._db_store.get_cached_cves(cpe23)
                if cached is not None:
                    with self._lock:
                        self._cache[cpe23] = cached

            if cached is not None:
                if on_log:
                    on_log(f"[NVD] Cache hit for {cpe23}: {len(cached)} CVE(s).")
                entries = cached
            else:
                if on_log:
                    on_log(f"[NVD] Querying NVD API v2.0 for CPE: {cpe23}")
                try:
                    status, payload = self._query_nvd(
                        {"cpeName": cpe23, "resultsPerPage": NVD_MAX_RESULTS_PER_CPE},
                        stop_event=stop_event,
                    )
                    entries = self.parse_nvd_response(payload, raw_cpe) if status == 200 else []

                    if not entries:
                        kw = _cpe_to_keyword(cpe23)
                        if kw:
                            if on_log:
                                on_log(f"[NVD] No exact CPE match for {cpe23}; trying keyword query '{kw}'.")
                            status2, payload2 = self._query_nvd(
                                {"keywordSearch": kw, "resultsPerPage": min(10, NVD_MAX_RESULTS_PER_CPE)},
                                stop_event=stop_event,
                            )
                            if status2 == 200:
                                entries = self.parse_nvd_response(payload2, raw_cpe)
                except requests.RequestException as exc:
                    if on_log:
                        on_log(f"[WARNING] [NVD] Offline or network error for {cpe23}: {exc}")
                    entries = []

                with self._lock:
                    self._cache[cpe23] = entries
                if self._db_store is not None:
                    self._db_store.put_cached_cves(cpe23, entries)

                if on_log:
                    on_log(f"[NVD] Found {len(entries)} CVE(s) for {raw_cpe} (banner/CPE match — verify OS backporting).")

            for entry in entries:
                if entry.cve_id not in all_cves:
                    all_cves[entry.cve_id] = entry

        if on_progress:
            on_progress(100, f"NVD lookup complete: {len(all_cves)} unique CVE(s) retrieved.")

        sorted_results = sorted(
            all_cves.values(),
            key=lambda e: (_severity_rank(e.severity), e.cvss_score or 0.0),
            reverse=True,
        )
        return sorted_results
