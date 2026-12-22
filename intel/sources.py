"""Fetchers for 3 trusted public CVE sources: CISA KEV, FIRST EPSS, and NIST NVD."""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import replace
from datetime import datetime, timedelta, timezone

from intel.models import CveRecord

_USER_AGENT = "HostGuard-SecurityAgent/0.1"
_CPE_SPLIT_RE = re.compile(r"(?<!\\):")

# Source 1: US CISA Known Exploited Vulnerabilities (actively exploited in the wild)
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# Source 2: FIRST EPSS (top high-probability exploitation scores + CVE enrichment)
FIRST_EPSS_URL = "https://api.first.org/data/v1/epss"

# Source 3: NIST National Vulnerability Database (NVD 2.0 REST API)
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_MAX_WINDOW_DAYS = 120
NVD_DEFAULT_BACKFILL_TARGET = 5000
NVD_DEFAULT_BACKFILL_DAYS = 365
NVD_RATE_DELAY_NO_KEY = 6.5   # NVD public limit: 5 requests / 30s
NVD_RATE_DELAY_WITH_KEY = 0.7  # NVD API key limit: 50 requests / 30s


def _http_get_json(url: str, headers: dict[str, str] | None = None, timeout: int = 30) -> dict:
    req_headers = {"User-Agent": _USER_AGENT, "Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def fetch_cisa_kev(timeout: int = 30) -> list[CveRecord]:
    """Fetch the full CISA KEV catalog of confirmed actively exploited CVEs."""
    payload = _http_get_json(CISA_KEV_URL, timeout=timeout)
    records: list[CveRecord] = []

    for item in payload.get("vulnerabilities", []):
        cve_id = str(item.get("cveID", "")).strip().upper()
        if not cve_id:
            continue
        ransomware = str(item.get("knownRansomwareCampaignUse", "")).lower() == "known"
        records.append(
            CveRecord(
                cve_id=cve_id,
                source="cisa_kev",
                vendor=str(item.get("vendorProject", "")).strip(),
                product=str(item.get("product", "")).strip(),
                title=str(item.get("vulnerabilityName", "")).strip(),
                description=str(item.get("shortDescription", "")).strip(),
                severity="CRITICAL",
                in_cisa_kev=True,
                known_ransomware=ransomware,
                required_action=str(item.get("requiredAction", "")).strip(),
                published_at=str(item.get("dateAdded", "")).strip(),
            )
        )
    return records


def fetch_epss_high_risk(
    min_score: float = 0.7,
    limit: int = 500,
    timeout: int = 30,
) -> list[CveRecord]:
    """Fetch top high-probability exploitation CVEs from FIRST EPSS (score >= min_score)."""
    query = urllib.parse.urlencode({"epss-gt": str(min_score), "limit": str(limit)})
    payload = _http_get_json(f"{FIRST_EPSS_URL}?{query}", timeout=timeout)
    records: list[CveRecord] = []

    for item in payload.get("data", []):
        cve_id = str(item.get("cve", "")).strip().upper()
        if not cve_id:
            continue
        records.append(
            CveRecord(
                cve_id=cve_id,
                source="epss",
                epss_score=float(item["epss"]) if item.get("epss") is not None else None,
                epss_percentile=(
                    float(item["percentile"]) if item.get("percentile") is not None else None
                ),
                updated_at=str(item.get("date", "")).strip(),
            )
        )
    return records


def _nvd_headers_and_delay() -> tuple[dict[str, str], float]:
    headers: dict[str, str] = {}
    api_key = os.getenv("HOSTGUARD_NVD_API_KEY", "").strip()
    if api_key:
        headers["apiKey"] = api_key
        return headers, NVD_RATE_DELAY_WITH_KEY
    return headers, NVD_RATE_DELAY_NO_KEY


def _format_nvd_ts(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000")


def _nvd_get_page(
    params: dict[str, str],
    headers: dict[str, str],
    timeout: int = 40,
    flags: tuple[str, ...] = (),
) -> dict:
    """Fetch one NVD 2.0 page with a single backoff retry on 429/503."""
    url = f"{NVD_API_URL}?{'&'.join([*flags, urllib.parse.urlencode(params)])}"
    for attempt in range(2):
        try:
            return _http_get_json(url, headers=headers, timeout=timeout)
        except urllib.error.HTTPError as exc:
            if exc.code in (429, 503) and attempt == 0:
                print(f"[INTEL] NVD HTTP {exc.code} — backing off 32s before retrying...")
                time.sleep(32)
                continue
            raise
    return {}


def _parse_nvd_vulnerability(wrapper: dict, fallback_severity: str = "") -> CveRecord | None:
    """Convert one NVD 2.0 vulnerability wrapper into a CveRecord with CPE version bounds."""
    cve = wrapper.get("cve", {})
    cve_id = str(cve.get("id", "")).strip().upper()
    if not cve_id:
        return None

    description = ""
    for desc in cve.get("descriptions", []):
        if desc.get("lang") == "en":
            description = str(desc.get("value", "")).strip()
            break

    cvss_score: float | None = None
    severity = fallback_severity.upper()
    metrics = cve.get("metrics", {})
    for metric_key in ("cvssMetricV31", "cvssMetricV30"):
        metric_list = metrics.get(metric_key) or []
        if metric_list:
            cvss_data = metric_list[0].get("cvssData", {})
            if cvss_data.get("baseScore") is not None:
                cvss_score = float(cvss_data["baseScore"])
            if not severity and cvss_data.get("baseSeverity"):
                severity = str(cvss_data["baseSeverity"]).upper()
            break

    cpe_ranges: list[dict] = []
    primary_vendor = ""
    primary_product = ""
    for config in cve.get("configurations", []):
        for node in config.get("nodes", []):
            for cpe_match in node.get("cpeMatch", []):
                if not cpe_match.get("vulnerable", False):
                    continue
                criteria = str(cpe_match.get("criteria", ""))
                # CPE 2.3 escapes special characters (including ':') with a backslash
                parts = [p.replace("\\", "") for p in _CPE_SPLIT_RE.split(criteria)]
                if len(parts) < 6 or parts[0] != "cpe":
                    continue
                vendor_val = parts[3].replace("_", " ").strip()
                product_val = parts[4].replace("_", " ").strip()
                exact_ver = parts[5].strip() if parts[5] not in ("*", "-", "") else ""
                # The next CPE field holds the release suffix, e.g. OpenSSH 9.3 + "p1"
                if exact_ver and len(parts) > 6 and parts[6] not in ("*", "-", ""):
                    exact_ver += parts[6].strip()
                if not primary_vendor and vendor_val not in ("*", "-"):
                    primary_vendor = vendor_val
                if not primary_product and product_val not in ("*", "-"):
                    primary_product = product_val
                cpe_ranges.append(
                    {
                        "vendor": vendor_val,
                        "product": product_val,
                        "exact_version": exact_ver,
                        "version_start_inc": str(cpe_match.get("versionStartIncluding", "")).strip(),
                        "version_start_exc": str(cpe_match.get("versionStartExcluding", "")).strip(),
                        "version_end_inc": str(cpe_match.get("versionEndIncluding", "")).strip(),
                        "version_end_exc": str(cpe_match.get("versionEndExcluding", "")).strip(),
                    }
                )

    return CveRecord(
        cve_id=cve_id,
        source="nvd",
        vendor=primary_vendor,
        product=primary_product,
        title=cve_id,
        description=description,
        severity=severity,
        cvss_score=cvss_score,
        cpe_ranges_json=json.dumps(cpe_ranges),
        published_at=str(cve.get("published", "")).strip(),
        updated_at=str(cve.get("lastModified", "")).strip(),
    )


def fetch_nvd_recent(
    days: int = 30,
    max_results: int = 200,
    timeout: int = 35,
) -> list[CveRecord]:
    """Fetch recent CRITICAL & HIGH severity CVEs from NIST NVD over the last N days."""
    now = datetime.now(timezone.utc)
    start = now - timedelta(days=min(days, NVD_MAX_WINDOW_DAYS))
    pub_start = _format_nvd_ts(start)
    pub_end = _format_nvd_ts(now)

    headers, delay = _nvd_headers_and_delay()
    records: list[CveRecord] = []
    per_severity = max(1, max_results // 2)

    for idx, severity in enumerate(("CRITICAL", "HIGH")):
        if idx > 0:
            time.sleep(delay)
        payload = _nvd_get_page(
            {
                "pubStartDate": pub_start,
                "pubEndDate": pub_end,
                "cvssV3Severity": severity,
                "resultsPerPage": str(per_severity),
            },
            headers=headers,
            timeout=timeout,
        )
        for wrapper in payload.get("vulnerabilities", []):
            rec = _parse_nvd_vulnerability(wrapper, fallback_severity=severity)
            if rec:
                records.append(rec)

    return records


def fetch_nvd_backfill(
    target_count: int = NVD_DEFAULT_BACKFILL_TARGET,
    max_days_back: int = NVD_DEFAULT_BACKFILL_DAYS,
    page_size: int = 500,
    timeout: int = 45,
) -> list[CveRecord]:
    """Paginate NVD 2.0 backwards in 120-day chunks for initial CRITICAL/HIGH backfill.

    Prioritizes CRITICAL before HIGH within each time window so the newest severe
    vulnerabilities (with CPE version ranges) are captured first.
    """
    headers, delay = _nvd_headers_and_delay()
    now = datetime.now(timezone.utc)
    earliest_allowed = now - timedelta(days=max_days_back)
    safe_page_size = max(1, min(page_size, 2000))

    seen: set[str] = set()
    records: list[CveRecord] = []
    chunk_end = now
    request_count = 0

    while chunk_end > earliest_allowed and len(records) < target_count:
        chunk_start = max(earliest_allowed, chunk_end - timedelta(days=NVD_MAX_WINDOW_DAYS))
        pub_start = _format_nvd_ts(chunk_start)
        pub_end = _format_nvd_ts(chunk_end)

        for severity in ("CRITICAL", "HIGH"):
            if len(records) >= target_count:
                break
            start_index = 0
            while len(records) < target_count:
                if request_count > 0:
                    time.sleep(delay)
                remaining = target_count - len(records)
                per_page = min(safe_page_size, max(100, remaining))
                try:
                    payload = _nvd_get_page(
                        {
                            "pubStartDate": pub_start,
                            "pubEndDate": pub_end,
                            "cvssV3Severity": severity,
                            "resultsPerPage": str(per_page),
                            "startIndex": str(start_index),
                        },
                        headers=headers,
                        timeout=timeout,
                    )
                except Exception as exc:  # noqa: BLE001
                    print(f"[INTEL] NVD backfill stopped early after {len(records)} CVEs: {exc}")
                    return records
                request_count += 1

                vulns = payload.get("vulnerabilities") or []
                total_results = int(payload.get("totalResults") or 0)
                added_page = 0
                for wrapper in vulns:
                    rec = _parse_nvd_vulnerability(wrapper, fallback_severity=severity)
                    if rec and rec.cve_id not in seen:
                        seen.add(rec.cve_id)
                        records.append(rec)
                        added_page += 1
                        if len(records) >= target_count:
                            break

                print(
                    f"[INTEL] NVD backfill {severity} {pub_start[:10]}..{pub_end[:10]} "
                    f"idx={start_index}: +{added_page} (total={len(records)}/{target_count}, avail={total_results})"
                )

                start_index += len(vulns)
                if not vulns or start_index >= total_results:
                    break

        chunk_end = chunk_start - timedelta(seconds=1)

    return records


def fetch_nvd_kev(page_size: int = 2000, timeout: int = 60) -> list[CveRecord]:
    """Fetch NVD records for EVERY CISA KEV entry, so actively exploited CVEs carry version ranges."""
    headers, delay = _nvd_headers_and_delay()
    records: list[CveRecord] = []
    start_index = 0
    while True:
        # `hasKev` is a flag parameter: NVD expects it without a value
        payload = _nvd_get_page(
            {"resultsPerPage": str(page_size), "startIndex": str(start_index)},
            headers=headers,
            timeout=timeout,
            flags=("hasKev",),
        )
        vulns = payload.get("vulnerabilities") or []
        records.extend(replace(rec, in_cisa_kev=True) for rec in map(_parse_nvd_vulnerability, vulns) if rec)
        start_index += len(vulns)
        if not vulns or start_index >= int(payload.get("totalResults") or 0):
            return records
        time.sleep(delay)


def fetch_nvd_modified_since(
    since_dt: datetime,
    max_results: int = 1000,
    page_size: int = 500,
    timeout: int = 40,
) -> list[CveRecord]:
    """Fetch only CRITICAL/HIGH CVEs created or modified since `since_dt` (incremental daily sync)."""
    now = datetime.now(timezone.utc)
    if since_dt.tzinfo is None:
        since_dt = since_dt.replace(tzinfo=timezone.utc)
    else:
        since_dt = since_dt.astimezone(timezone.utc)

    # Subtract a small 1-hour overlap to avoid missing edge-second updates; clamp to 120d API max
    start = max(now - timedelta(days=NVD_MAX_WINDOW_DAYS), since_dt - timedelta(hours=1))
    mod_start = _format_nvd_ts(start)
    mod_end = _format_nvd_ts(now)

    headers, delay = _nvd_headers_and_delay()
    safe_page_size = max(1, min(page_size, 2000))
    seen: set[str] = set()
    records: list[CveRecord] = []
    request_count = 0

    for severity in ("CRITICAL", "HIGH"):
        start_index = 0
        while len(records) < max_results:
            if request_count > 0:
                time.sleep(delay)
            payload = _nvd_get_page(
                {
                    "lastModStartDate": mod_start,
                    "lastModEndDate": mod_end,
                    "cvssV3Severity": severity,
                    "resultsPerPage": str(min(safe_page_size, max_results - len(records))),
                    "startIndex": str(start_index),
                },
                headers=headers,
                timeout=timeout,
            )
            request_count += 1
            vulns = payload.get("vulnerabilities") or []
            total_results = int(payload.get("totalResults") or 0)
            for wrapper in vulns:
                rec = _parse_nvd_vulnerability(wrapper, fallback_severity=severity)
                if rec and rec.cve_id not in seen:
                    seen.add(rec.cve_id)
                    records.append(rec)
                    if len(records) >= max_results:
                        break
            start_index += len(vulns)
            if not vulns or start_index >= total_results:
                break

    return records
