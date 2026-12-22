"""Data models for local CVE threat intelligence."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CveRecord:
    """Normalized CVE entry stored in the local SQLite database."""

    cve_id: str
    source: str                      # "cisa_kev", "nvd", "epss"
    vendor: str = ""
    product: str = ""
    title: str = ""
    description: str = ""
    severity: str = ""               # "CRITICAL", "HIGH", "MEDIUM", "LOW", or ""
    cvss_score: float | None = None
    epss_score: float | None = None
    epss_percentile: float | None = None
    in_cisa_kev: bool = False
    known_ransomware: bool = False
    required_action: str = ""
    cpe_ranges_json: str = "[]"      # JSON list of {vendor, product, version_start_inc, version_start_exc, version_end_inc, version_end_exc, exact_version}
    published_at: str = ""
    updated_at: str = ""
