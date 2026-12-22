"""Data model for deterministic CVE-to-service matches."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CveServiceMatch:
    """Represents a verified or candidate CVE affecting a discovered OS service."""

    service_name: str
    service_display_name: str
    service_status: str
    service_version: str
    service_vendor: str
    service_path: str
    cve_id: str
    cve_sources: str
    cve_vendor: str
    cve_product: str
    severity: str
    cvss_score: float | None
    epss_score: float | None
    in_cisa_kev: bool
    known_ransomware: bool
    match_confidence: str    # "HIGH" (version confirmed vulnerable) | "MEDIUM" (product matched, version unverified)
    version_verified: bool
    match_reason: str
    affected_range: str
    required_action: str
    description: str
