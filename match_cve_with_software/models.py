"""Data models for deterministic CVE-to-software matching."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CveSoftwareMatch:
    """A deterministic match between a locally running application and a stored CVE."""

    software_name: str
    software_executable: str
    software_version: str
    software_vendor: str
    software_path: str
    cve_id: str
    cve_sources: str
    cve_vendor: str
    cve_product: str
    severity: str
    cvss_score: float | None
    epss_score: float | None
    in_cisa_kev: bool
    known_ransomware: bool
    match_confidence: str        # "HIGH" (version verified) | "MEDIUM" (product matched, no version bound)
    version_verified: bool
    match_reason: str
    affected_range: str          # e.g. "< 131.0.6778.85" or "unspecified_in_feed"
    required_action: str
    description: str
