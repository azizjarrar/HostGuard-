"""Public exports for deterministic CVE-to-software matching."""

from match_cve_with_software.matcher import match_software_against_cves
from match_cve_with_software.models import CveSoftwareMatch
from match_cve_with_software.reporter import DEFAULT_MATCH_OUTPUT_PATH, report_cve_matches
from match_cve_with_software.runner import (
    DEFAULT_MATCH_INTERVAL_HOURS,
    CveMatchScheduler,
    load_running_software_json,
    run_cve_matcher,
    write_match_report,
)
from match_cve_with_software.versioning import check_cpe_range, check_description_version, parse_version

__all__ = [
    "CveMatchScheduler",
    "CveSoftwareMatch",
    "DEFAULT_MATCH_INTERVAL_HOURS",
    "DEFAULT_MATCH_OUTPUT_PATH",
    "check_cpe_range",
    "check_description_version",
    "load_running_software_json",
    "match_software_against_cves",
    "parse_version",
    "report_cve_matches",
    "run_cve_matcher",
    "write_match_report",
]
