"""Public exports for deterministic CVE-to-service matching."""

from match_cve_with_services.matcher import match_services_against_cves
from match_cve_with_services.models import CveServiceMatch
from match_cve_with_services.reporter import (
    DEFAULT_SERVICE_MATCH_OUTPUT_PATH,
    report_cve_service_matches,
)
from match_cve_with_services.runner import (
    DEFAULT_MATCH_INTERVAL_HOURS,
    CveServiceMatchScheduler,
    load_services_json,
    run_cve_service_matcher,
    write_service_match_report,
)

__all__ = [
    "CveServiceMatch",
    "CveServiceMatchScheduler",
    "DEFAULT_MATCH_INTERVAL_HOURS",
    "DEFAULT_SERVICE_MATCH_OUTPUT_PATH",
    "load_services_json",
    "match_services_against_cves",
    "report_cve_service_matches",
    "run_cve_service_matcher",
    "write_service_match_report",
]
