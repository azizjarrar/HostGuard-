"""Runner & 2-hour scheduler: correlates services.json + SQLite CVEs via reporter.py."""

from __future__ import annotations

import argparse
import json
import threading
import time
from pathlib import Path

from intel.database import DEFAULT_DB_PATH, IntelDatabase
from match_cve_with_services.matcher import match_services_against_cves
from match_cve_with_services.reporter import (
    DEFAULT_SERVICE_MATCH_OUTPUT_PATH,
    report_cve_service_matches,
)
from services.reporter import DEFAULT_SERVICES_JSON_PATH

DEFAULT_MATCH_INTERVAL_HOURS = 2.0


def load_services_json(services_json_path: Path | str = DEFAULT_SERVICES_JSON_PATH) -> list[dict]:
    """Read the latest installed services list from data/services.json."""
    path = Path(services_json_path)
    if not path.is_file():
        return []
    payload = json.loads(path.read_text(encoding="utf-8"))
    items = payload.get("services", [])
    return items if isinstance(items, list) else []


def write_service_match_report(
    services_json_path: Path | str = DEFAULT_SERVICES_JSON_PATH,
    cve_db_path: Path | str = DEFAULT_DB_PATH,
    output_path: Path | str = DEFAULT_SERVICE_MATCH_OUTPUT_PATH,
) -> dict:
    """Correlate services.json against SQLite CVEs and delegate JSON writing to reporter.py."""
    services_list = load_services_json(services_json_path)
    db = IntelDatabase(cve_db_path)
    cves = db.get_all_cves()

    matches = match_services_against_cves(services_list, cves)
    return report_cve_service_matches(
        matches=matches,
        services_source=services_json_path,
        cve_db_path=cve_db_path,
        total_services_checked=len(services_list),
        total_cves_checked=len(cves),
        output_path=output_path,
    )


def run_cve_service_matcher(
    services_json_path: Path | str = DEFAULT_SERVICES_JSON_PATH,
    cve_db_path: Path | str = DEFAULT_DB_PATH,
    output_path: Path | str = DEFAULT_SERVICE_MATCH_OUTPUT_PATH,
    interval_hours: float = DEFAULT_MATCH_INTERVAL_HOURS,
    max_runs: int | None = None,
) -> None:
    """Run CVE-to-service matching every N hours (default: 2 hours)."""
    if interval_hours <= 0:
        raise ValueError("interval_hours must be greater than 0")

    interval_seconds = interval_hours * 3600.0
    runs = 0
    print(
        f"[CVE-SERVICE-MATCH] Starting standalone matcher -> {output_path} "
        f"(every {interval_hours:g}h; Ctrl+C to stop)"
    )

    try:
        while max_runs is None or runs < max_runs:
            report = write_service_match_report(
                services_json_path=services_json_path,
                cve_db_path=cve_db_path,
                output_path=output_path,
            )
            print(
                f"[CVE-SERVICE-MATCH] Report updated ({report['generated_at']}): "
                f"checked {report['total_services_checked']} services vs {report['total_cves_checked']} CVEs -> "
                f"{report['total_matches']} match(es) "
                f"(HIGH={report['high_confidence_matches']}, MEDIUM={report['medium_confidence_matches']}) "
                f"-> {output_path}"
            )
            runs += 1
            if max_runs is None or runs < max_runs:
                time.sleep(interval_seconds)
    except KeyboardInterrupt:
        print("\n[CVE-SERVICE-MATCH] Matcher stopped cleanly.")


class CveServiceMatchScheduler:
    """Optional background daemon thread to refresh data/cve_service_match.json every 2 hours."""

    def __init__(
        self,
        services_json_path: Path | str = DEFAULT_SERVICES_JSON_PATH,
        cve_db_path: Path | str = DEFAULT_DB_PATH,
        output_path: Path | str = DEFAULT_SERVICE_MATCH_OUTPUT_PATH,
        interval_hours: float = DEFAULT_MATCH_INTERVAL_HOURS,
    ) -> None:
        if interval_hours <= 0:
            raise ValueError("interval_hours must be greater than 0")
        self.services_json_path = Path(services_json_path)
        self.cve_db_path = Path(cve_db_path)
        self.output_path = Path(output_path)
        self.interval_seconds = interval_hours * 3600.0
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                report = write_service_match_report(
                    services_json_path=self.services_json_path,
                    cve_db_path=self.cve_db_path,
                    output_path=self.output_path,
                )
                print(
                    f"[CVE-SERVICE-MATCH] Refreshed: {report['total_matches']} match(es) "
                    f"-> {self.output_path}"
                )
            except Exception as exc:  # noqa: BLE001
                print(f"[CVE-SERVICE-MATCH] Warning: matching failed: {exc}")
            self._stop_event.wait(self.interval_seconds)

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(
            target=self._loop,
            name="hostguard-cve-service-matcher",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="HostGuard standalone CVE-to-services deterministic matcher"
    )
    parser.add_argument(
        "--services-file",
        default=str(DEFAULT_SERVICES_JSON_PATH),
        help=f"Input services JSON path (default: {DEFAULT_SERVICES_JSON_PATH})",
    )
    parser.add_argument(
        "--cve-db",
        default=str(DEFAULT_DB_PATH),
        help=f"Input local CVE SQLite DB path (default: {DEFAULT_DB_PATH})",
    )
    parser.add_argument(
        "--output",
        default=str(DEFAULT_SERVICE_MATCH_OUTPUT_PATH),
        help=f"Output match report JSON path (default: {DEFAULT_SERVICE_MATCH_OUTPUT_PATH})",
    )
    parser.add_argument(
        "--interval-hours",
        type=float,
        default=DEFAULT_MATCH_INTERVAL_HOURS,
        help=f"Refresh interval in hours (default: {DEFAULT_MATCH_INTERVAL_HOURS:g})",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run matching once and exit immediately",
    )
    args = parser.parse_args()

    run_cve_service_matcher(
        services_json_path=args.services_file,
        cve_db_path=args.cve_db,
        output_path=args.output,
        interval_hours=args.interval_hours,
        max_runs=1 if args.once else None,
    )


if __name__ == "__main__":
    main()
