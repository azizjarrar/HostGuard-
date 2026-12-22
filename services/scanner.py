"""Cross-platform installed-services scanner & 30-minute scheduler."""

from __future__ import annotations

import argparse
import platform
import threading
import time
from pathlib import Path

from services.linux import fetch_services_linux
from services.models import SystemService
from services.reporter import DEFAULT_SERVICES_JSON_PATH, report_services
from services.windows import fetch_services_windows

DEFAULT_SCAN_INTERVAL_MINUTES = 30.0


def get_services(os_name: str | None = None) -> list[SystemService]:
    """Return a sorted list of installed OS services on Linux or Windows."""
    current_os = (os_name or platform.system()).lower()

    if current_os == "linux":
        items = fetch_services_linux()
    elif current_os == "windows":
        items = fetch_services_windows()
    else:
        items = []

    return sorted(items, key=lambda s: (s.status not in ("running", "active"), s.name.lower()))


def write_services_snapshot(
    output_path: Path | str = DEFAULT_SERVICES_JSON_PATH,
    os_name: str | None = None,
) -> dict:
    """Collect current OS services and delegate atomic JSON output to services.reporter."""
    current_os = (os_name or platform.system()).lower()
    items = get_services(current_os)
    return report_services(services=items, os_name=current_os, output_path=output_path)


def run_services_scanner(
    output_path: Path | str = DEFAULT_SERVICES_JSON_PATH,
    interval_minutes: float = DEFAULT_SCAN_INTERVAL_MINUTES,
    max_runs: int | None = None,
) -> None:
    """Standalone loop that refreshes data/services.json every N minutes (default 30)."""
    if interval_minutes <= 0:
        raise ValueError("interval_minutes must be greater than 0")

    interval_seconds = interval_minutes * 60.0
    runs = 0
    print(
        f"[SERVICES] Starting standalone scanner -> {output_path} "
        f"(every {interval_minutes:g} min; Ctrl+C to stop)"
    )

    try:
        while max_runs is None or runs < max_runs:
            snapshot = write_services_snapshot(output_path=output_path)
            print(
                f"[SERVICES] Snapshot updated ({snapshot['generated_at']}): "
                f"{snapshot['total_services']} services ({snapshot['running_services']} running) "
                f"-> {output_path}"
            )
            runs += 1
            if max_runs is None or runs < max_runs:
                time.sleep(interval_seconds)
    except KeyboardInterrupt:
        print("\n[SERVICES] Scanner stopped cleanly.")


class ServicesScannerScheduler:
    """Optional background daemon thread to refresh data/services.json every 30 minutes."""

    def __init__(
        self,
        output_path: Path | str = DEFAULT_SERVICES_JSON_PATH,
        interval_minutes: float = DEFAULT_SCAN_INTERVAL_MINUTES,
    ) -> None:
        if interval_minutes <= 0:
            raise ValueError("interval_minutes must be greater than 0")
        self.output_path = Path(output_path)
        self.interval_seconds = interval_minutes * 60.0
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                snapshot = write_services_snapshot(output_path=self.output_path)
                print(
                    f"[SERVICES] Snapshot refreshed: {snapshot['total_services']} services "
                    f"({snapshot['running_services']} running) -> {self.output_path}"
                )
            except Exception as exc:  # noqa: BLE001
                print(f"[SERVICES] Warning: scan failed: {exc}")
            self._stop_event.wait(self.interval_seconds)

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(
            target=self._loop,
            name="hostguard-services-scanner",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="HostGuard standalone installed OS services scanner"
    )
    parser.add_argument(
        "--output",
        default=str(DEFAULT_SERVICES_JSON_PATH),
        help=f"Output JSON file path (default: {DEFAULT_SERVICES_JSON_PATH})",
    )
    parser.add_argument(
        "--interval-minutes",
        type=float,
        default=DEFAULT_SCAN_INTERVAL_MINUTES,
        help=f"Refresh interval in minutes (default: {DEFAULT_SCAN_INTERVAL_MINUTES:g})",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Write one fresh snapshot and exit immediately",
    )
    args = parser.parse_args()

    run_services_scanner(
        output_path=args.output,
        interval_minutes=args.interval_minutes,
        max_runs=1 if args.once else None,
    )


if __name__ == "__main__":
    main()
