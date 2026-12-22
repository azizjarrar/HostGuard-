"""Cross-platform running-software scanner & 30-minute scheduler."""

from __future__ import annotations

import argparse
import platform
import threading
import time
from pathlib import Path

from software.linux import fetch_running_software_linux
from software.models import RunningSoftware
from software.reporter import DEFAULT_SOFTWARE_JSON_PATH, report_running_software
from software.windows import fetch_running_software_windows

DEFAULT_SCAN_INTERVAL_MINUTES = 30.0


def get_running_software(os_name: str | None = None) -> list[RunningSoftware]:
    """Return a sorted, deduplicated list of currently running software on Linux or Windows."""
    current_os = (os_name or platform.system()).lower()

    if current_os == "linux":
        apps = fetch_running_software_linux()
    elif current_os == "windows":
        apps = fetch_running_software_windows()
    else:
        apps = []

    return sorted(apps, key=lambda a: (a.name.lower(), a.executable.lower(), a.path.lower()))


def write_software_snapshot(
    output_path: Path | str = DEFAULT_SOFTWARE_JSON_PATH,
    os_name: str | None = None,
) -> dict:
    """Collect currently running software and pass it to software.reporter for JSON output."""
    current_os = (os_name or platform.system()).lower()
    apps = get_running_software(current_os)
    return report_running_software(apps=apps, os_name=current_os, output_path=output_path)


def run_software_scanner(
    output_path: Path | str = DEFAULT_SOFTWARE_JSON_PATH,
    interval_minutes: float = DEFAULT_SCAN_INTERVAL_MINUTES,
    max_runs: int | None = None,
) -> None:
    """Standalone loop that refreshes data/running_software.json every N minutes (default 30)."""
    if interval_minutes <= 0:
        raise ValueError("interval_minutes must be greater than 0")

    interval_seconds = interval_minutes * 60.0
    runs = 0
    print(
        f"[SOFTWARE] Starting standalone scanner -> {output_path} "
        f"(every {interval_minutes:g} min; Ctrl+C to stop)"
    )

    try:
        while max_runs is None or runs < max_runs:
            snapshot = write_software_snapshot(output_path=output_path)
            with_ver = sum(1 for item in snapshot["software"] if item["version"])
            print(
                f"[SOFTWARE] Snapshot updated ({snapshot['generated_at']}): "
                f"{snapshot['total_apps']} running apps ({with_ver} with version detected) -> {output_path}"
            )
            runs += 1
            if max_runs is None or runs < max_runs:
                time.sleep(interval_seconds)
    except KeyboardInterrupt:
        print("\n[SOFTWARE] Scanner stopped cleanly.")


class SoftwareScannerScheduler:
    """Optional background daemon thread to refresh data/running_software.json every 30 minutes."""

    def __init__(
        self,
        output_path: Path | str = DEFAULT_SOFTWARE_JSON_PATH,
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
                snapshot = write_software_snapshot(output_path=self.output_path)
                print(
                    f"[SOFTWARE] Snapshot refreshed: {snapshot['total_apps']} running apps "
                    f"-> {self.output_path}"
                )
            except Exception as exc:  # noqa: BLE001
                print(f"[SOFTWARE] Warning: scan failed: {exc}")
            self._stop_event.wait(self.interval_seconds)

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(
            target=self._loop,
            name="hostguard-software-scanner",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="HostGuard standalone running-software inventory scanner"
    )
    parser.add_argument(
        "--output",
        default=str(DEFAULT_SOFTWARE_JSON_PATH),
        help=f"Output JSON file path (default: {DEFAULT_SOFTWARE_JSON_PATH})",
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

    run_software_scanner(
        output_path=args.output,
        interval_minutes=args.interval_minutes,
        max_runs=1 if args.once else None,
    )


if __name__ == "__main__":
    main()
