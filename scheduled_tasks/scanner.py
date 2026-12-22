"""Cross-platform scheduled-tasks & persistence scanner & 30-minute scheduler."""

from __future__ import annotations

import argparse
import platform
import threading
import time
from pathlib import Path

from scheduled_tasks.linux import fetch_scheduled_tasks_linux
from scheduled_tasks.models import ScheduledTask
from scheduled_tasks.reporter import DEFAULT_TASKS_JSON_PATH, report_scheduled_tasks
from scheduled_tasks.windows import fetch_scheduled_tasks_windows

DEFAULT_SCAN_INTERVAL_MINUTES = 30.0


def get_scheduled_tasks(os_name: str | None = None) -> list[ScheduledTask]:
    """Return a sorted list of scheduled tasks & startup persistence entries on Linux or Windows."""
    current_os = (os_name or platform.system()).lower()

    if current_os == "linux":
        tasks = fetch_scheduled_tasks_linux()
    elif current_os == "windows":
        tasks = fetch_scheduled_tasks_windows()
    else:
        tasks = []

    return sorted(tasks, key=lambda t: (t.source, (t.path or "").lower(), t.name.lower()))


def write_scheduled_tasks_snapshot(
    output_path: Path | str = DEFAULT_TASKS_JSON_PATH,
    os_name: str | None = None,
) -> dict:
    """Collect current scheduled tasks and delegate atomic JSON output to scheduled_tasks.reporter."""
    current_os = (os_name or platform.system()).lower()
    tasks = get_scheduled_tasks(current_os)
    return report_scheduled_tasks(tasks=tasks, os_name=current_os, output_path=output_path)


def run_scheduled_tasks_scanner(
    output_path: Path | str = DEFAULT_TASKS_JSON_PATH,
    interval_minutes: float = DEFAULT_SCAN_INTERVAL_MINUTES,
    max_runs: int | None = None,
) -> None:
    """Standalone loop that refreshes data/scheduled_tasks.json every N minutes (default 30)."""
    if interval_minutes <= 0:
        raise ValueError("interval_minutes must be greater than 0")

    interval_seconds = interval_minutes * 60.0
    runs = 0
    print(
        f"[SCHEDULED TASKS] Starting standalone scanner -> {output_path} "
        f"(every {interval_minutes:g} min; Ctrl+C to stop)"
    )

    try:
        while max_runs is None or runs < max_runs:
            snapshot = write_scheduled_tasks_snapshot(output_path=output_path)
            print(
                f"[SCHEDULED TASKS] Snapshot updated ({snapshot['generated_at']}): "
                f"{snapshot['total_tasks']} entries ({snapshot['active_or_enabled_tasks']} active/enabled) "
                f"-> {output_path}"
            )
            runs += 1
            if max_runs is None or runs < max_runs:
                time.sleep(interval_seconds)
    except KeyboardInterrupt:
        print("\n[SCHEDULED TASKS] Scanner stopped cleanly.")


class ScheduledTasksScheduler:
    """Optional background daemon thread to refresh data/scheduled_tasks.json every 30 minutes."""

    def __init__(
        self,
        output_path: Path | str = DEFAULT_TASKS_JSON_PATH,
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
                snapshot = write_scheduled_tasks_snapshot(output_path=self.output_path)
                print(
                    f"[SCHEDULED TASKS] Snapshot refreshed: {snapshot['total_tasks']} entries "
                    f"-> {self.output_path}"
                )
            except Exception as exc:  # noqa: BLE001
                print(f"[SCHEDULED TASKS] Warning: scan failed: {exc}")
            self._stop_event.wait(self.interval_seconds)

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(
            target=self._loop,
            name="hostguard-scheduled-tasks-scanner",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="HostGuard standalone scheduled tasks & startup persistence scanner"
    )
    parser.add_argument(
        "--output",
        default=str(DEFAULT_TASKS_JSON_PATH),
        help=f"Output JSON file path (default: {DEFAULT_TASKS_JSON_PATH})",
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

    run_scheduled_tasks_scanner(
        output_path=args.output,
        interval_minutes=args.interval_minutes,
        max_runs=1 if args.once else None,
    )


if __name__ == "__main__":
    main()
