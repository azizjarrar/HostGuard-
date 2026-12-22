"""Cross-platform system-resources scanner & 5-minute scheduler."""

from __future__ import annotations

import argparse
import os
import platform
import threading
import time
from pathlib import Path

from system_resources.linux import fetch_system_resources_linux
from system_resources.models import SystemResourcesSnapshot
from system_resources.reporter import DEFAULT_RESOURCES_JSON_PATH, report_system_resources
from system_resources.windows import fetch_system_resources_windows

DEFAULT_SCAN_INTERVAL_MINUTES = 5.0


def get_system_resources(os_name: str | None = None) -> SystemResourcesSnapshot:
    """Capture live CPU, memory, disk usage, top processes, and anomaly flags."""
    current_os = (os_name or platform.system()).lower()

    if current_os == "linux":
        return fetch_system_resources_linux()
    if current_os == "windows":
        return fetch_system_resources_windows()

    return SystemResourcesSnapshot(
        os=current_os,
        cpu_percent=None,
        cpu_cores=os.cpu_count(),
        load_avg_1m=None,
        load_avg_5m=None,
        load_avg_15m=None,
        memory_total_mb=None,
        memory_used_mb=None,
        memory_free_mb=None,
        memory_percent=None,
        uptime_seconds=None,
        disks=[],
        top_cpu_processes=[],
        top_memory_processes=[],
        anomalies=[],
    )


def write_system_resources_snapshot(
    output_path: Path | str = DEFAULT_RESOURCES_JSON_PATH,
    os_name: str | None = None,
) -> dict:
    """Collect current system resources and delegate atomic JSON output to reporter.py."""
    snapshot = get_system_resources(os_name=os_name)
    return report_system_resources(snapshot=snapshot, output_path=output_path)


def run_system_resources_scanner(
    output_path: Path | str = DEFAULT_RESOURCES_JSON_PATH,
    interval_minutes: float = DEFAULT_SCAN_INTERVAL_MINUTES,
    max_runs: int | None = None,
) -> None:
    """Standalone loop that refreshes data/system_resources.json every N minutes (default 5)."""
    if interval_minutes <= 0:
        raise ValueError("interval_minutes must be greater than 0")

    interval_seconds = interval_minutes * 60.0
    runs = 0
    print(
        f"[RESOURCES] Starting standalone monitor -> {output_path} "
        f"(every {interval_minutes:g} min; Ctrl+C to stop)"
    )

    try:
        while max_runs is None or runs < max_runs:
            report = write_system_resources_snapshot(output_path=output_path)
            anomalies = report["anomalies"]
            anomaly_str = f" | ANOMALIES: {', '.join(anomalies)}" if anomalies else " | healthy"
            print(
                f"[RESOURCES] Snapshot updated ({report['generated_at']}): "
                f"CPU={report['cpu_percent']}%, RAM={report['memory_percent']}%, "
                f"Disks={len(report['disks'])}{anomaly_str} -> {output_path}"
            )
            runs += 1
            if max_runs is None or runs < max_runs:
                time.sleep(interval_seconds)
    except KeyboardInterrupt:
        print("\n[RESOURCES] Monitor stopped cleanly.")


class SystemResourcesScheduler:
    """Optional background daemon thread to refresh data/system_resources.json every 5 minutes."""

    def __init__(
        self,
        output_path: Path | str = DEFAULT_RESOURCES_JSON_PATH,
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
                report = write_system_resources_snapshot(output_path=self.output_path)
                print(
                    f"[RESOURCES] Snapshot refreshed: CPU={report['cpu_percent']}%, "
                    f"RAM={report['memory_percent']}% -> {self.output_path}"
                )
            except Exception as exc:  # noqa: BLE001
                print(f"[RESOURCES] Warning: scan failed: {exc}")
            self._stop_event.wait(self.interval_seconds)

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(
            target=self._loop,
            name="hostguard-system-resources",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="HostGuard standalone system resources & disk monitor"
    )
    parser.add_argument(
        "--output",
        default=str(DEFAULT_RESOURCES_JSON_PATH),
        help=f"Output JSON file path (default: {DEFAULT_RESOURCES_JSON_PATH})",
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
        help="Capture one fresh snapshot and exit immediately",
    )
    args = parser.parse_args()

    run_system_resources_scanner(
        output_path=args.output,
        interval_minutes=args.interval_minutes,
        max_runs=1 if args.once else None,
    )


if __name__ == "__main__":
    main()
