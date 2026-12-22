"""Cross-platform suspicious-processes scanner & 5-minute scheduler."""

from __future__ import annotations

import argparse
import platform
import threading
import time
from pathlib import Path

from suspicious_processes.filters import filter_suspicious_processes
from suspicious_processes.linux import fetch_processes_linux
from suspicious_processes.models import ProcessInfo, SuspiciousProcess
from suspicious_processes.reporter import (
    DEFAULT_ALL_PROCESSES_JSON_PATH,
    DEFAULT_SUSPICIOUS_PROCESSES_JSON_PATH,
    report_all_processes,
    report_suspicious_processes,
)
from suspicious_processes.windows import fetch_processes_windows

DEFAULT_SCAN_INTERVAL_MINUTES = 5.0


def get_all_processes(os_name: str | None = None) -> list[ProcessInfo]:
    """Return raw running processes with command lines & parent info on Linux or Windows."""
    current_os = (os_name or platform.system()).lower()
    if current_os == "linux":
        return fetch_processes_linux()
    if current_os == "windows":
        return fetch_processes_windows()
    return []


def get_suspicious_processes(os_name: str | None = None) -> tuple[list[SuspiciousProcess], int]:
    """Scan all running processes, filter in pure Python, and return (suspicious, total_scanned)."""
    raw = get_all_processes(os_name=os_name)
    return filter_suspicious_processes(raw), len(raw)


def write_suspicious_processes_snapshot(
    output_path: Path | str = DEFAULT_SUSPICIOUS_PROCESSES_JSON_PATH,
    all_output_path: Path | str | None = DEFAULT_ALL_PROCESSES_JSON_PATH,
    os_name: str | None = None,
) -> dict:
    """Scan all running processes once, save full list + suspicious-only snapshot via reporter.py."""
    current_os = (os_name or platform.system()).lower()
    raw = get_all_processes(os_name=current_os)
    if all_output_path is not None:
        report_all_processes(
            processes=raw,
            os_name=current_os,
            output_path=all_output_path,
        )
    suspicious = filter_suspicious_processes(raw)
    return report_suspicious_processes(
        suspicious=suspicious,
        total_processes_scanned=len(raw),
        os_name=current_os,
        output_path=output_path,
    )


def run_suspicious_processes_scanner(
    output_path: Path | str = DEFAULT_SUSPICIOUS_PROCESSES_JSON_PATH,
    all_output_path: Path | str | None = DEFAULT_ALL_PROCESSES_JSON_PATH,
    interval_minutes: float = DEFAULT_SCAN_INTERVAL_MINUTES,
    max_runs: int | None = None,
) -> None:
    """Standalone loop that refreshes suspicious & all-process snapshots every N minutes (default 5)."""
    if interval_minutes <= 0:
        raise ValueError("interval_minutes must be greater than 0")

    interval_seconds = interval_minutes * 60.0
    runs = 0
    print(
        f"[PROCESSES] Starting standalone process scanner -> {output_path} "
        f"(all -> {all_output_path}; every {interval_minutes:g} min; Ctrl+C to stop)"
    )

    try:
        while max_runs is None or runs < max_runs:
            snapshot = write_suspicious_processes_snapshot(
                output_path=output_path,
                all_output_path=all_output_path,
            )
            print(
                f"[PROCESSES] Snapshot updated ({snapshot['generated_at']}): "
                f"scanned {snapshot['total_processes_scanned']} processes -> "
                f"{snapshot['total_suspicious']} suspicious -> {output_path}"
            )
            runs += 1
            if max_runs is None or runs < max_runs:
                time.sleep(interval_seconds)
    except KeyboardInterrupt:
        print("\n[PROCESSES] Scanner stopped cleanly.")


class SuspiciousProcessesScheduler:
    """Optional background daemon thread to refresh suspicious & all-process snapshots every 5 minutes."""

    def __init__(
        self,
        output_path: Path | str = DEFAULT_SUSPICIOUS_PROCESSES_JSON_PATH,
        all_output_path: Path | str | None = DEFAULT_ALL_PROCESSES_JSON_PATH,
        interval_minutes: float = DEFAULT_SCAN_INTERVAL_MINUTES,
    ) -> None:
        if interval_minutes <= 0:
            raise ValueError("interval_minutes must be greater than 0")
        self.output_path = Path(output_path)
        self.all_output_path = Path(all_output_path) if all_output_path is not None else None
        self.interval_seconds = interval_minutes * 60.0
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                snapshot = write_suspicious_processes_snapshot(
                    output_path=self.output_path,
                    all_output_path=self.all_output_path,
                )
                print(
                    f"[PROCESSES] Snapshot refreshed: {snapshot['total_suspicious']} suspicious "
                    f"(of {snapshot['total_processes_scanned']} scanned) -> {self.output_path}"
                )
            except Exception as exc:  # noqa: BLE001
                print(f"[PROCESSES] Warning: scan failed: {exc}")
            self._stop_event.wait(self.interval_seconds)

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(
            target=self._loop,
            name="hostguard-suspicious-processes",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="HostGuard standalone suspicious running-process scanner"
    )
    parser.add_argument(
        "--output",
        default=str(DEFAULT_SUSPICIOUS_PROCESSES_JSON_PATH),
        help=f"Suspicious-only output JSON file path (default: {DEFAULT_SUSPICIOUS_PROCESSES_JSON_PATH})",
    )
    parser.add_argument(
        "--all-output",
        default=str(DEFAULT_ALL_PROCESSES_JSON_PATH),
        help=f"Full running-processes output JSON file path (default: {DEFAULT_ALL_PROCESSES_JSON_PATH})",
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

    run_suspicious_processes_scanner(
        output_path=args.output,
        all_output_path=args.all_output,
        interval_minutes=args.interval_minutes,
        max_runs=1 if args.once else None,
    )


if __name__ == "__main__":
    main()
