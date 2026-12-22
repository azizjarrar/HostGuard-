"""Hourly runner & scheduler: gathers data/ telemetry and delegates writing to reporter.py."""

from __future__ import annotations

import argparse
import threading
import time
from pathlib import Path
from typing import Any

from gathering_information.gatherer import DEFAULT_DATA_DIR, gather_information
from gathering_information.reporter import (
    DEFAULT_GATHERED_OUTPUT_PATH,
    report_gathered_information,
)

DEFAULT_GATHER_INTERVAL_HOURS = 1.0


def write_gathered_information(
    data_dir: Path | str = DEFAULT_DATA_DIR,
    output_path: Path | str = DEFAULT_GATHERED_OUTPUT_PATH,
) -> dict[str, Any]:
    """Gather all telemetry from data/ and delegate atomic JSON writing to reporter.py."""
    gathered = gather_information(data_dir=data_dir)
    return report_gathered_information(gathered=gathered, output_path=output_path)


def run_gathering_information(
    data_dir: Path | str = DEFAULT_DATA_DIR,
    output_path: Path | str = DEFAULT_GATHERED_OUTPUT_PATH,
    interval_hours: float = DEFAULT_GATHER_INTERVAL_HOURS,
    max_runs: int | None = None,
) -> None:
    """Standalone loop that refreshes data/gathering_information.json every N hours (default 1h)."""
    if interval_hours <= 0:
        raise ValueError("interval_hours must be greater than 0")

    interval_seconds = interval_hours * 3600.0
    runs = 0
    print(
        f"[GATHER] Starting standalone telemetry gatherer -> {output_path} "
        f"(every {interval_hours:g}h; Ctrl+C to stop)"
    )

    try:
        while max_runs is None or runs < max_runs:
            snapshot = write_gathered_information(data_dir=data_dir, output_path=output_path)
            print(
                f"[GATHER] Snapshot updated ({snapshot['generated_at']}): "
                f"{len(snapshot['sources_loaded'])} source(s) gathered -> {output_path}"
            )
            runs += 1
            if max_runs is None or runs < max_runs:
                time.sleep(interval_seconds)
    except KeyboardInterrupt:
        print("\n[GATHER] Gatherer stopped cleanly.")


class GatheringInformationScheduler:
    """Optional background daemon thread to refresh data/gathering_information.json every hour."""

    def __init__(
        self,
        data_dir: Path | str = DEFAULT_DATA_DIR,
        output_path: Path | str = DEFAULT_GATHERED_OUTPUT_PATH,
        interval_hours: float = DEFAULT_GATHER_INTERVAL_HOURS,
    ) -> None:
        if interval_hours <= 0:
            raise ValueError("interval_hours must be greater than 0")
        self.data_dir = Path(data_dir)
        self.output_path = Path(output_path)
        self.interval_seconds = interval_hours * 3600.0
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                snapshot = write_gathered_information(
                    data_dir=self.data_dir,
                    output_path=self.output_path,
                )
                print(
                    f"[GATHER] Refreshed: {len(snapshot['sources_loaded'])} source(s) "
                    f"-> {self.output_path}"
                )
            except Exception as exc:  # noqa: BLE001
                print(f"[GATHER] Warning: gathering failed: {exc}")
            self._stop_event.wait(self.interval_seconds)

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(
            target=self._loop,
            name="hostguard-gathering-information",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="HostGuard standalone hourly telemetry gatherer -> data/gathering_information.json"
    )
    parser.add_argument(
        "--data-dir",
        default=str(DEFAULT_DATA_DIR),
        help=f"Input directory with HostGuard telemetry files (default: {DEFAULT_DATA_DIR})",
    )
    parser.add_argument(
        "--output",
        default=str(DEFAULT_GATHERED_OUTPUT_PATH),
        help=f"Output JSON file path (default: {DEFAULT_GATHERED_OUTPUT_PATH})",
    )
    parser.add_argument(
        "--interval-hours",
        type=float,
        default=DEFAULT_GATHER_INTERVAL_HOURS,
        help=f"Refresh interval in hours (default: {DEFAULT_GATHER_INTERVAL_HOURS:g})",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Write one fresh snapshot and exit immediately",
    )
    args = parser.parse_args()

    run_gathering_information(
        data_dir=args.data_dir,
        output_path=args.output,
        interval_hours=args.interval_hours,
        max_runs=1 if args.once else None,
    )


if __name__ == "__main__":
    main()
