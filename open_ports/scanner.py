"""Cross-platform open-ports scanner & 30-minute scheduler."""

from __future__ import annotations

import argparse
import platform
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from open_ports.linux import fetch_open_ports_linux
from open_ports.models import OpenPort
from open_ports.reporter import DEFAULT_OPEN_PORTS_JSON_PATH, report_open_ports
from open_ports.windows import fetch_open_ports_windows

DEFAULT_SCAN_INTERVAL_MINUTES = 30.0


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def get_open_ports(os_name: str | None = None) -> list[OpenPort]:
    """Return a sorted, deduplicated list of currently listening TCP/UDP ports on Linux or Windows."""
    current_os = (os_name or platform.system()).lower()
    now_iso = _utc_now_iso()

    if current_os == "linux":
        ports = fetch_open_ports_linux(now_iso)
    elif current_os == "windows":
        ports = fetch_open_ports_windows(now_iso)
    else:
        ports = []

    # Deduplicate identical endpoints (protocol, address, port, pid)
    unique: dict[tuple[str, str, int, int | None], OpenPort] = {}
    for item in ports:
        key = (item.protocol, item.address, item.port, item.pid)
        if key not in unique:
            unique[key] = item

    return sorted(
        unique.values(),
        key=lambda p: (p.port, p.protocol, p.address, p.pid if p.pid is not None else -1),
    )


def write_open_ports_snapshot(
    output_path: Path | str = DEFAULT_OPEN_PORTS_JSON_PATH,
    os_name: str | None = None,
) -> dict:
    """Collect currently open ports and pass them to open_ports.reporter for JSON output."""
    current_os = (os_name or platform.system()).lower()
    ports = get_open_ports(current_os)
    return report_open_ports(ports=ports, os_name=current_os, output_path=output_path)


def run_open_ports_scanner(
    output_path: Path | str = DEFAULT_OPEN_PORTS_JSON_PATH,
    interval_minutes: float = DEFAULT_SCAN_INTERVAL_MINUTES,
    max_runs: int | None = None,
) -> None:
    """Standalone loop that refreshes data/open_ports.json every N minutes (default 30)."""
    if interval_minutes <= 0:
        raise ValueError("interval_minutes must be greater than 0")

    interval_seconds = interval_minutes * 60.0
    runs = 0
    print(
        f"[OPEN PORTS] Starting standalone scanner -> {output_path} "
        f"(every {interval_minutes:g} min; Ctrl+C to stop)"
    )

    try:
        while max_runs is None or runs < max_runs:
            snapshot = write_open_ports_snapshot(output_path=output_path)
            tcp_count = sum(1 for item in snapshot["open_ports"] if item["protocol"] == "tcp")
            udp_count = sum(1 for item in snapshot["open_ports"] if item["protocol"] == "udp")
            print(
                f"[OPEN PORTS] Snapshot updated ({snapshot['generated_at']}): "
                f"{snapshot['total_open_ports']} listening endpoints "
                f"({tcp_count} TCP, {udp_count} UDP) -> {output_path}"
            )
            runs += 1
            if max_runs is None or runs < max_runs:
                time.sleep(interval_seconds)
    except KeyboardInterrupt:
        print("\n[OPEN PORTS] Scanner stopped cleanly.")


class OpenPortsScannerScheduler:
    """Optional background daemon thread to refresh data/open_ports.json every 30 minutes."""

    def __init__(
        self,
        output_path: Path | str = DEFAULT_OPEN_PORTS_JSON_PATH,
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
                snapshot = write_open_ports_snapshot(output_path=self.output_path)
                print(
                    f"[OPEN PORTS] Snapshot refreshed: {snapshot['total_open_ports']} listening "
                    f"endpoints -> {self.output_path}"
                )
            except Exception as exc:  # noqa: BLE001
                print(f"[OPEN PORTS] Warning: scan failed: {exc}")
            self._stop_event.wait(self.interval_seconds)

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(
            target=self._loop,
            name="hostguard-open-ports-scanner",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="HostGuard standalone open listening ports scanner"
    )
    parser.add_argument(
        "--output",
        default=str(DEFAULT_OPEN_PORTS_JSON_PATH),
        help=f"Output JSON file path (default: {DEFAULT_OPEN_PORTS_JSON_PATH})",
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

    run_open_ports_scanner(
        output_path=args.output,
        interval_minutes=args.interval_minutes,
        max_runs=1 if args.once else None,
    )


if __name__ == "__main__":
    main()
