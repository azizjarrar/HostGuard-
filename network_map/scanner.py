"""Cross-platform network map scanner & 15-minute scheduler."""

from __future__ import annotations

import argparse
import platform
import threading
import time
from pathlib import Path

from network_map.linux import fetch_network_map_linux
from network_map.models import NetworkMapSnapshot
from network_map.reporter import DEFAULT_NETWORK_MAP_JSON_PATH, report_network_map
from network_map.windows import fetch_network_map_windows

DEFAULT_SCAN_INTERVAL_MINUTES = 15.0


def get_network_map_snapshot(os_name: str | None = None) -> NetworkMapSnapshot:
    """Collect network interfaces, routes, and visible peer devices on Linux or Windows."""
    current_os = (os_name or platform.system()).lower()
    if current_os == "linux":
        return fetch_network_map_linux()
    if current_os == "windows":
        return fetch_network_map_windows()
    return NetworkMapSnapshot(
        os=current_os,
        hostname="",
        primary_ip=None,
        primary_interface=None,
        default_gateway=None,
        warnings=[f"Unsupported OS for network discovery: {current_os}"],
    )


def write_network_map_snapshot(
    output_path: Path | str = DEFAULT_NETWORK_MAP_JSON_PATH,
    os_name: str | None = None,
) -> dict:
    """Discover network topology and delegate atomic JSON writing to reporter.py."""
    snapshot = get_network_map_snapshot(os_name=os_name)
    return report_network_map(snapshot, output_path=output_path)


def run_network_map_scanner(
    output_path: Path | str = DEFAULT_NETWORK_MAP_JSON_PATH,
    interval_minutes: float = DEFAULT_SCAN_INTERVAL_MINUTES,
    max_runs: int | None = None,
) -> None:
    """Standalone loop refreshing data/network_map.json every N minutes (default 15)."""
    if interval_minutes <= 0:
        raise ValueError("interval_minutes must be greater than 0")

    interval_seconds = interval_minutes * 60.0
    runs = 0
    print(
        f"[NETWORK-MAP] Starting standalone network discovery -> {output_path} "
        f"(every {interval_minutes:g} min; Ctrl+C to stop)"
    )
    try:
        while max_runs is None or runs < max_runs:
            payload = write_network_map_snapshot(output_path=output_path)
            print(
                f"[NETWORK-MAP] Snapshot updated ({payload['generated_at']}): "
                f"{payload['total_interfaces']} interface(s), "
                f"{payload['total_unicast_peers']} peer(s) "
                f"({payload['total_devices']} total entries) -> {output_path}"
            )
            runs += 1
            if max_runs is None or runs < max_runs:
                time.sleep(interval_seconds)
    except KeyboardInterrupt:
        print("\n[NETWORK-MAP] Scanner stopped cleanly.")


class NetworkMapScheduler:
    """Background daemon thread refreshing data/network_map.json every 15 minutes."""

    def __init__(
        self,
        output_path: Path | str = DEFAULT_NETWORK_MAP_JSON_PATH,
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
                payload = write_network_map_snapshot(output_path=self.output_path)
                print(
                    f"[NETWORK-MAP] Snapshot refreshed: {payload['total_unicast_peers']} peer(s), "
                    f"{payload['total_interfaces']} interface(s) -> {self.output_path}"
                )
            except Exception as exc:  # noqa: BLE001
                print(f"[NETWORK-MAP] Warning: scan failed: {exc}")
            self._stop_event.wait(self.interval_seconds)

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(
            target=self._loop,
            name="hostguard-network-map",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()


def main() -> None:
    parser = argparse.ArgumentParser(description="HostGuard standalone cross-platform network map scanner")
    parser.add_argument(
        "--output",
        default=str(DEFAULT_NETWORK_MAP_JSON_PATH),
        help=f"Output JSON file path (default: {DEFAULT_NETWORK_MAP_JSON_PATH})",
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
    run_network_map_scanner(
        output_path=args.output,
        interval_minutes=args.interval_minutes,
        max_runs=1 if args.once else None,
    )


if __name__ == "__main__":
    main()
