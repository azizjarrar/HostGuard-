"""Cross-platform firewall scanner & 30-minute scheduler."""

from __future__ import annotations

import argparse
import platform
import threading
import time
from pathlib import Path

from firewall.linux import fetch_firewall_linux
from firewall.models import FirewallSnapshot
from firewall.reporter import DEFAULT_FIREWALL_JSON_PATH, report_firewall
from firewall.windows import fetch_firewall_windows

DEFAULT_SCAN_INTERVAL_MINUTES = 30.0


def get_firewall_snapshot(os_name: str | None = None) -> FirewallSnapshot:
    """Collect normalized firewall profiles and inbound rules on Linux or Windows."""
    current_os = (os_name or platform.system()).lower()
    if current_os == "linux":
        return fetch_firewall_linux()
    if current_os == "windows":
        return fetch_firewall_windows()
    return FirewallSnapshot(
        os=current_os,
        backend="unsupported",
        any_enabled=False,
        warnings=[f"Unsupported OS for firewall inspection: {current_os}"],
    )


def write_firewall_snapshot(
    output_path: Path | str = DEFAULT_FIREWALL_JSON_PATH,
    os_name: str | None = None,
) -> dict:
    """Collect current firewall state and delegate atomic JSON writing to reporter.py."""
    snapshot = get_firewall_snapshot(os_name=os_name)
    return report_firewall(snapshot, output_path=output_path)


def run_firewall_scanner(
    output_path: Path | str = DEFAULT_FIREWALL_JSON_PATH,
    interval_minutes: float = DEFAULT_SCAN_INTERVAL_MINUTES,
    max_runs: int | None = None,
) -> None:
    """Standalone loop refreshing data/firewall.json every N minutes (default 30)."""
    if interval_minutes <= 0:
        raise ValueError("interval_minutes must be greater than 0")

    interval_seconds = interval_minutes * 60.0
    runs = 0
    print(
        f"[FIREWALL] Starting standalone firewall scanner -> {output_path} "
        f"(every {interval_minutes:g} min; Ctrl+C to stop)"
    )
    try:
        while max_runs is None or runs < max_runs:
            payload = write_firewall_snapshot(output_path=output_path)
            print(
                f"[FIREWALL] Snapshot updated ({payload['generated_at']}): "
                f"enabled={payload['any_enabled']}, {payload['total_profiles']} profile(s), "
                f"{payload['total_inbound_rules']} inbound rule(s) -> {output_path}"
            )
            runs += 1
            if max_runs is None or runs < max_runs:
                time.sleep(interval_seconds)
    except KeyboardInterrupt:
        print("\n[FIREWALL] Scanner stopped cleanly.")


class FirewallScheduler:
    """Background daemon thread refreshing data/firewall.json every 30 minutes."""

    def __init__(
        self,
        output_path: Path | str = DEFAULT_FIREWALL_JSON_PATH,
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
                payload = write_firewall_snapshot(output_path=self.output_path)
                print(
                    f"[FIREWALL] Snapshot refreshed: enabled={payload['any_enabled']}, "
                    f"{payload['total_inbound_rules']} inbound rule(s) "
                    f"({payload['total_inbound_allow_rules']} allow) -> {self.output_path}"
                )
            except Exception as exc:  # noqa: BLE001
                print(f"[FIREWALL] Warning: scan failed: {exc}")
            self._stop_event.wait(self.interval_seconds)

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(
            target=self._loop,
            name="hostguard-firewall",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()


def main() -> None:
    parser = argparse.ArgumentParser(description="HostGuard standalone cross-platform firewall scanner")
    parser.add_argument(
        "--output",
        default=str(DEFAULT_FIREWALL_JSON_PATH),
        help=f"Output JSON file path (default: {DEFAULT_FIREWALL_JSON_PATH})",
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
    run_firewall_scanner(
        output_path=args.output,
        interval_minutes=args.interval_minutes,
        max_runs=1 if args.once else None,
    )


if __name__ == "__main__":
    main()
