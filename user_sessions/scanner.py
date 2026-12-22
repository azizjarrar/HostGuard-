"""Cross-platform active user-sessions & privileged-users scanner & 10-minute scheduler."""

from __future__ import annotations

import argparse
import platform
import threading
import time
from pathlib import Path

from user_sessions.linux import fetch_user_sessions_linux
from user_sessions.models import UserSessionsSnapshot
from user_sessions.reporter import DEFAULT_SESSIONS_JSON_PATH, report_user_sessions
from user_sessions.windows import fetch_user_sessions_windows

DEFAULT_SCAN_INTERVAL_MINUTES = 10.0


def get_user_sessions(os_name: str | None = None) -> UserSessionsSnapshot:
    """Capture currently logged-in sessions and privileged local accounts on Linux or Windows."""
    current_os = (os_name or platform.system()).lower()

    if current_os == "linux":
        return fetch_user_sessions_linux()
    if current_os == "windows":
        return fetch_user_sessions_windows()

    return UserSessionsSnapshot(os=current_os, active_sessions=[], privileged_users=[])


def write_user_sessions_snapshot(
    output_path: Path | str = DEFAULT_SESSIONS_JSON_PATH,
    os_name: str | None = None,
) -> dict:
    """Collect active user sessions and delegate atomic JSON output to user_sessions.reporter."""
    snapshot = get_user_sessions(os_name=os_name)
    return report_user_sessions(snapshot=snapshot, output_path=output_path)


def run_user_sessions_scanner(
    output_path: Path | str = DEFAULT_SESSIONS_JSON_PATH,
    interval_minutes: float = DEFAULT_SCAN_INTERVAL_MINUTES,
    max_runs: int | None = None,
) -> None:
    """Standalone loop that refreshes data/user_sessions.json every N minutes (default 10)."""
    if interval_minutes <= 0:
        raise ValueError("interval_minutes must be greater than 0")

    interval_seconds = interval_minutes * 60.0
    runs = 0
    print(
        f"[USER SESSIONS] Starting standalone scanner -> {output_path} "
        f"(every {interval_minutes:g} min; Ctrl+C to stop)"
    )

    try:
        while max_runs is None or runs < max_runs:
            snapshot = write_user_sessions_snapshot(output_path=output_path)
            print(
                f"[USER SESSIONS] Snapshot updated ({snapshot['generated_at']}): "
                f"{snapshot['total_active_sessions']} active session(s), "
                f"{snapshot['total_privileged_or_local_users']} local/privileged account(s) "
                f"-> {output_path}"
            )
            runs += 1
            if max_runs is None or runs < max_runs:
                time.sleep(interval_seconds)
    except KeyboardInterrupt:
        print("\n[USER SESSIONS] Scanner stopped cleanly.")


class UserSessionsScheduler:
    """Optional background daemon thread to refresh data/user_sessions.json every 10 minutes."""

    def __init__(
        self,
        output_path: Path | str = DEFAULT_SESSIONS_JSON_PATH,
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
                snapshot = write_user_sessions_snapshot(output_path=self.output_path)
                print(
                    f"[USER SESSIONS] Snapshot refreshed: {snapshot['total_active_sessions']} "
                    f"active session(s) -> {self.output_path}"
                )
            except Exception as exc:  # noqa: BLE001
                print(f"[USER SESSIONS] Warning: scan failed: {exc}")
            self._stop_event.wait(self.interval_seconds)

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(
            target=self._loop,
            name="hostguard-user-sessions-scanner",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="HostGuard standalone active user-sessions & privileged-accounts scanner"
    )
    parser.add_argument(
        "--output",
        default=str(DEFAULT_SESSIONS_JSON_PATH),
        help=f"Output JSON file path (default: {DEFAULT_SESSIONS_JSON_PATH})",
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

    run_user_sessions_scanner(
        output_path=args.output,
        interval_minutes=args.interval_minutes,
        max_runs=1 if args.once else None,
    )


if __name__ == "__main__":
    main()
