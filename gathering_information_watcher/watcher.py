"""Safe sequential watcher & outbox state machine for data/gathering_information.json.

Eliminates race conditions by running diffing and optional sending under one lock:
  1. Checks file SHA-256 of data/gathering_information.json (instant skip if unchanged).
  2. Computes semantic diff vs data/gathering_information_sent.json (ignores timestamps & CPU jitter).
  3. Merges genuine changes into data/gathering_information_new.json (never drops unsent logs).
  4. When a sender callback is supplied (future AI conversation), delivers the pending batch and
     ONLY commits to sent + empties new if the sender succeeds (automatic retry on failure).
"""

from __future__ import annotations

import argparse
import threading
import time
from pathlib import Path
from typing import Any, Callable

from gathering_information_watcher.diffing import (
    build_updated_sent_state,
    compute_semantic_diff,
    merge_pending_changes,
)
from gathering_information_watcher.state import (
    DEFAULT_NEW_PATH,
    DEFAULT_SENT_PATH,
    DEFAULT_SOURCE_PATH,
    WatcherStatePaths,
    file_sha256,
    load_json_dict,
    utc_now_iso,
    write_json_atomic,
)

DEFAULT_POLL_SECONDS = 60.0


class GatheringInformationWatcher:
    """Thread-safe semantic diff watcher & outbox for gathered HostGuard telemetry."""

    def __init__(self, paths: WatcherStatePaths | None = None) -> None:
        self.paths = paths or WatcherStatePaths()
        self._lock = threading.Lock()
        self._last_checked_hash: str | None = None

    def check_for_changes(self) -> dict[str, Any]:
        """Diff data/gathering_information.json vs sent state and update data/gathering_information_new.json."""
        with self._lock:
            return self._check_for_changes_unlocked()

    def _check_for_changes_unlocked(self) -> dict[str, Any]:
        source_hash = file_sha256(self.paths.source_path)
        if source_hash is None:
            return {}

        existing_new_doc = load_json_dict(self.paths.new_path)
        existing_changes = existing_new_doc.get("changes") or {}

        # Fast path: if the file hash hasn't changed since our last check, do zero work
        if source_hash == self._last_checked_hash:
            return existing_changes

        sent_state = load_json_dict(self.paths.sent_path)
        if source_hash == sent_state.get("last_source_sha256") and not existing_changes:
            self._last_checked_hash = source_hash
            return {}

        snapshot = load_json_dict(self.paths.source_path)
        if not snapshot:
            return existing_changes

        fresh_diff = compute_semantic_diff(current_snapshot=snapshot, sent_state=sent_state)
        merged = merge_pending_changes(existing_changes, fresh_diff)
        self._last_checked_hash = source_hash

        if merged:
            write_json_atomic(
                self.paths.new_path,
                {
                    "updated_at": utc_now_iso(),
                    "source_sha256": source_hash,
                    "has_changes": True,
                    "changes": merged,
                },
            )
        elif not self.paths.new_path.exists():
            write_json_atomic(
                self.paths.new_path,
                {
                    "updated_at": utc_now_iso(),
                    "source_sha256": source_hash,
                    "has_changes": False,
                    "changes": {},
                },
            )

        return merged

    def mark_pending_as_sent(self) -> bool:
        """Commit the current pending diff into sent state and clear data/gathering_information_new.json."""
        with self._lock:
            return self._commit_sent_unlocked()

    def _commit_sent_unlocked(self) -> bool:
        new_doc = load_json_dict(self.paths.new_path)
        pending_changes = new_doc.get("changes") or {}
        if not pending_changes:
            return False

        snapshot = load_json_dict(self.paths.source_path)
        sent_state = load_json_dict(self.paths.sent_path)
        source_hash = new_doc.get("source_sha256") or file_sha256(self.paths.source_path)

        updated_sent = build_updated_sent_state(
            previous_sent_state=sent_state,
            snapshot=snapshot,
            sent_diff=pending_changes,
            source_hash=source_hash,
            sent_at_iso=utc_now_iso(),
        )
        write_json_atomic(self.paths.sent_path, updated_sent)
        write_json_atomic(
            self.paths.new_path,
            {
                "updated_at": utc_now_iso(),
                "source_sha256": source_hash,
                "has_changes": False,
                "changes": {},
            },
        )
        self._last_checked_hash = source_hash
        return True

    def run_once(self, sender: Callable[[dict[str, Any]], bool] | None = None) -> dict[str, Any]:
        """Run one safe sequential cycle: diff -> optional send -> commit ONLY on success."""
        with self._lock:
            pending = self._check_for_changes_unlocked()
            if not pending:
                return {"has_changes": False, "sent": False, "sections": []}

            sections = sorted(pending.keys())
            if sender is None:
                return {"has_changes": True, "sent": False, "sections": sections}

            try:
                ok = bool(sender(pending))
            except Exception as exc:  # noqa: BLE001
                print(f"[WATCHER] Warning: sender failed (keeping pending diff for retry): {exc}")
                return {"has_changes": True, "sent": False, "sections": sections}

            if ok:
                self._commit_sent_unlocked()
                return {"has_changes": True, "sent": True, "sections": sections}

            return {"has_changes": True, "sent": False, "sections": sections}


def run_watcher(
    source_path: Path | str = DEFAULT_SOURCE_PATH,
    sent_path: Path | str = DEFAULT_SENT_PATH,
    new_path: Path | str = DEFAULT_NEW_PATH,
    poll_seconds: float = DEFAULT_POLL_SECONDS,
    max_cycles: int | None = None,
    sender: Callable[[dict[str, Any]], bool] | None = None,
    mark_sent: bool = False,
) -> None:
    """Run the standalone gathering_information_watcher loop."""
    if poll_seconds <= 0:
        raise ValueError("poll_seconds must be greater than 0")

    paths = WatcherStatePaths(
        source_path=Path(source_path),
        sent_path=Path(sent_path),
        new_path=Path(new_path),
    )
    watcher = GatheringInformationWatcher(paths=paths)
    effective_sender = sender or ((lambda _payload: True) if mark_sent else None)

    print(
        f"[WATCHER] Watching {paths.source_path} every {poll_seconds:g}s "
        f"(new -> {paths.new_path}, sent -> {paths.sent_path}; Ctrl+C to stop)"
    )

    cycles = 0
    try:
        while max_cycles is None or cycles < max_cycles:
            result = watcher.run_once(sender=effective_sender)
            if result["has_changes"]:
                status = "COMMITTED TO SENT" if result["sent"] else "PENDING IN NEW"
                print(f"[WATCHER] {status}: changed sections={result['sections']}")
            elif cycles == 0:
                print("[WATCHER] No new security-relevant changes detected.")
            cycles += 1
            if max_cycles is None or cycles < max_cycles:
                time.sleep(poll_seconds)
    except KeyboardInterrupt:
        print("\n[WATCHER] Stopped cleanly.")


class GatheringWatcherScheduler:
    """Optional background daemon thread for gathering_information_watcher."""

    def __init__(
        self,
        paths: WatcherStatePaths | None = None,
        poll_seconds: float = DEFAULT_POLL_SECONDS,
        sender: Callable[[dict[str, Any]], bool] | None = None,
    ) -> None:
        if poll_seconds <= 0:
            raise ValueError("poll_seconds must be greater than 0")
        self.watcher = GatheringInformationWatcher(paths=paths)
        self.poll_seconds = poll_seconds
        self.sender = sender
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def _loop(self) -> None:
        first_cycle = True
        while not self._stop_event.is_set():
            try:
                result = self.watcher.run_once(sender=self.sender)
                if result["has_changes"]:
                    status = "Committed to sent" if result["sent"] else "Pending in new"
                    print(
                        f"[WATCHER] {status}: sections={result['sections']} "
                        f"-> {self.watcher.paths.new_path}"
                    )
                elif first_cycle:
                    print(f"[WATCHER] Checked {self.watcher.paths.source_path} -> no new changes yet.")
            except Exception as exc:  # noqa: BLE001
                print(f"[WATCHER] Warning: cycle failed: {exc}")
            first_cycle = False
            self._stop_event.wait(self.poll_seconds)

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(
            target=self._loop,
            name="hostguard-gathering-watcher",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="HostGuard semantic-diff watcher for data/gathering_information.json"
    )
    parser.add_argument(
        "--source",
        default=str(DEFAULT_SOURCE_PATH),
        help=f"Input gathered telemetry JSON path (default: {DEFAULT_SOURCE_PATH})",
    )
    parser.add_argument(
        "--sent",
        default=str(DEFAULT_SENT_PATH),
        help=f"Sent baseline state JSON path (default: {DEFAULT_SENT_PATH})",
    )
    parser.add_argument(
        "--new",
        default=str(DEFAULT_NEW_PATH),
        help=f"Unsent pending diff JSON path (default: {DEFAULT_NEW_PATH})",
    )
    parser.add_argument(
        "--interval-seconds",
        type=float,
        default=DEFAULT_POLL_SECONDS,
        help=f"Polling interval in seconds (default: {DEFAULT_POLL_SECONDS:g})",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Check once and exit immediately",
    )
    parser.add_argument(
        "--mark-sent",
        action="store_true",
        help="Commit pending changes into sent state and clear new (testing / baseline sync)",
    )
    args = parser.parse_args()

    run_watcher(
        source_path=args.source,
        sent_path=args.sent,
        new_path=args.new,
        poll_seconds=args.interval_seconds,
        max_cycles=1 if args.once else None,
        mark_sent=args.mark_sent,
    )


if __name__ == "__main__":
    main()
