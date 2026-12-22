"""Orchestrates syncing all 3 CVE feeds into SQLite with daily 03:00 scheduling & retention pruning."""

from __future__ import annotations

import argparse
import threading
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable

from ai.config import apply_dotenv
from intel.database import DEFAULT_DB_PATH, IntelDatabase
from intel.models import CveRecord
from intel.sources import (
    NVD_DEFAULT_BACKFILL_DAYS,
    NVD_DEFAULT_BACKFILL_TARGET,
    fetch_cisa_kev,
    fetch_epss_high_risk,
    fetch_nvd_backfill,
    fetch_nvd_kev,
    fetch_nvd_modified_since,
    fetch_nvd_recent,
)

DEFAULT_DAILY_SYNC_HOUR = 3    # 03:00 local time (low-traffic window)
DEFAULT_DAILY_SYNC_MINUTE = 0
AUTO_BACKFILL_NVD_THRESHOLD = 500


def seconds_until_next_run(
    hour: int = DEFAULT_DAILY_SYNC_HOUR,
    minute: int = DEFAULT_DAILY_SYNC_MINUTE,
    now: datetime | None = None,
) -> float:
    """Return seconds remaining until the next occurrence of HH:MM local time."""
    if not (0 <= hour <= 23):
        raise ValueError("hour must be between 0 and 23")
    if not (0 <= minute <= 59):
        raise ValueError("minute must be between 0 and 59")

    current = now or datetime.now()
    target = current.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if target <= current:
        target += timedelta(days=1)
    return max(1.0, (target - current).total_seconds())


def sync_all_feeds(
    db: IntelDatabase | None = None,
    nvd_days: int = 30,
    backfill: bool = False,
    auto_backfill: bool = True,
    nvd_backfill_target: int = NVD_DEFAULT_BACKFILL_TARGET,
    nvd_backfill_days: int = NVD_DEFAULT_BACKFILL_DAYS,
) -> dict[str, dict]:
    """Fetch CISA KEV, FIRST EPSS, and NIST NVD (initial 5k backfill, then incremental daily updates)."""
    database = db or IntelDatabase(DEFAULT_DB_PATH)

    nvd_count = database.count_nvd_cves()
    last_nvd = database.last_successful_source_sync_at("nvd")
    if backfill or (auto_backfill and nvd_count < AUTO_BACKFILL_NVD_THRESHOLD):
        mode = "backfill"
        nvd_fetcher: Callable[[], list[CveRecord]] = lambda: fetch_nvd_backfill(
            target_count=nvd_backfill_target,
            max_days_back=nvd_backfill_days,
        )
        print(
            f"[INTEL] NVD initial backfill mode: target={nvd_backfill_target} "
            f"CRITICAL/HIGH CVEs (max {nvd_backfill_days}d back, currently {nvd_count} NVD rows)."
        )
    elif last_nvd is not None:
        mode = "incremental"
        nvd_fetcher = lambda: fetch_nvd_modified_since(last_nvd)
        print(f"[INTEL] NVD incremental mode: modified since {last_nvd.isoformat()}.")
    else:
        mode = "recent"
        nvd_fetcher = lambda: fetch_nvd_recent(days=nvd_days)

    feeds: list[tuple[str, Callable[[], list[CveRecord]]]] = [
        ("cisa_kev", fetch_cisa_kev),
        ("epss", fetch_epss_high_risk),
        ("nvd", nvd_fetcher),
        ("nvd_kev", fetch_nvd_kev),
    ]

    summary: dict[str, dict] = {}
    for name, fetcher in feeds:
        try:
            records = fetcher()
            counts = database.save_new_cves(records)
            database.record_sync_run(
                source=name,
                status="ok",
                added_count=counts["added"],
                enriched_count=counts["enriched"],
                skipped_old_count=counts["skipped_old"],
            )
            extra = {"mode": mode} if name == "nvd" else {}
            summary[name] = {"status": "ok", **extra, **counts}
            print(
                f"[INTEL] {name}: +{counts['added']} new, "
                f"{counts['enriched']} enriched, "
                f"{counts['skipped_existing']} already stored, "
                f"{counts['skipped_old']} older than retention window"
            )
        except Exception as exc:  # noqa: BLE001
            database.record_sync_run(source=name, status="error", error=str(exc))
            summary[name] = {"status": "error", "error": str(exc)}
            print(f"[INTEL] Failed {name}: {exc}")

    # Enforce tiered retention (1 year standard, 2 years critical/high-score, KEV kept forever)
    pruned = database.prune_expired()
    summary["pruned"] = {"count": pruned}
    if pruned:
        print(f"[INTEL] Pruned {pruned} expired CVE(s) outside 1y/2y retention policy.")

    return summary


def sync_if_due(
    db_path: Path | str = DEFAULT_DB_PATH,
    interval_hours: int = 24,
) -> dict[str, dict] | None:
    """Sync all CVE feeds only if the local DB is empty or older than interval_hours."""
    db = IntelDatabase(db_path)
    if not db.is_sync_due(interval_hours=interval_hours):
        stats = db.get_stats()
        print(
            f"[INTEL] Local CVE DB is up to date ({stats['total_cves']} CVEs: "
            f"{stats['critical_tier_2y']} critical/2y, {stats['standard_tier_1y']} standard/1y)."
        )
        return None

    print("[INTEL] Daily CVE sync is due — fetching CISA KEV, FIRST EPSS, and NIST NVD...")
    return sync_all_feeds(db=db)


class DailyIntelScheduler:
    """Background daemon thread that syncs the local CVE DB daily at 03:00 local time."""

    def __init__(
        self,
        db_path: Path | str = DEFAULT_DB_PATH,
        run_hour: int = DEFAULT_DAILY_SYNC_HOUR,
        run_minute: int = DEFAULT_DAILY_SYNC_MINUTE,
        sync_on_startup_if_due: bool = True,
    ) -> None:
        if not (0 <= run_hour <= 23):
            raise ValueError("run_hour must be between 0 and 23")
        if not (0 <= run_minute <= 59):
            raise ValueError("run_minute must be between 0 and 59")
        self.db_path = Path(db_path)
        self.run_hour = run_hour
        self.run_minute = run_minute
        self.sync_on_startup_if_due = sync_on_startup_if_due
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def _loop(self) -> None:
        if self.sync_on_startup_if_due and not self._stop_event.is_set():
            sync_if_due(db_path=self.db_path, interval_hours=24)

        while not self._stop_event.is_set():
            wait_seconds = seconds_until_next_run(self.run_hour, self.run_minute)
            if self._stop_event.wait(wait_seconds):
                break
            sync_all_feeds(db=IntelDatabase(self.db_path))

    def start(self) -> None:
        """Start the background daily 03:00 sync thread (non-blocking)."""
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(
            target=self._loop,
            name="hostguard-daily-intel",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()


def main() -> None:
    apply_dotenv()
    parser = argparse.ArgumentParser(
        description="HostGuard local CVE threat intelligence sync (daily at 03:00 local time)"
    )
    parser.add_argument(
        "--db",
        default=str(DEFAULT_DB_PATH),
        help=f"SQLite DB path (default: {DEFAULT_DB_PATH})",
    )
    parser.add_argument(
        "--schedule",
        action="store_true",
        help="Run continuously, syncing daily at --hour:--minute (default 03:00 local time)",
    )
    parser.add_argument(
        "--hour",
        type=int,
        default=DEFAULT_DAILY_SYNC_HOUR,
        help=f"Daily sync hour 0-23 (default: {DEFAULT_DAILY_SYNC_HOUR})",
    )
    parser.add_argument(
        "--minute",
        type=int,
        default=DEFAULT_DAILY_SYNC_MINUTE,
        help=f"Daily sync minute 0-59 (default: {DEFAULT_DAILY_SYNC_MINUTE})",
    )
    parser.add_argument(
        "--backfill",
        action="store_true",
        help="Force NVD 2.0 backwards paginated backfill (default target: 5000 CRITICAL/HIGH CVEs)",
    )
    parser.add_argument(
        "--target",
        type=int,
        default=NVD_DEFAULT_BACKFILL_TARGET,
        help=f"Target CVE count for NVD backfill (default: {NVD_DEFAULT_BACKFILL_TARGET})",
    )
    parser.add_argument(
        "--days",
        type=int,
        default=NVD_DEFAULT_BACKFILL_DAYS,
        help=f"Maximum days back for NVD backfill (default: {NVD_DEFAULT_BACKFILL_DAYS})",
    )
    args = parser.parse_args()

    if args.schedule:
        scheduler = DailyIntelScheduler(
            db_path=args.db,
            run_hour=args.hour,
            run_minute=args.minute,
        )
        print(
            f"[INTEL] Daily CVE scheduler active -> {args.db} "
            f"(every day at {args.hour:02d}:{args.minute:02d} local time; Ctrl+C to stop)"
        )
        try:
            scheduler._loop()
        except KeyboardInterrupt:
            print("\n[INTEL] Daily CVE scheduler stopped cleanly.")
    else:
        database = IntelDatabase(args.db)
        sync_all_feeds(
            db=database,
            backfill=args.backfill,
            nvd_backfill_target=args.target,
            nvd_backfill_days=args.days,
        )
        print("\n[INTEL DB STATS]", database.get_stats())


if __name__ == "__main__":
    main()
