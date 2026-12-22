"""Public exports for local CVE threat intelligence (SQLite + daily feed sync)."""

from intel.database import DEFAULT_DB_PATH, IntelDatabase
from intel.models import CveRecord
from intel.sources import (
    fetch_cisa_kev,
    fetch_epss_high_risk,
    fetch_nvd_backfill,
    fetch_nvd_modified_since,
    fetch_nvd_recent,
)
from intel.sync import (
    DEFAULT_DAILY_SYNC_HOUR,
    DEFAULT_DAILY_SYNC_MINUTE,
    DailyIntelScheduler,
    seconds_until_next_run,
    sync_all_feeds,
    sync_if_due,
)

__all__ = [
    "CveRecord",
    "DEFAULT_DAILY_SYNC_HOUR",
    "DEFAULT_DAILY_SYNC_MINUTE",
    "DEFAULT_DB_PATH",
    "DailyIntelScheduler",
    "IntelDatabase",
    "fetch_cisa_kev",
    "fetch_epss_high_risk",
    "fetch_nvd_backfill",
    "fetch_nvd_modified_since",
    "fetch_nvd_recent",
    "seconds_until_next_run",
    "sync_all_feeds",
    "sync_if_due",
]
