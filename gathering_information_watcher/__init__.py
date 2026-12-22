"""Public exports for HostGuard semantic-diff gathering_information_watcher."""

from gathering_information_watcher.diffing import (
    MAX_SENT_LOG_HASHES,
    build_updated_sent_state,
    compute_semantic_diff,
    merge_pending_changes,
)
from gathering_information_watcher.state import (
    DEFAULT_NEW_PATH,
    DEFAULT_SENT_PATH,
    DEFAULT_SOURCE_PATH,
    WatcherStatePaths,
)
from gathering_information_watcher.watcher import (
    DEFAULT_POLL_SECONDS,
    GatheringInformationWatcher,
    GatheringWatcherScheduler,
    run_watcher,
)

__all__ = [
    "DEFAULT_NEW_PATH",
    "DEFAULT_POLL_SECONDS",
    "DEFAULT_SENT_PATH",
    "DEFAULT_SOURCE_PATH",
    "GatheringInformationWatcher",
    "GatheringWatcherScheduler",
    "MAX_SENT_LOG_HASHES",
    "WatcherStatePaths",
    "build_updated_sent_state",
    "compute_semantic_diff",
    "merge_pending_changes",
    "run_watcher",
]
