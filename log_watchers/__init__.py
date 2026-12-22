"""Public exports for HostGuard log watchers and suspicious-log reporter."""

from log_watchers.logs import LogFetcher, detect_os, get_default_sources
from log_watchers.models import LogEntry, LogSource
from log_watchers.monitor import (
    collect_suspicious_from_source,
    collect_unified_batch,
    format_tagged_line,
    run_monitor,
)
from log_watchers.reporter import (
    DEFAULT_LOG_REPORT_PATH,
    DEFAULT_MAX_BYTES,
    LogReporter,
    RollingFileReporter,
    WebhookReporter,
)

__all__ = [
    "DEFAULT_LOG_REPORT_PATH",
    "DEFAULT_MAX_BYTES",
    "LogEntry",
    "LogFetcher",
    "LogReporter",
    "LogSource",
    "RollingFileReporter",
    "WebhookReporter",
    "collect_suspicious_from_source",
    "collect_unified_batch",
    "detect_os",
    "format_tagged_line",
    "get_default_sources",
    "run_monitor",
]
