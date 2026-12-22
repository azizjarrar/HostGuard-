"""Public exports for fail-safe high-precision log filters."""

from log_watchers.filters.normal_filter import (
    DEFAULT_MIN_DROP_CONFIDENCE,
    FilterDecision,
    clear_normal_logs,
    evaluate_log,
    is_normal_log,
)

__all__ = [
    "DEFAULT_MIN_DROP_CONFIDENCE",
    "FilterDecision",
    "clear_normal_logs",
    "evaluate_log",
    "is_normal_log",
]
