"""Public exports for suspicious_processes embedded filter rules."""

from suspicious_processes.filters.detector import (
    evaluate_process,
    filter_suspicious_processes,
)
from suspicious_processes.filters.rules import COMMAND_LINE_RULES

__all__ = [
    "COMMAND_LINE_RULES",
    "evaluate_process",
    "filter_suspicious_processes",
]
