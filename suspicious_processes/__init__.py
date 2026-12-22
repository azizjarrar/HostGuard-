"""Public exports for HostGuard standalone suspicious-processes scanner."""

from suspicious_processes.filters import evaluate_process, filter_suspicious_processes
from suspicious_processes.models import ProcessInfo, SuspiciousProcess
from suspicious_processes.reporter import (
    DEFAULT_ALL_PROCESSES_JSON_PATH,
    DEFAULT_SUSPICIOUS_PROCESSES_JSON_PATH,
    report_all_processes,
    report_suspicious_processes,
)
from suspicious_processes.scanner import (
    DEFAULT_SCAN_INTERVAL_MINUTES,
    SuspiciousProcessesScheduler,
    get_all_processes,
    get_suspicious_processes,
    run_suspicious_processes_scanner,
    write_suspicious_processes_snapshot,
)

__all__ = [
    "DEFAULT_ALL_PROCESSES_JSON_PATH",
    "DEFAULT_SCAN_INTERVAL_MINUTES",
    "DEFAULT_SUSPICIOUS_PROCESSES_JSON_PATH",
    "ProcessInfo",
    "SuspiciousProcess",
    "SuspiciousProcessesScheduler",
    "evaluate_process",
    "filter_suspicious_processes",
    "get_all_processes",
    "get_suspicious_processes",
    "report_all_processes",
    "report_suspicious_processes",
    "run_suspicious_processes_scanner",
    "write_suspicious_processes_snapshot",
]
