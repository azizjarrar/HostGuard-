"""Data models for HostGuard log watchers."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class LogSource:
    """Represents a log file (or an IIS log directory) that the agent watches."""

    name: str
    kind: str  # e.g. "nginx", "ssh", "syslog", "iis"
    path: Path


@dataclass(frozen=True)
class LogEntry:
    """A single raw log line fetched from a LogSource."""

    source_name: str
    source_kind: str
    source_path: str
    line: str
