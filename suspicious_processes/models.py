"""Data models for HostGuard standalone suspicious-processes monitor."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ProcessInfo:
    """Raw snapshot of a single running OS process with parent and command line."""

    pid: int
    ppid: int | None
    name: str
    parent_name: str | None
    user: str | None
    executable_path: str | None
    command_line: str


@dataclass(frozen=True)
class SuspiciousProcess:
    """A running process flagged by HostGuard's deterministic suspicious-process rules."""

    pid: int
    ppid: int | None
    name: str
    parent_name: str | None
    user: str | None
    executable_path: str | None
    command_line: str
    severity: str             # "CRITICAL" | "HIGH" | "MEDIUM"
    matched_rules: list[str]
    reasons: list[str]
