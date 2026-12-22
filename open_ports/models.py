"""Data model for HostGuard standalone open-ports scanner."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class OpenPort:
    """Represents a currently listening network port and when it was opened."""

    protocol: str           # "tcp" or "udp"
    address: str            # e.g. "0.0.0.0", "127.0.0.1", "::"
    port: int
    pid: int | None
    process_name: str | None
    opened_at: str | None   # ISO-8601 UTC timestamp
    opened_at_source: str   # "socket_creation_time" | "fd_ctime" | "process_start_time" | "scanned_at"
