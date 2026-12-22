"""Data model for HostGuard standalone system-services monitor."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class SystemService:
    """Represents a single installed OS service (systemd unit or Windows service)."""

    name: str
    display_name: str | None
    status: str              # e.g. "running", "stopped", "active", "inactive", "failed"
    start_mode: str | None   # e.g. "auto", "manual", "disabled", "enabled", "static"
    version: str | None      # binary/package version when detectable
    vendor: str | None       # publisher/vendor/package name when detectable
    executable_path: str | None
    account: str | None      # e.g. "LocalSystem", "root"
    pid: int | None
