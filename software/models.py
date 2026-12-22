"""Data models for running software inventory."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class RunningSoftware:
    """Represents a unique running application/service with its version metadata."""

    name: str                                # Human-readable product/software name
    executable: str                          # Binary filename (e.g. nginx, chrome.exe)
    version: str = ""                        # Detected software/package version
    vendor: str = ""                         # Publisher / company name (when available)
    package_name: str = ""                   # Linux distro package name (dpkg/rpm/apk)
    path: str = ""                           # Full executable path on disk
    pids: list[int] = field(default_factory=list)
    instance_count: int = 1
