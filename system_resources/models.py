"""Data models for HostGuard standalone system-resources monitor."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class DiskUsage:
    """Disk space usage for a single local mount/drive."""

    mount: str              # e.g. "/" or "C:\\"
    filesystem: str | None  # e.g. "ext4", "NTFS"
    total_gb: float
    used_gb: float
    free_gb: float
    percent_used: float


@dataclass(frozen=True)
class TopProcess:
    """Summary of a high-CPU or high-memory running process."""

    pid: int
    name: str
    cpu_seconds_or_percent: float  # %CPU on Linux; cumulative CPU seconds on Windows
    memory_mb: float


@dataclass(frozen=True)
class SystemResourcesSnapshot:
    """Point-in-time CPU, memory, disk, uptime, top processes, and anomaly flags."""

    os: str
    cpu_percent: float | None
    cpu_cores: int | None
    load_avg_1m: float | None
    load_avg_5m: float | None
    load_avg_15m: float | None
    memory_total_mb: float | None
    memory_used_mb: float | None
    memory_free_mb: float | None
    memory_percent: float | None
    uptime_seconds: int | None
    disks: list[DiskUsage]
    top_cpu_processes: list[TopProcess]
    top_memory_processes: list[TopProcess]
    anomalies: list[str]
