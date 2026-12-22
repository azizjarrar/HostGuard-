"""Linux system-resource collector using /proc, shutil.disk_usage, and ps (stdlib only)."""

from __future__ import annotations

import os
import shutil
import subprocess
import time
from pathlib import Path

from system_resources.models import DiskUsage, SystemResourcesSnapshot, TopProcess

_PSEUDO_FS = {
    "proc",
    "sysfs",
    "tmpfs",
    "devtmpfs",
    "devpts",
    "cgroup",
    "cgroup2",
    "overlay",
    "squashfs",
    "autofs",
    "mqueue",
    "hugetlbfs",
    "debugfs",
    "tracefs",
    "fusectl",
    "configfs",
    "securityfs",
    "pstore",
    "efivarfs",
    "ramfs",
}


def _read_proc_stat_cpu() -> tuple[int, int] | None:
    """Return (idle_ticks, total_ticks) from /proc/stat."""
    try:
        first_line = Path("/proc/stat").read_text(encoding="utf-8").splitlines()[0]
        parts = first_line.split()
        if not parts or parts[0] != "cpu":
            return None
        nums = [int(x) for x in parts[1:]]
        idle = nums[3] + (nums[4] if len(nums) > 4 else 0)
        total = sum(nums)
        return idle, total
    except (OSError, ValueError, IndexError):
        return None


def _sample_cpu_percent(sample_seconds: float = 0.25) -> float | None:
    first = _read_proc_stat_cpu()
    if first is None:
        return None
    time.sleep(sample_seconds)
    second = _read_proc_stat_cpu()
    if second is None:
        return None

    delta_idle = second[0] - first[0]
    delta_total = second[1] - first[1]
    if delta_total <= 0:
        return 0.0
    usage = (1.0 - (delta_idle / delta_total)) * 100.0
    return round(max(0.0, min(100.0, usage)), 2)


def _read_memory_mb() -> tuple[float | None, float | None, float | None, float | None]:
    """Read MemTotal and MemAvailable from /proc/meminfo."""
    try:
        info: dict[str, int] = {}
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if ":" not in line:
                continue
            key, rest = line.split(":", 1)
            fields = rest.strip().split()
            if fields and fields[0].isdigit():
                info[key] = int(fields[0])  # kB

        total_kb = info.get("MemTotal")
        avail_kb = info.get("MemAvailable", info.get("MemFree"))
        if not total_kb or avail_kb is None:
            return None, None, None, None

        used_kb = max(0, total_kb - avail_kb)
        total_mb = round(total_kb / 1024.0, 2)
        used_mb = round(used_kb / 1024.0, 2)
        free_mb = round(avail_kb / 1024.0, 2)
        pct = round((used_kb / total_kb) * 100.0, 2)
        return total_mb, used_mb, free_mb, pct
    except OSError:
        return None, None, None, None


def _read_uptime_seconds() -> int | None:
    try:
        raw = Path("/proc/uptime").read_text(encoding="utf-8").split()[0]
        return int(float(raw))
    except (OSError, ValueError, IndexError):
        return None


def _collect_disks_linux() -> list[DiskUsage]:
    disks: list[DiskUsage] = []
    seen_mounts: set[str] = set()

    try:
        mount_lines = Path("/proc/mounts").read_text(encoding="utf-8").splitlines()
    except OSError:
        mount_lines = []

    for line in mount_lines:
        parts = line.split()
        if len(parts) < 3:
            continue
        device, mount, fstype = parts[0], parts[1], parts[2]
        if fstype in _PSEUDO_FS or not device.startswith("/dev/"):
            continue
        if mount in seen_mounts:
            continue
        seen_mounts.add(mount)

        try:
            usage = shutil.disk_usage(mount)
        except OSError:
            continue
        if usage.total <= 0:
            continue

        gb = 1024.0**3
        disks.append(
            DiskUsage(
                mount=mount,
                filesystem=fstype,
                total_gb=round(usage.total / gb, 2),
                used_gb=round(usage.used / gb, 2),
                free_gb=round(usage.free / gb, 2),
                percent_used=round((usage.used / usage.total) * 100.0, 2),
            )
        )

    if not disks:
        try:
            usage = shutil.disk_usage("/")
            gb = 1024.0**3
            disks.append(
                DiskUsage(
                    mount="/",
                    filesystem=None,
                    total_gb=round(usage.total / gb, 2),
                    used_gb=round(usage.used / gb, 2),
                    free_gb=round(usage.free / gb, 2),
                    percent_used=round((usage.used / usage.total) * 100.0, 2),
                )
            )
        except OSError:
            pass

    return sorted(disks, key=lambda d: d.mount)


def _collect_top_processes_linux(limit: int = 5) -> tuple[list[TopProcess], list[TopProcess]]:
    try:
        proc = subprocess.run(
            ["ps", "-eo", "pid=,comm=,pcpu=,rss="],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return [], []

    items: list[TopProcess] = []
    for line in proc.stdout.splitlines():
        parts = line.split(None, 3)
        if len(parts) < 4:
            continue
        try:
            pid = int(parts[0])
            name = parts[1]
            pcpu = round(float(parts[2]), 2)
            rss_mb = round(int(parts[3]) / 1024.0, 2)
        except ValueError:
            continue
        items.append(TopProcess(pid=pid, name=name, cpu_seconds_or_percent=pcpu, memory_mb=rss_mb))

    top_cpu = sorted(items, key=lambda p: p.cpu_seconds_or_percent, reverse=True)[:limit]
    top_mem = sorted(items, key=lambda p: p.memory_mb, reverse=True)[:limit]
    return top_cpu, top_mem


def fetch_system_resources_linux(
    cpu_threshold: float = 85.0,
    memory_threshold: float = 85.0,
    disk_threshold: float = 90.0,
) -> SystemResourcesSnapshot:
    """Collect live Linux CPU, RAM, disk, uptime, top processes, and anomaly flags."""
    cpu_pct = _sample_cpu_percent()
    cpu_cores = os.cpu_count()

    try:
        l1, l5, l15 = os.getloadavg()
        load_avg = (round(l1, 2), round(l5, 2), round(l15, 2))
    except OSError:
        load_avg = (None, None, None)

    mem_total, mem_used, mem_free, mem_pct = _read_memory_mb()
    uptime = _read_uptime_seconds()
    disks = _collect_disks_linux()
    top_cpu, top_mem = _collect_top_processes_linux()

    anomalies: list[str] = []
    if cpu_pct is not None and cpu_pct >= cpu_threshold:
        anomalies.append(f"high_cpu:{cpu_pct}%")
    if mem_pct is not None and mem_pct >= memory_threshold:
        anomalies.append(f"high_memory:{mem_pct}%")
    for disk in disks:
        if disk.percent_used >= disk_threshold:
            anomalies.append(f"high_disk:{disk.mount}:{disk.percent_used}%")

    return SystemResourcesSnapshot(
        os="linux",
        cpu_percent=cpu_pct,
        cpu_cores=cpu_cores,
        load_avg_1m=load_avg[0],
        load_avg_5m=load_avg[1],
        load_avg_15m=load_avg[2],
        memory_total_mb=mem_total,
        memory_used_mb=mem_used,
        memory_free_mb=mem_free,
        memory_percent=mem_pct,
        uptime_seconds=uptime,
        disks=disks,
        top_cpu_processes=top_cpu,
        top_memory_processes=top_mem,
        anomalies=anomalies,
    )
