"""Windows system-resource collector using PowerShell CIM + Get-Process (stdlib only)."""

from __future__ import annotations

import json
import os
import subprocess

from system_resources.models import DiskUsage, SystemResourcesSnapshot, TopProcess

_WINDOWS_RESOURCES_PS = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
$cpuLoads = @(Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | ForEach-Object { $_.LoadPercentage } | Where-Object { $null -ne $_ })
$cpuPct = if ($cpuLoads.Count -gt 0) { [math]::Round(($cpuLoads | Measure-Object -Average).Average, 2) } else { $null }

$memTotalMb = if ($os) { [math]::Round($os.TotalVisibleMemorySize / 1024.0, 2) } else { $null }
$memFreeMb  = if ($os) { [math]::Round($os.FreePhysicalMemory / 1024.0, 2) } else { $null }
$memUsedMb  = if ($null -ne $memTotalMb -and $null -ne $memFreeMb) { [math]::Round($memTotalMb - $memFreeMb, 2) } else { $null }
$memPct     = if ($memTotalMb -and $memTotalMb -gt 0) { [math]::Round(($memUsedMb / $memTotalMb) * 100.0, 2) } else { $null }
$uptimeSec  = if ($os -and $os.LastBootUpTime) { [int]((Get-Date) - $os.LastBootUpTime).TotalSeconds } else { $null }

$disks = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" -ErrorAction SilentlyContinue | ForEach-Object {
    if ($_.Size -and $_.Size -gt 0) {
        $totalGb = [math]::Round($_.Size / 1GB, 2)
        $freeGb  = [math]::Round($_.FreeSpace / 1GB, 2)
        $usedGb  = [math]::Round(($_.Size - $_.FreeSpace) / 1GB, 2)
        $pct     = [math]::Round((($_.Size - $_.FreeSpace) / $_.Size) * 100.0, 2)
        [PSCustomObject]@{
            mount        = ($_.DeviceID + '\')
            filesystem   = $_.FileSystem
            total_gb     = $totalGb
            used_gb      = $usedGb
            free_gb      = $freeGb
            percent_used = $pct
        }
    }
})

$procs = @(Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
    [PSCustomObject]@{
        pid       = [int]$_.Id
        name      = $_.ProcessName
        cpu       = if ($null -ne $_.CPU) { [math]::Round([double]$_.CPU, 2) } else { 0.0 }
        memory_mb = [math]::Round($_.WorkingSet64 / 1MB, 2)
    }
})

$topCpu = @($procs | Sort-Object -Property cpu -Descending | Select-Object -First 5)
$topMem = @($procs | Sort-Object -Property memory_mb -Descending | Select-Object -First 5)

[PSCustomObject]@{
    cpu_percent          = $cpuPct
    memory_total_mb      = $memTotalMb
    memory_used_mb       = $memUsedMb
    memory_free_mb       = $memFreeMb
    memory_percent       = $memPct
    uptime_seconds       = $uptimeSec
    disks                = $disks
    top_cpu_processes    = $topCpu
    top_memory_processes = $topMem
} | ConvertTo-Json -Depth 4 -Compress
"""


def _as_list(value: object) -> list[dict]:
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    if isinstance(value, dict):
        return [value]
    return []


def fetch_system_resources_windows(
    cpu_threshold: float = 85.0,
    memory_threshold: float = 85.0,
    disk_threshold: float = 90.0,
) -> SystemResourcesSnapshot:
    """Collect live Windows CPU, RAM, fixed disks, uptime, top processes, and anomaly flags."""
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-Command", _WINDOWS_RESOURCES_PS],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
        check=False,
    )

    raw = (proc.stdout or "").strip()
    data = json.loads(raw) if raw else {}

    cpu_pct = float(data["cpu_percent"]) if data.get("cpu_percent") is not None else None
    mem_total = float(data["memory_total_mb"]) if data.get("memory_total_mb") is not None else None
    mem_used = float(data["memory_used_mb"]) if data.get("memory_used_mb") is not None else None
    mem_free = float(data["memory_free_mb"]) if data.get("memory_free_mb") is not None else None
    mem_pct = float(data["memory_percent"]) if data.get("memory_percent") is not None else None
    uptime = int(data["uptime_seconds"]) if data.get("uptime_seconds") is not None else None

    disks = [
        DiskUsage(
            mount=str(d.get("mount", "")),
            filesystem=d.get("filesystem") or None,
            total_gb=float(d.get("total_gb", 0.0)),
            used_gb=float(d.get("used_gb", 0.0)),
            free_gb=float(d.get("free_gb", 0.0)),
            percent_used=float(d.get("percent_used", 0.0)),
        )
        for d in _as_list(data.get("disks"))
    ]

    top_cpu = [
        TopProcess(
            pid=int(p["pid"]),
            name=str(p.get("name", "")),
            cpu_seconds_or_percent=float(p.get("cpu", 0.0)),
            memory_mb=float(p.get("memory_mb", 0.0)),
        )
        for p in _as_list(data.get("top_cpu_processes"))
        if p.get("pid") is not None
    ]

    top_mem = [
        TopProcess(
            pid=int(p["pid"]),
            name=str(p.get("name", "")),
            cpu_seconds_or_percent=float(p.get("cpu", 0.0)),
            memory_mb=float(p.get("memory_mb", 0.0)),
        )
        for p in _as_list(data.get("top_memory_processes"))
        if p.get("pid") is not None
    ]

    anomalies: list[str] = []
    if cpu_pct is not None and cpu_pct >= cpu_threshold:
        anomalies.append(f"high_cpu:{cpu_pct}%")
    if mem_pct is not None and mem_pct >= memory_threshold:
        anomalies.append(f"high_memory:{mem_pct}%")
    for disk in disks:
        if disk.percent_used >= disk_threshold:
            anomalies.append(f"high_disk:{disk.mount}:{disk.percent_used}%")

    return SystemResourcesSnapshot(
        os="windows",
        cpu_percent=cpu_pct,
        cpu_cores=os.cpu_count(),
        load_avg_1m=None,
        load_avg_5m=None,
        load_avg_15m=None,
        memory_total_mb=mem_total,
        memory_used_mb=mem_used,
        memory_free_mb=mem_free,
        memory_percent=mem_pct,
        uptime_seconds=uptime,
        disks=sorted(disks, key=lambda d: d.mount),
        top_cpu_processes=top_cpu,
        top_memory_processes=top_mem,
        anomalies=anomalies,
    )
