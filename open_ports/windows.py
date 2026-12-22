"""Windows open-port collector with exact kernel socket CreationTime via PowerShell."""

from __future__ import annotations

import json
import subprocess

from open_ports.models import OpenPort

_WINDOWS_PORTS_PS = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$procs = @{}
Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $procs[[int]$_.Id] = $_.ProcessName }
$items = @()
Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object {
    $items += [PSCustomObject]@{
        protocol  = 'tcp'
        address   = $_.LocalAddress
        port      = [int]$_.LocalPort
        pid       = [int]$_.OwningProcess
        process   = $procs[[int]$_.OwningProcess]
        opened_at = if ($_.CreationTime) { $_.CreationTime.ToUniversalTime().ToString('o') } else { $null }
    }
}
Get-NetUDPEndpoint -ErrorAction SilentlyContinue | ForEach-Object {
    $items += [PSCustomObject]@{
        protocol  = 'udp'
        address   = $_.LocalAddress
        port      = [int]$_.LocalPort
        pid       = [int]$_.OwningProcess
        process   = $procs[[int]$_.OwningProcess]
        opened_at = if ($_.CreationTime) { $_.CreationTime.ToUniversalTime().ToString('o') } else { $null }
    }
}
$items | ConvertTo-Json -Compress
"""


def fetch_open_ports_windows(now_iso: str) -> list[OpenPort]:
    """Collect currently listening TCP/UDP ports on Windows with exact kernel socket CreationTime."""
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-Command", _WINDOWS_PORTS_PS],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
        check=False,
    )

    raw = (proc.stdout or "").strip()
    if not raw:
        return []

    parsed = json.loads(raw)
    if isinstance(parsed, dict):
        parsed = [parsed]

    results: list[OpenPort] = []
    for row in parsed:
        opened_at = row.get("opened_at")
        results.append(
            OpenPort(
                protocol=str(row.get("protocol", "tcp")).lower(),
                address=str(row.get("address", "")),
                port=int(row["port"]),
                pid=int(row["pid"]) if row.get("pid") is not None else None,
                process_name=row.get("process") or None,
                opened_at=opened_at or now_iso,
                opened_at_source="socket_creation_time" if opened_at else "scanned_at",
            )
        )
    return results
