"""Windows process collector with parent PID, parent name, executable path, and full command line."""

from __future__ import annotations

import json
import subprocess

from suspicious_processes.models import ProcessInfo

_WINDOWS_PROCESSES_PS = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$all = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
$names = @{}
foreach ($p in $all) {
    $names[[int]$p.ProcessId] = $p.Name
}
$items = @()
foreach ($p in $all) {
    $ppid = if ($null -ne $p.ParentProcessId) { [int]$p.ParentProcessId } else { $null }
    $items += [PSCustomObject]@{
        pid         = [int]$p.ProcessId
        ppid        = $ppid
        name        = $p.Name
        parent_name = if ($null -ne $ppid -and $names.ContainsKey($ppid)) { $names[$ppid] } else { $null }
        exe         = $p.ExecutablePath
        cmdline     = $p.CommandLine
    }
}
$items | ConvertTo-Json -Compress
"""


def fetch_processes_windows() -> list[ProcessInfo]:
    """Collect running Windows processes with full command-line arguments and parent names (UTF-8 safe)."""
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-Command", _WINDOWS_PROCESSES_PS],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=25,
        check=False,
    )

    raw = (proc.stdout or "").strip()
    if not raw:
        return []

    parsed = json.loads(raw)
    if isinstance(parsed, dict):
        parsed = [parsed]

    results: list[ProcessInfo] = []
    for row in parsed:
        if row.get("pid") is None:
            continue
        results.append(
            ProcessInfo(
                pid=int(row["pid"]),
                ppid=int(row["ppid"]) if row.get("ppid") is not None else None,
                name=str(row.get("name") or "").strip(),
                parent_name=(row.get("parent_name") or "").strip() or None,
                user=None,
                executable_path=(row.get("exe") or "").strip() or None,
                command_line=str(row.get("cmdline") or "").strip(),
            )
        )
    return results
