"""Windows scheduled-tasks & startup persistence collector via PowerShell (stdlib only)."""

from __future__ import annotations

import json
import subprocess

from scheduled_tasks.models import ScheduledTask

_WINDOWS_TASKS_PS = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$items = @()

Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object {
    $actions = @($_.Actions | ForEach-Object {
        if ($_.Execute) {
            if ($_.Arguments) { "$($_.Execute) $($_.Arguments)" } else { "$($_.Execute)" }
        }
    })
    $triggers = @($_.Triggers | ForEach-Object {
        if ($_.CimClass -and $_.CimClass.CimClassName) { $_.CimClass.CimClassName }
    })
    $items += [PSCustomObject]@{
        name     = $_.TaskName
        source   = 'windows_task'
        schedule = if ($triggers.Count -gt 0) { ($triggers | Select-Object -Unique) -join ', ' } else { $null }
        command  = if ($actions.Count -gt 0) { $actions -join ' ; ' } else { $null }
        user     = if ($_.Principal) { $_.Principal.UserId } else { $null }
        state    = if ($_.State) { $_.State.ToString().ToLower() } else { 'unknown' }
        path     = $_.TaskPath
    }
}

$runKeys = @(
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
)
foreach ($key in $runKeys) {
    if (Test-Path $key) {
        $props = Get-ItemProperty -Path $key -ErrorAction SilentlyContinue
        if ($props) {
            $props.PSObject.Properties | Where-Object {
                $_.Name -notin @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider')
            } | ForEach-Object {
                $items += [PSCustomObject]@{
                    name     = $_.Name
                    source   = 'windows_startup_run'
                    schedule = 'on_logon'
                    command  = [string]$_.Value
                    user     = if ($key.StartsWith('HKCU:')) { $env:USERNAME } else { 'ALL_USERS' }
                    state    = 'enabled'
                    path     = $key
                }
            }
        }
    }
}

$items | ConvertTo-Json -Compress
"""


def fetch_scheduled_tasks_windows() -> list[ScheduledTask]:
    """Collect Windows Task Scheduler jobs and Registry Run/RunOnce startup entries."""
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-Command", _WINDOWS_TASKS_PS],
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

    results: list[ScheduledTask] = []
    for row in parsed:
        name = str(row.get("name") or "").strip()
        if not name:
            continue
        results.append(
            ScheduledTask(
                name=name,
                source=str(row.get("source") or "windows_task"),
                schedule=(row.get("schedule") or "").strip() or None,
                command=(row.get("command") or "").strip() or None,
                user=(row.get("user") or "").strip() or None,
                state=str(row.get("state") or "unknown").lower(),
                path=(row.get("path") or "").strip() or None,
            )
        )
    return results
