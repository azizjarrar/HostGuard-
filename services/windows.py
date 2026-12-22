"""Windows service collector using PowerShell Win32_Service CIM + PE VersionInfo (stdlib only)."""

from __future__ import annotations

import json
import subprocess

from services.models import SystemService

_WINDOWS_SERVICES_PS = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$verCache = @{}
function Get-ExeMeta([string]$rawPath) {
    if (-not $rawPath) { return @{ exe = $null; version = $null; vendor = $null } }
    $exe = $null
    if ($rawPath -match '^\s*"([^"]+)"') {
        $exe = $matches[1]
    } elseif ($rawPath -match '^\s*([^\s]+\.exe)\b') {
        $exe = $matches[1]
    } else {
        $exe = ($rawPath.Trim() -split '\s+')[0]
    }
    $exe = [Environment]::ExpandEnvironmentVariables($exe)
    if ($exe -and $verCache.ContainsKey($exe)) { return $verCache[$exe] }
    $ver = $null
    $vendor = $null
    if ($exe -and (Test-Path -LiteralPath $exe -PathType Leaf -ErrorAction SilentlyContinue)) {
        try {
            $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($exe)
            if ($vi.ProductVersion) { $ver = ($vi.ProductVersion -split '[\s\+]')[0].Trim() }
            elseif ($vi.FileVersion) { $ver = ($vi.FileVersion -split '[\s\+]')[0].Trim() }
            if ($vi.CompanyName) { $vendor = $vi.CompanyName.Trim() }
        } catch { }
    }
    $res = @{ exe = $exe; version = $ver; vendor = $vendor }
    if ($exe) { $verCache[$exe] = $res }
    return $res
}

$items = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | ForEach-Object {
    $meta = Get-ExeMeta $_.PathName
    [PSCustomObject]@{
        name            = $_.Name
        display_name    = $_.DisplayName
        status          = if ($_.State) { $_.State.ToLower() } else { 'unknown' }
        start_mode      = if ($_.StartMode) { $_.StartMode.ToLower() } else { $null }
        version         = $meta.version
        vendor          = $meta.vendor
        executable_path = $_.PathName
        account         = $_.StartName
        pid             = if ($_.ProcessId -and [int]$_.ProcessId -gt 0) { [int]$_.ProcessId } else { $null }
    }
})
$items | ConvertTo-Json -Compress
"""


def fetch_services_windows() -> list[SystemService]:
    """Collect installed Windows services with status, startup mode, PE version, vendor, path, and PID."""
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-Command", _WINDOWS_SERVICES_PS],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=False,
    )

    raw = (proc.stdout or "").strip()
    if not raw:
        return []

    parsed = json.loads(raw)
    if isinstance(parsed, dict):
        parsed = [parsed]

    results: list[SystemService] = []
    for row in parsed:
        name = str(row.get("name") or "").strip()
        if not name:
            continue
        results.append(
            SystemService(
                name=name,
                display_name=(row.get("display_name") or "").strip() or None,
                status=str(row.get("status") or "unknown").lower(),
                start_mode=(row.get("start_mode") or "").strip().lower() or None,
                version=(row.get("version") or "").strip() or None,
                vendor=(row.get("vendor") or "").strip() or None,
                executable_path=(row.get("executable_path") or "").strip() or None,
                account=(row.get("account") or "").strip() or None,
                pid=int(row["pid"]) if row.get("pid") is not None else None,
            )
        )
    return results
