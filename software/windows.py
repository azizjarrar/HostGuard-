"""Windows running-software collector using PowerShell Get-Process + PE VersionInfo."""

from __future__ import annotations

import json
import subprocess

from software.models import RunningSoftware

_WINDOWS_SOFTWARE_PS = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$groups = @{}
Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
    $proc = $_
    $exePath = ''
    try { $exePath = $proc.Path } catch {}
    $key = if ($exePath) { $exePath.ToLowerInvariant() } else { "name:" + $proc.ProcessName.ToLowerInvariant() }

    if (-not $groups.ContainsKey($key)) {
        $prodName = $proc.ProcessName
        $version  = ''
        $vendor   = ''
        $exeFile  = $proc.ProcessName
        if ($exePath) {
            $exeFile = [System.IO.Path]::GetFileName($exePath)
            try {
                $vi = (Get-Item -LiteralPath $exePath -ErrorAction Stop).VersionInfo
                if ($vi.ProductName -and $vi.ProductName.Trim()) { $prodName = $vi.ProductName.Trim() }
                if ($vi.ProductVersion -and $vi.ProductVersion.Trim()) {
                    $version = $vi.ProductVersion.Trim()
                } elseif ($vi.FileVersion -and $vi.FileVersion.Trim()) {
                    $version = $vi.FileVersion.Trim()
                }
                if ($vi.CompanyName -and $vi.CompanyName.Trim()) { $vendor = $vi.CompanyName.Trim() }
            } catch {}
        }
        $groups[$key] = [ordered]@{
            name         = $prodName
            executable   = $exeFile
            version      = $version
            vendor       = $vendor
            package_name = ''
            path         = $exePath
            pids         = [System.Collections.Generic.List[int]]::new()
        }
    }
    $groups[$key].pids.Add([int]$proc.Id)
}

$out = @()
foreach ($item in $groups.Values) {
    $out += [PSCustomObject]@{
        name           = $item.name
        executable     = $item.executable
        version        = $item.version
        vendor         = $item.vendor
        package_name   = $item.package_name
        path           = $item.path
        pids           = @($item.pids)
        instance_count = $item.pids.Count
    }
}
$out | ConvertTo-Json -Depth 4 -Compress
"""


def fetch_running_software_windows() -> list[RunningSoftware]:
    """Collect deduplicated running software with names and PE version metadata on Windows."""
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-Command", _WINDOWS_SOFTWARE_PS],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
        check=False,
    )
    raw = (proc.stdout or "").strip()
    if not raw:
        return []

    parsed = json.loads(raw)
    if isinstance(parsed, dict):
        parsed = [parsed]

    results: list[RunningSoftware] = []
    for row in parsed:
        pids = sorted(int(p) for p in (row.get("pids") or []))
        results.append(
            RunningSoftware(
                name=str(row.get("name") or row.get("executable") or "unknown").strip(),
                executable=str(row.get("executable") or "").strip(),
                version=str(row.get("version") or "").strip(),
                vendor=str(row.get("vendor") or "").strip(),
                package_name="",
                path=str(row.get("path") or "").strip(),
                pids=pids,
                instance_count=len(pids) or 1,
            )
        )
    return results
