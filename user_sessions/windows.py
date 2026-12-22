"""Windows active user-sessions & local Administrators collector via PowerShell (stdlib only)."""

from __future__ import annotations

import json
import subprocess

from user_sessions.models import (
    PrivilegedUser,
    UserSession,
    UserSessionsSnapshot,
    compute_hygiene_flags,
)

_WINDOWS_SESSIONS_PS = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$sessions = @()
$quser = Get-Command quser.exe -ErrorAction SilentlyContinue
if ($quser) {
    $lines = & quser.exe 2>$null
    if ($lines -and $lines.Count -gt 1) {
        for ($i = 1; $i -lt $lines.Count; $i++) {
            $raw = ($lines[$i] -replace '^\s*>?', '').Trim()
            if (-not $raw) { continue }
            $parts = $raw -split '\s{2,}'
            if ($parts.Count -ge 4) {
                $user = $parts[0]
                if ($parts.Count -ge 6) {
                    $term  = $parts[1]
                    $state = $parts[3]
                    $logon = $parts[5]
                } elseif ($parts.Count -eq 5) {
                    $term  = $null
                    $state = $parts[2]
                    $logon = $parts[4]
                } else {
                    $term  = $null
                    $state = $parts[2]
                    $logon = $parts[3]
                }
                $sessions += [PSCustomObject]@{
                    username    = $user
                    terminal    = $term
                    source_host = if ($term -and $term -match 'rdp') { 'rdp' } else { 'local' }
                    state       = $state.ToLower()
                    login_time  = $logon
                }
            }
        }
    }
}

if ($sessions.Count -eq 0) {
    $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
    if ($cs -and $cs.UserName) {
        $sessions += [PSCustomObject]@{
            username    = $cs.UserName
            terminal    = 'console'
            source_host = 'local'
            state       = 'active'
            login_time  = $null
        }
    }
}

$admins = @{}
try {
    $adminSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
    $adminGrp = ($adminSid.Translate([System.Security.Principal.NTAccount]).Value -split '\\')[-1]
    $netOut = & net.exe localgroup "$adminGrp" 2>$null
    $inMembers = $false
    foreach ($line in $netOut) {
        $t = $line.Trim()
        if ($t -match '^-{5,}$') { $inMembers = $true; continue }
        if (-not $inMembers -or -not $t) { continue }
        if ($t -match 'completed successfully|ex.cut.e avec succ') { break }
        $short = ($t -split '\\')[-1]
        if ($short) { $admins[$short.ToLower()] = $true }
    }
} catch {
}

$cimUsers = @{}
try {
    Get-CimInstance Win32_UserAccount -Filter "LocalAccount = True" -ErrorAction SilentlyContinue | ForEach-Object {
        $cimUsers[$_.Name.ToLower()] = $_
    }
} catch {
}

function Format-IsoUtc($dt) {
    if ($null -eq $dt) { return $null }
    try { return ([datetime]$dt).ToUniversalTime().ToString('o') } catch { return $null }
}

$users = @()
try {
    Get-LocalUser -ErrorAction Stop | ForEach-Object {
        $key = $_.Name.ToLower()
        $isAdmin = $admins.ContainsKey($key)
        if ($isAdmin -or $_.Enabled) {
            $cim = $cimUsers[$key]
            $neverExpires = $null
            $lockedOut = $null
            if ($cim) {
                $neverExpires = -not [bool]$cim.PasswordExpires
                $lockedOut = [bool]$cim.Lockout
            } elseif ($null -eq $_.PasswordExpires) {
                $neverExpires = $true
            }
            $pwdExpStr = if ($neverExpires -eq $true) { 'never' } else { Format-IsoUtc $_.PasswordExpires }
            $users += [PSCustomObject]@{
                username               = $_.Name
                groups                 = if ($isAdmin) { @('Administrators') } else { @() }
                enabled                = [bool]$_.Enabled
                shell_or_desc          = $_.Description
                last_logon             = Format-IsoUtc $_.LastLogon
                password_last_set      = Format-IsoUtc $_.PasswordLastSet
                password_expires       = $pwdExpStr
                password_never_expires = $neverExpires
                password_required      = [bool]$_.PasswordRequired
                locked_out             = $lockedOut
            }
        }
    }
} catch {
}

[PSCustomObject]@{
    active_sessions  = $sessions
    privileged_users = $users
} | ConvertTo-Json -Depth 4 -Compress
"""


def _as_list(value: object) -> list[dict]:
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    if isinstance(value, dict):
        return [value]
    return []


def _opt_bool(value: object) -> bool | None:
    if isinstance(value, bool):
        return value
    return None


def fetch_user_sessions_windows() -> UserSessionsSnapshot:
    """Collect active Windows user sessions and local Administrator / enabled accounts with hygiene flags."""
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-Command", _WINDOWS_SESSIONS_PS],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
        check=False,
    )

    raw = (proc.stdout or "").strip()
    data = json.loads(raw) if raw else {}

    sessions = [
        UserSession(
            username=str(s.get("username") or "").strip(),
            terminal=(s.get("terminal") or "").strip() or None,
            source_host=(s.get("source_host") or "local").strip() or "local",
            state=str(s.get("state") or "active").lower(),
            login_time=(s.get("login_time") or "").strip() or None,
        )
        for s in _as_list(data.get("active_sessions"))
        if str(s.get("username") or "").strip()
    ]

    active_names = {s.username.split("\\")[-1].lower() for s in sessions}
    users: list[PrivilegedUser] = []
    for u in _as_list(data.get("privileged_users")):
        uname = str(u.get("username") or "").strip()
        if not uname:
            continue
        raw_groups = u.get("groups")
        if isinstance(raw_groups, list):
            groups = [str(g) for g in raw_groups if g]
        elif isinstance(raw_groups, str) and raw_groups:
            groups = [raw_groups]
        else:
            groups = []

        enabled = bool(u.get("enabled", False))
        last_logon = (u.get("last_logon") or "").strip() or None
        password_last_set = (u.get("password_last_set") or "").strip() or None
        password_expires = (u.get("password_expires") or "").strip() or None
        password_never_expires = _opt_bool(u.get("password_never_expires"))
        password_required = _opt_bool(u.get("password_required"))
        locked_out = _opt_bool(u.get("locked_out"))

        hygiene_flags = compute_hygiene_flags(
            enabled=enabled,
            groups=groups,
            password_required=password_required,
            password_never_expires=password_never_expires,
            password_expires=password_expires,
            locked_out=locked_out,
            last_logon=last_logon or ("active" if uname.lower() in active_names else None),
        )

        users.append(
            PrivilegedUser(
                username=uname,
                groups=groups,
                enabled=enabled,
                shell_or_desc=(u.get("shell_or_desc") or "").strip() or None,
                last_logon=last_logon,
                password_last_set=password_last_set,
                password_expires=password_expires,
                password_never_expires=password_never_expires,
                password_required=password_required,
                locked_out=locked_out,
                hygiene_flags=hygiene_flags,
            )
        )

    users.sort(key=lambda u: (not bool(u.groups), not u.enabled, u.username.lower()))
    return UserSessionsSnapshot(
        os="windows",
        active_sessions=sessions,
        privileged_users=users,
    )
