"""Windows Firewall collector via PowerShell NetSecurity cmdlets (stdlib only, UTF-8 safe)."""

from __future__ import annotations

import json
import subprocess

from firewall.models import FirewallProfile, FirewallRule, FirewallSnapshot

_WINDOWS_FIREWALL_PS = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$profiles = @()
$warnings = @()
$rules = @()

try {
    $fw = New-Object -ComObject HNetCfg.FwPolicy2 -ErrorAction Stop

    $profDefs = @(
        @{ id = 1; name = 'Domain' },
        @{ id = 2; name = 'Private' },
        @{ id = 4; name = 'Public' }
    )
    foreach ($pd in $profDefs) {
        $enabled = [bool]$fw.FirewallEnabled($pd.id)
        $defIn  = if ($fw.DefaultInboundAction($pd.id) -eq 1) { 'allow' } else { 'block' }
        $defOut = if ($fw.DefaultOutboundAction($pd.id) -eq 1) { 'allow' } else { 'block' }
        $profiles += [PSCustomObject]@{
            name             = $pd.name
            enabled          = $enabled
            default_inbound  = $defIn
            default_outbound = $defOut
        }
    }

    $protoNames = @{
        1   = 'icmpv4'
        2   = 'igmp'
        6   = 'tcp'
        17  = 'udp'
        47  = 'gre'
        58  = 'icmpv6'
        256 = 'any'
    }

    foreach ($r in $fw.Rules) {
        if (-not $r.Enabled -or $r.Direction -ne 1) { continue }

        $pNum = [int]$r.Protocol
        $proto = if ($protoNames.ContainsKey($pNum)) { $protoNames[$pNum] } else { [string]$pNum }
        $act = if ($r.Action -eq 1) { 'allow' } elseif ($r.Action -eq 0) { 'block' } else { 'other' }
        $lport = if ($r.LocalPorts -and $r.LocalPorts -ne '*') { [string]$r.LocalPorts } else { 'any' }
        $raddr = if ($r.RemoteAddresses -and $r.RemoteAddresses -ne '*') { [string]$r.RemoteAddresses } else { 'Any' }
        $prog  = if ($r.ApplicationName -and $r.ApplicationName -ne '*') { [string]$r.ApplicationName } else { '' }

        $mask = [int]$r.Profiles
        if ($mask -eq 2147483647 -or ($mask -band 7) -eq 7) {
            $prof = 'Any'
        } else {
            $pList = @()
            if ($mask -band 1) { $pList += 'Domain' }
            if ($mask -band 2) { $pList += 'Private' }
            if ($mask -band 4) { $pList += 'Public' }
            $prof = if ($pList.Count -gt 0) { $pList -join ', ' } else { 'Any' }
        }

        $rules += [PSCustomObject]@{
            name           = [string]$r.Name
            action         = $act
            direction      = 'inbound'
            protocol       = $proto
            local_port     = $lport
            remote_address = $raddr
            program        = $prog
            profile        = $prof
            enabled        = $true
        }
    }
} catch {
    $warnings += "Could not read all inbound firewall rules via HNetCfg.FwPolicy2 (run as Administrator for full rule visibility)."
}

[PSCustomObject]@{
    profiles = $profiles
    rules    = $rules
    warnings = $warnings
} | ConvertTo-Json -Depth 4 -Compress
"""


def _as_list(value: object) -> list:
    if isinstance(value, list):
        return value
    if value is None:
        return []
    return [value]


def _normalize_action(raw: object) -> str:
    val = str(raw or "").strip().lower()
    if val in ("allow", "block", "drop", "reject"):
        return val
    return val or "other"


def fetch_firewall_windows() -> FirewallSnapshot:
    """Collect Windows Firewall profiles and enabled inbound rules via PowerShell."""
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-Command", _WINDOWS_FIREWALL_PS],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=False,
    )

    raw = (proc.stdout or "").strip()
    data = json.loads(raw) if raw else {}

    profiles: list[FirewallProfile] = []
    for item in _as_list(data.get("profiles")):
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        if not name:
            continue
        profiles.append(
            FirewallProfile(
                name=name,
                enabled=bool(item.get("enabled", False)),
                default_inbound=str(item.get("default_inbound") or "unknown").lower(),
                default_outbound=str(item.get("default_outbound") or "unknown").lower(),
            )
        )

    rules: list[FirewallRule] = []
    for item in _as_list(data.get("rules")):
        if not isinstance(item, dict):
            continue
        rules.append(
            FirewallRule(
                name=str(item.get("name") or "Unnamed rule").strip(),
                action=_normalize_action(item.get("action")),
                direction="inbound",
                protocol=str(item.get("protocol") or "any").lower(),
                local_port=str(item.get("local_port") or "any"),
                remote_address=str(item.get("remote_address") or "any"),
                program=str(item.get("program") or ""),
                profile=str(item.get("profile") or "Any"),
                enabled=bool(item.get("enabled", True)),
            )
        )

    rules.sort(key=lambda r: (r.action != "allow", r.local_port == "any", r.name.lower()))
    warnings = [str(w) for w in _as_list(data.get("warnings")) if str(w).strip()]
    any_enabled = any(p.enabled for p in profiles)
    if profiles and not any_enabled:
        warnings.append("All Windows Firewall profiles are currently disabled.")

    return FirewallSnapshot(
        os="windows",
        backend="windows_firewall",
        any_enabled=any_enabled,
        profiles=profiles,
        inbound_rules=rules,
        warnings=warnings,
    )
