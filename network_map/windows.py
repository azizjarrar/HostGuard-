"""Windows network topology & neighbor discovery via PowerShell (stdlib only, UTF-8 safe)."""

from __future__ import annotations

import concurrent.futures
import json
import socket
import subprocess

from network_map.models import NetworkDevice, NetworkInterface, NetworkMapSnapshot
from network_map.vendors import (
    classify_device_role,
    classify_interface_scope,
    find_matching_subnet,
    guess_vendor_from_mac,
    normalize_mac,
)

_WINDOWS_NETMAP_PS = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$adapterMap = @{}
try {
    Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object {
        $adapterMap[[int]$_.ifIndex] = $_
    }
} catch {}

$defaultGw = $null
$defaultIdx = $null
try {
    $defRoute = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
        Sort-Object RouteMetric, InterfaceMetric |
        Select-Object -First 1
    if ($defRoute) {
        $defaultGw = [string]$defRoute.NextHop
        $defaultIdx = [int]$defRoute.ifIndex
    }
} catch {}

$interfaces = @()
try {
    Get-NetIPConfiguration -ErrorAction Stop | ForEach-Object {
        $ifIdx = [int]$_.InterfaceIndex
        $ad = $adapterMap[$ifIdx]
        if (-not $ad -and $_.NetAdapter) { $ad = $_.NetAdapter }
        $rawStatus = if ($ad -and $ad.Status) { ([string]$ad.Status).ToLower() } else { '' }
        $status = if ($rawStatus -eq 'up') {
            'up'
        } elseif ($rawStatus -in @('disconnected', 'disabled', 'not present')) {
            'down'
        } elseif ($_.IPv4DefaultGateway) {
            'up'
        } else {
            'unknown'
        }
        $mac = if ($ad -and $ad.MacAddress) { [string]$ad.MacAddress } else { '' }
        $v4 = @($_.IPv4Address | Where-Object { $_ -and $_.IPAddress } | ForEach-Object { [string]$_.IPAddress })
        $v6 = @($_.IPv6Address | Where-Object { $_ -and $_.IPAddress } | ForEach-Object { [string]$_.IPAddress })
        $subnets = @()
        foreach ($ipObj in @($_.IPv4Address)) {
            if ($ipObj -and $ipObj.IPAddress -and $ipObj.PrefixLength) {
                $subnets += "$($ipObj.IPAddress)/$($ipObj.PrefixLength)"
            }
        }
        $gw = if ($_.IPv4DefaultGateway -and $_.IPv4DefaultGateway.NextHop) {
            [string](@($_.IPv4DefaultGateway.NextHop)[0])
        } else {
            $null
        }
        $dns = @($_.DNSServer.ServerAddresses | Where-Object { $_ } | ForEach-Object { [string]$_ })

        $interfaces += [PSCustomObject]@{
            name             = if ($_.InterfaceDescription) { [string]$_.InterfaceDescription } else { [string]$_.InterfaceAlias }
            alias            = [string]$_.InterfaceAlias
            description      = [string]$_.InterfaceDescription
            mac              = $mac
            status           = $status
            ipv4             = $v4
            ipv6             = $v6
            subnets          = $subnets
            gateway          = $gw
            dns_servers      = $dns
            is_default_route = ($defaultIdx -ne $null -and $ifIdx -eq $defaultIdx)
        }
    }
} catch {}

$neighbors = @()
try {
    Get-NetNeighbor -ErrorAction Stop | Where-Object {
        $_.State -notin @('Unreachable')
    } | ForEach-Object {
        $neighbors += [PSCustomObject]@{
            ip              = [string]$_.IPAddress
            address_family  = [string]$_.AddressFamily
            mac             = [string]$_.LinkLayerAddress
            interface_alias = [string]$_.InterfaceAlias
            state           = ([string]$_.State).ToLower()
        }
    }
} catch {}

[PSCustomObject]@{
    hostname          = $env:COMPUTERNAME
    default_gateway   = $defaultGw
    interfaces        = $interfaces
    neighbors         = $neighbors
} | ConvertTo-Json -Depth 5 -Compress
"""


def _as_list(value: object) -> list:
    if isinstance(value, list):
        return value
    if value is None:
        return []
    return [value]


def _resolve_hostname(ip_addr: str) -> str | None:
    try:
        host, _aliases, _addrs = socket.gethostbyaddr(ip_addr)
        return host.strip() or None
    except OSError:
        return None


def _bulk_resolve_hostnames(ips: list[str], max_hosts: int = 16) -> dict[str, str]:
    targets = ips[:max_hosts]
    if not targets:
        return {}
    old_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(0.6)
    resolved: dict[str, str] = {}
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            future_map = {pool.submit(_resolve_hostname, ip): ip for ip in targets}
            for fut in concurrent.futures.as_completed(future_map, timeout=2.5):
                ip = future_map[fut]
                try:
                    name = fut.result()
                    if name and name != ip:
                        resolved[ip] = name
                except Exception:  # noqa: BLE001
                    continue
    except Exception:  # noqa: BLE001
        pass
    finally:
        socket.setdefaulttimeout(old_timeout)
    return resolved


def fetch_network_map_windows() -> NetworkMapSnapshot:
    """Collect Windows network interfaces, routes, gateways, and ARP/neighbor devices."""
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-Command", _WINDOWS_NETMAP_PS],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=25,
        check=False,
    )

    raw = (proc.stdout or "").strip()
    data = json.loads(raw) if raw else {}
    hostname = str(data.get("hostname") or socket.gethostname()).strip()
    default_gw = (str(data.get("default_gateway") or "").strip()) or None

    interfaces: list[NetworkInterface] = []
    all_subnets: list[str] = []
    local_ips: set[str] = set()
    gateway_set: set[str] = set()
    if default_gw:
        gateway_set.add(default_gw)

    primary_ip: str | None = None
    primary_iface: str | None = None

    for item in _as_list(data.get("interfaces")):
        if not isinstance(item, dict):
            continue
        alias = str(item.get("alias") or "").strip()
        desc = str(item.get("description") or "").strip()
        ipv4 = [str(ip).strip() for ip in _as_list(item.get("ipv4")) if str(ip).strip()]
        ipv6 = [str(ip).strip() for ip in _as_list(item.get("ipv6")) if str(ip).strip()]
        subnets = [str(s).strip() for s in _as_list(item.get("subnets")) if str(s).strip()]
        gw = (str(item.get("gateway") or "").strip()) or None
        dns = [str(d).strip() for d in _as_list(item.get("dns_servers")) if str(d).strip()]
        is_def = bool(item.get("is_default_route", False))

        if gw:
            gateway_set.add(gw)
        local_ips.update(ipv4)
        local_ips.update(ip.split("%")[0] for ip in ipv6)
        all_subnets.extend(subnets)

        if is_def and ipv4:
            primary_ip = ipv4[0]
            primary_iface = alias

        scope = classify_interface_scope(alias, desc, ipv4)
        interfaces.append(
            NetworkInterface(
                name=str(item.get("name") or alias),
                alias=alias,
                description=desc,
                mac=normalize_mac(item.get("mac")),
                status=str(item.get("status") or "unknown").lower(),
                scope=scope,
                ipv4=ipv4,
                ipv6=ipv6,
                subnets=subnets,
                gateway=gw,
                dns_servers=dns,
                is_default_route=is_def,
            )
        )

    if primary_ip is None:
        for iface in interfaces:
            if iface.status == "up" and iface.scope != "loopback" and iface.ipv4:
                primary_ip = iface.ipv4[0]
                primary_iface = iface.alias
                break

    interfaces.sort(key=lambda i: (not i.is_default_route, i.status != "up", i.scope == "loopback", i.alias.lower()))

    raw_devices: list[tuple[str, int, str, str, str, str]] = []
    seen_keys: set[tuple[str, str]] = set()
    to_resolve: list[str] = []

    for item in _as_list(data.get("neighbors")):
        if not isinstance(item, dict):
            continue
        ip_raw = str(item.get("ip") or "").strip()
        if not ip_raw:
            continue
        ip_clean = ip_raw.split("%")[0]
        if ip_clean in local_ips or ip_clean.startswith("127.") or ip_clean == "::1":
            continue
        alias = str(item.get("interface_alias") or "").strip()
        key = (ip_clean, alias)
        if key in seen_keys:
            continue
        seen_keys.add(key)

        ip_ver = 6 if ":" in ip_clean else 4
        mac = normalize_mac(item.get("mac"))
        state = str(item.get("state") or "unknown").lower()
        role = classify_device_role(ip_clean, gateway_set, mac)
        raw_devices.append((ip_clean, ip_ver, mac, alias, role, state))

        if role in ("gateway", "peer") and ip_ver == 4:
            to_resolve.append(ip_clean)

    hostname_map = _bulk_resolve_hostnames(to_resolve)

    devices: list[NetworkDevice] = []
    for ip_clean, ip_ver, mac, alias, role, state in raw_devices:
        subnet = find_matching_subnet(ip_clean, all_subnets)
        if role in ("multicast", "broadcast"):
            comm = "multicast_only"
        elif role == "gateway":
            comm = "bidirectional"
        elif subnet:
            comm = "local_subnet"
        else:
            comm = "unknown"
        is_active = state in ("reachable", "permanent", "delay", "probe") or role == "gateway"
        devices.append(
            NetworkDevice(
                ip=ip_clean,
                ip_version=ip_ver,
                mac=mac,
                hostname=hostname_map.get(ip_clean),
                vendor_hint=guess_vendor_from_mac(mac) if role in ("gateway", "peer") else role.title(),
                interface_alias=alias,
                subnet=subnet,
                role=role,
                state=state,
                can_talk_to_host=comm,
                is_active=is_active,
            )
        )

    role_order = {"gateway": 0, "peer": 1, "broadcast": 2, "multicast": 3}
    devices.sort(key=lambda d: (role_order.get(d.role, 9), not d.is_active, d.ip_version, d.ip))

    return NetworkMapSnapshot(
        os="windows",
        hostname=hostname,
        primary_ip=primary_ip,
        primary_interface=primary_iface,
        default_gateway=default_gw,
        interfaces=interfaces,
        devices=devices,
    )
