"""Linux network topology & neighbor discovery via `ip -j` / `/proc/net/arp` (stdlib only)."""

from __future__ import annotations

import json
import shutil
import socket
import subprocess
from pathlib import Path

from network_map.models import NetworkDevice, NetworkInterface, NetworkMapSnapshot
from network_map.vendors import (
    classify_device_role,
    classify_interface_scope,
    find_matching_subnet,
    guess_vendor_from_mac,
    normalize_mac,
)


def _run_json_cmd(args: list[str], timeout: int = 8) -> list[dict]:
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return []
        parsed = json.loads(proc.stdout)
        return parsed if isinstance(parsed, list) else []
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return []


def _read_dns_servers() -> list[str]:
    servers: list[str] = []
    try:
        for raw in Path("/etc/resolv.conf").read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.strip()
            if line.startswith("nameserver "):
                val = line.split(None, 1)[1].strip()
                if val:
                    servers.append(val)
    except OSError:
        pass
    return servers


def _read_proc_arp() -> list[dict]:
    entries: list[dict] = []
    try:
        lines = Path("/proc/net/arp").read_text(encoding="utf-8", errors="replace").splitlines()
        for raw in lines[1:]:
            parts = raw.split()
            if len(parts) < 6:
                continue
            entries.append({
                "dst": parts[0],
                "lladdr": parts[3],
                "dev": parts[5],
                "state": ["REACHABLE"] if parts[2] != "0x0" else ["INCOMPLETE"],
            })
    except OSError:
        pass
    return entries


def fetch_network_map_linux() -> NetworkMapSnapshot:
    """Collect Linux interfaces, default gateway, subnets, and ARP/neighbor devices."""
    hostname = socket.gethostname()
    dns_servers = _read_dns_servers()
    warnings: list[str] = []

    raw_routes = _run_json_cmd(["ip", "-j", "route", "show", "default"]) if shutil.which("ip") else []
    default_gw: str | None = None
    default_dev: str | None = None
    gateway_by_dev: dict[str, str] = {}
    gateway_set: set[str] = set()
    for r in raw_routes:
        gw = str(r.get("gateway") or "").strip()
        dev = str(r.get("dev") or "").strip()
        if gw:
            gateway_set.add(gw)
            if dev and dev not in gateway_by_dev:
                gateway_by_dev[dev] = gw
            if default_gw is None:
                default_gw = gw
                default_dev = dev or None

    raw_addrs = _run_json_cmd(["ip", "-j", "addr"]) if shutil.which("ip") else []
    if not raw_addrs:
        warnings.append("Could not query `ip -j addr`; ensure iproute2 is installed.")

    interfaces: list[NetworkInterface] = []
    all_subnets: list[str] = []
    local_ips: set[str] = set()
    primary_ip: str | None = None
    primary_iface: str | None = None

    for item in raw_addrs:
        alias = str(item.get("ifname") or "").strip()
        if not alias:
            continue
        oper = str(item.get("operstate") or "unknown").lower()
        status = "up" if oper in ("up", "unknown") else "down"
        mac = normalize_mac(item.get("address"))
        ipv4: list[str] = []
        ipv6: list[str] = []
        subnets: list[str] = []

        for ai in item.get("addr_info") or []:
            if not isinstance(ai, dict):
                continue
            local = str(ai.get("local") or "").strip()
            plen = ai.get("prefixlen")
            fam = str(ai.get("family") or "").lower()
            if not local:
                continue
            local_ips.add(local)
            if fam == "inet":
                ipv4.append(local)
                if plen is not None:
                    subnets.append(f"{local}/{plen}")
            elif fam == "inet6":
                ipv6.append(local)

        all_subnets.extend(subnets)
        is_def = default_dev == alias
        if is_def and ipv4:
            primary_ip = ipv4[0]
            primary_iface = alias

        scope = classify_interface_scope(alias, str(item.get("link_type") or ""), ipv4)
        interfaces.append(
            NetworkInterface(
                name=alias,
                alias=alias,
                description=str(item.get("link_type") or alias),
                mac=mac,
                status=status,
                scope=scope,
                ipv4=ipv4,
                ipv6=ipv6,
                subnets=subnets,
                gateway=gateway_by_dev.get(alias),
                dns_servers=dns_servers if is_def else [],
                is_default_route=is_def,
            )
        )

    if primary_ip is None:
        for iface in interfaces:
            if iface.status == "up" and iface.scope != "loopback" and iface.ipv4:
                primary_ip = iface.ipv4[0]
                primary_iface = iface.alias
                break

    raw_neigh = _run_json_cmd(["ip", "-j", "neigh"]) if shutil.which("ip") else []
    if not raw_neigh:
        raw_neigh = _read_proc_arp()

    devices: list[NetworkDevice] = []
    seen_keys: set[tuple[str, str]] = set()
    for n in raw_neigh:
        ip_clean = str(n.get("dst") or "").strip().split("%")[0]
        dev = str(n.get("dev") or "").strip()
        if not ip_clean or ip_clean in local_ips or ip_clean.startswith("127.") or ip_clean == "::1":
            continue
        key = (ip_clean, dev)
        if key in seen_keys:
            continue
        seen_keys.add(key)

        states = n.get("state") or []
        state = str(states[0] if isinstance(states, list) and states else states or "unknown").lower()
        if state == "failed":
            continue
        mac = normalize_mac(n.get("lladdr"))
        ip_ver = 6 if ":" in ip_clean else 4
        role = classify_device_role(ip_clean, gateway_set, mac)
        subnet = find_matching_subnet(ip_clean, all_subnets)
        comm = "multicast_only" if role in ("multicast", "broadcast") else (
            "bidirectional" if role == "gateway" else ("local_subnet" if subnet else "unknown")
        )
        devices.append(
            NetworkDevice(
                ip=ip_clean,
                ip_version=ip_ver,
                mac=mac,
                hostname=None,
                vendor_hint=guess_vendor_from_mac(mac) if role in ("gateway", "peer") else role.title(),
                interface_alias=dev,
                subnet=subnet,
                role=role,
                state=state,
                can_talk_to_host=comm,
                is_active=state in ("reachable", "permanent", "delay", "probe") or role == "gateway",
            )
        )

    role_order = {"gateway": 0, "peer": 1, "broadcast": 2, "multicast": 3}
    devices.sort(key=lambda d: (role_order.get(d.role, 9), not d.is_active, d.ip_version, d.ip))
    interfaces.sort(key=lambda i: (not i.is_default_route, i.status != "up", i.scope == "loopback", i.alias.lower()))

    return NetworkMapSnapshot(
        os="linux",
        hostname=hostname,
        primary_ip=primary_ip,
        primary_interface=primary_iface,
        default_gateway=default_gw,
        interfaces=interfaces,
        devices=devices,
        warnings=warnings,
    )
