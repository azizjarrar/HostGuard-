"""Strict target allowlist guard for on-demand HostGuard peer probing."""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path

DEFAULT_NETWORK_MAP_PATH = Path("data/network_map.json")


def _same_local_ipv6_prefix(ip: ipaddress.IPv6Address, interfaces: list[dict]) -> bool:
    """Return True if an IPv6 address shares a /64 LAN prefix with one of this host's active interfaces."""
    for iface in interfaces:
        if not isinstance(iface, dict):
            continue
        for raw_v6 in iface.get("ipv6") or []:
            text = str(raw_v6 or "").strip().split("%")[0]
            if not text:
                continue
            try:
                host_ip = ipaddress.ip_address(text)
            except ValueError:
                continue
            if isinstance(host_ip, ipaddress.IPv6Address) and not host_ip.is_link_local:
                net = ipaddress.IPv6Network((host_ip, 64), strict=False)
                if ip in net:
                    return True
    return False


def validate_peer_target(
    raw_ip: str,
    *,
    network_map_path: Path | str = DEFAULT_NETWORK_MAP_PATH,
    require_in_map: bool = True,
) -> str:
    """Validate that a target is a single local LAN peer IP.

    - Always rejects loopback, multicast, and unspecified addresses.
    - IPv4: allows private or link-local addresses only.
    - IPv6: allows private, link-local, or same-/64 SLAAC global addresses on this host's LAN
      (strictly when already discovered in data/network_map.json).
    """
    text = str(raw_ip or "").strip().split("%")[0]
    if not text:
        raise ValueError("Target IP address is required.")

    try:
        ip = ipaddress.ip_address(text)
    except ValueError as exc:
        raise ValueError(f"Invalid IP address: '{text}'.") from exc

    if ip.is_loopback or ip.is_multicast or ip.is_unspecified:
        raise ValueError(f"Target IP '{ip}' is loopback, multicast, or unspecified and cannot be probed.")

    interfaces: list[dict] = []
    known_ips: set[str] = set()
    if require_in_map:
        path = Path(network_map_path)
        if not path.is_file():
            raise ValueError("data/network_map.json not found — run a passive network scan first.")
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"Could not read data/network_map.json: {exc}") from exc

        interfaces = [i for i in (data.get("interfaces") or []) if isinstance(i, dict)]
        for dev in data.get("devices") or []:
            if not isinstance(dev, dict):
                continue
            dip = str(dev.get("ip") or "").strip().split("%")[0]
            if dip:
                try:
                    known_ips.add(str(ipaddress.ip_address(dip)))
                except ValueError:
                    continue

    normalized = str(ip)
    is_local_v6_slaac = (
        isinstance(ip, ipaddress.IPv6Address)
        and require_in_map
        and _same_local_ipv6_prefix(ip, interfaces)
    )
    if not (ip.is_private or ip.is_link_local or is_local_v6_slaac):
        raise ValueError(
            f"Refusing to probe non-private IP '{ip}'. On-demand probes are restricted to local LAN/private peers only."
        )

    if require_in_map and normalized not in known_ips:
        raise ValueError(
            f"IP '{normalized}' is not in the discovered devices list (data/network_map.json)."
        )

    return normalized
