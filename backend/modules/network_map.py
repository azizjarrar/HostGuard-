"""API handler for Network Map & Communication Visibility page.

Reads data/network_map.json and enriches strictly in memory (read-only) with
data/open_ports.json and data/firewall.json so all three collector modules remain
100% independent.
"""

from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Any

from backend.modules.common import DEFAULT_DATA_DIR, build_snapshot_payload, read_json_file

SLUG = "network_map_page"


def _port_applies_to_interface(bind_addr: str, iface_ipv4: set[str], iface_ipv6: set[str]) -> bool:
    addr = str(bind_addr or "").strip().lower().split("%")[0]
    if not addr:
        return False
    if addr in ("0.0.0.0", "::", "*"):
        return True
    return addr in iface_ipv4 or addr in iface_ipv6


def _is_loopback_addr(bind_addr: str) -> bool:
    addr = str(bind_addr or "").strip().lower().split("%")[0]
    return addr in ("localhost", "::1") or addr.startswith("127.")


def _classify_port_scope(bind_addr: str) -> str:
    addr = str(bind_addr or "").strip().lower().split("%")[0]
    if _is_loopback_addr(addr):
        return "local"
    if addr in ("0.0.0.0", "::", "*"):
        return "public"
    try:
        ip = ipaddress.ip_address(addr)
        if ip.is_private or ip.is_link_local:
            return "lan"
        return "public"
    except ValueError:
        return "public"


def _build_communication_extras(data_dir: Path, net_data: dict[str, Any] | None) -> dict[str, Any]:
    ports_data, _ = read_json_file(data_dir / "open_ports.json")
    fw_data, _ = read_json_file(data_dir / "firewall.json")

    ports_list = (ports_data.get("open_ports") if isinstance(ports_data, dict) else []) or []
    if not isinstance(ports_list, list):
        ports_list = []

    fw_enabled = bool(fw_data.get("any_enabled")) if isinstance(fw_data, dict) else None
    fw_backend = str(fw_data.get("backend") or "unknown") if isinstance(fw_data, dict) else None
    fw_allow_count = int(fw_data.get("total_inbound_allow_rules", 0)) if isinstance(fw_data, dict) else 0
    fw_any_remote = int(fw_data.get("total_open_remote_allow_rules", 0)) if isinstance(fw_data, dict) else 0

    local_only = 0
    lan_bound = 0
    wildcard_bound = 0
    for p in ports_list:
        if not isinstance(p, dict):
            continue
        scope = _classify_port_scope(str(p.get("address") or ""))
        if scope == "local":
            local_only += 1
        elif scope == "lan":
            lan_bound += 1
        else:
            wildcard_bound += 1

    # Per-interface reachable listening ports summary
    interface_reachability: list[dict[str, Any]] = []
    if isinstance(net_data, dict):
        for iface in (net_data.get("interfaces") or []):
            if not isinstance(iface, dict):
                continue
            alias = str(iface.get("alias") or "")
            status = str(iface.get("status") or "unknown")
            scope = str(iface.get("scope") or "lan")
            v4 = {str(ip).lower() for ip in (iface.get("ipv4") or [])}
            v6 = {str(ip).lower().split("%")[0] for ip in (iface.get("ipv6") or [])}

            matched_ports: list[dict[str, Any]] = []
            seen: set[tuple[str, int]] = set()
            if status in ("up", "unknown") and scope != "loopback":
                for p in ports_list:
                    if not isinstance(p, dict):
                        continue
                    addr = str(p.get("address") or "")
                    if _is_loopback_addr(addr):
                        continue
                    if not _port_applies_to_interface(addr, v4, v6):
                        continue
                    proto = str(p.get("protocol") or "").upper()
                    port_num = int(p.get("port") or 0)
                    key = (proto, port_num)
                    if key in seen:
                        continue
                    seen.add(key)
                    matched_ports.append({
                        "protocol": proto,
                        "port": port_num,
                        "process": str(p.get("process_name") or ""),
                        "bind": addr,
                    })
            matched_ports.sort(key=lambda x: (x["port"], x["protocol"]))

            peer_count = sum(
                1
                for d in (net_data.get("devices") or [])
                if isinstance(d, dict)
                and d.get("interface_alias") == alias
                and d.get("role") in ("gateway", "peer")
            )

            interface_reachability.append({
                "alias": alias,
                "scope": scope,
                "status": status,
                "ipv4": list(iface.get("ipv4") or []),
                "gateway": iface.get("gateway"),
                "peer_count": peer_count,
                "exposed_port_count": len(matched_ports),
                "sample_ports": matched_ports[:8],
                "all_ports": matched_ports,
            })

    return {
        "communication": {
            "open_ports_available": isinstance(ports_data, dict),
            "firewall_available": isinstance(fw_data, dict),
            "firewall_enabled": fw_enabled,
            "firewall_backend": fw_backend,
            "firewall_allow_rules": fw_allow_count,
            "firewall_any_remote_allow": fw_any_remote,
            "ports_total": len(ports_list),
            "ports_local_only": local_only,
            "ports_lan_bound": lan_bound,
            "ports_wildcard_or_public": wildcard_bound,
            "interfaces": interface_reachability,
        }
    }


def load_payload(data_dir: Path | str = DEFAULT_DATA_DIR) -> dict[str, Any]:
    base = Path(data_dir)
    payload = build_snapshot_payload(
        slug=SLUG,
        filename="network_map.json",
        title="Network Map & Visibility",
        subtitle="Devices this host can see, local network interfaces, gateways, and how peers can communicate with this host.",
        schedule="Every 15 minutes",
        data_dir=base,
    )
    extras = _build_communication_extras(base, payload.get("data"))
    probes_raw, _ = read_json_file(base / "peer_probes.json")
    probes_map = probes_raw.get("probes") if isinstance(probes_raw, dict) else {}
    extras["peer_probes"] = probes_map if isinstance(probes_map, dict) else {}
    payload["extras"] = extras
    return payload
