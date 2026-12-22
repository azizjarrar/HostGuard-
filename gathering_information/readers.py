"""Per-source read-only telemetry extractors for HostGuard data/ files."""

from __future__ import annotations

import json
from collections import deque
from pathlib import Path
from typing import Any

_LOCALHOST_ADDRS = {"127.0.0.1", "::1", "localhost"}
_PRIORITY_PORTS = {
    21, 22, 23, 25, 53, 80, 110, 135, 137, 138, 139, 143, 443, 445,
    1433, 1521, 2375, 2376, 3306, 3389, 5432, 5900, 5985, 5986,
    6379, 8080, 8090, 8443, 9200, 11211, 27017, 33060,
}


def _port_spec_matches(spec: str, target_ports: set[int]) -> bool:
    """Return True if a Windows/Linux port spec (e.g. '3306', '80,443', '5000-5010') matches any target port."""
    for token in str(spec or "").replace(" ", "").split(","):
        if not token:
            continue
        if token.isdigit() and int(token) in target_ports:
            return True
        if "-" in token:
            parts = token.split("-", 1)
            if parts[0].isdigit() and parts[1].isdigit():
                lo, hi = int(parts[0]), int(parts[1])
                if any(lo <= p <= hi for p in target_ports):
                    return True
    return False


def read_json_safe(path: Path) -> dict[str, Any] | None:
    """Safely read a JSON object from disk, returning None if missing or malformed."""
    if not path.is_file():
        return None
    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
        return parsed if isinstance(parsed, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def read_suspicious_logs(logs_path: Path, max_lines: int = 50) -> dict[str, Any] | None:
    """Read the most recent filtered suspicious log lines from data/logs.jsonl."""
    if not logs_path.is_file():
        return None
    recent: deque[str] = deque(maxlen=max_lines)
    try:
        with logs_path.open("r", encoding="utf-8", errors="replace") as handle:
            for raw in handle:
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    record = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                lines = record.get("data", {}).get("lines", [])
                if isinstance(lines, list):
                    for line in lines:
                        recent.append(str(line)[:400])
    except OSError:
        return None

    items = list(recent)
    return {"recent_line_count": len(items), "lines": items}


def read_cve_service_matches(path: Path, max_matches: int = 30) -> dict[str, Any] | None:
    """Extract rich CVE-to-service matches from data/cve_service_match.json."""
    raw = read_json_safe(path)
    if raw is None:
        return None
    return {
        "generated_at": raw.get("generated_at"),
        "total_matches": raw.get("total_matches", 0),
        "high_confidence_matches": raw.get("high_confidence_matches", 0),
        "medium_confidence_matches": raw.get("medium_confidence_matches", 0),
        "matches": [
            {
                "service": m.get("service_name"),
                "display_name": m.get("service_display_name"),
                "version": m.get("service_version"),
                "vendor": m.get("service_vendor"),
                "status": m.get("service_status"),
                "cve_id": m.get("cve_id"),
                "cve_vendor": m.get("cve_vendor"),
                "cve_product": m.get("cve_product"),
                "severity": m.get("severity"),
                "confidence": m.get("match_confidence"),
                "version_verified": m.get("version_verified"),
                "match_reason": m.get("match_reason"),
                "affected_range": m.get("affected_range"),
                "in_cisa_kev": m.get("in_cisa_kev"),
                "known_ransomware": m.get("known_ransomware"),
                "epss": m.get("epss_score"),
                "cvss": m.get("cvss_score"),
                "required_action": m.get("required_action"),
                "description": str(m.get("description") or "")[:240],
            }
            for m in raw.get("matches", [])[:max_matches]
        ],
    }


def read_cve_software_matches(path: Path, max_matches: int = 30) -> dict[str, Any] | None:
    """Extract rich CVE-to-software matches from data/cve_software_match.json."""
    raw = read_json_safe(path)
    if raw is None:
        return None
    return {
        "generated_at": raw.get("generated_at"),
        "total_matches": raw.get("total_matches", 0),
        "high_confidence_matches": raw.get("high_confidence_matches", 0),
        "medium_confidence_matches": raw.get("medium_confidence_matches", 0),
        "matches": [
            {
                "software": m.get("software_name"),
                "executable": m.get("software_executable"),
                "version": m.get("software_version"),
                "vendor": m.get("software_vendor"),
                "cve_id": m.get("cve_id"),
                "cve_vendor": m.get("cve_vendor"),
                "cve_product": m.get("cve_product"),
                "severity": m.get("severity"),
                "confidence": m.get("match_confidence"),
                "version_verified": m.get("version_verified"),
                "match_reason": m.get("match_reason"),
                "affected_range": m.get("affected_range"),
                "in_cisa_kev": m.get("in_cisa_kev"),
                "known_ransomware": m.get("known_ransomware"),
                "epss": m.get("epss_score"),
                "cvss": m.get("cvss_score"),
                "required_action": m.get("required_action"),
                "description": str(m.get("description") or "")[:240],
            }
            for m in raw.get("matches", [])[:max_matches]
        ],
    }


def read_open_ports(path: Path, max_ports: int = 60) -> dict[str, Any] | None:
    """Extract listening ports summary, prioritizing externally bound endpoints."""
    raw = read_json_safe(path)
    if raw is None:
        return None
    all_ports = raw.get("open_ports", [])
    exposed = [p for p in all_ports if str(p.get("address", "")).lower() not in _LOCALHOST_ADDRS]
    exposed.sort(
        key=lambda p: (
            int(p.get("port") or 0) not in _PRIORITY_PORTS,
            int(p.get("port") or 0),
        )
    )
    local_only = [p for p in all_ports if str(p.get("address", "")).lower() in _LOCALHOST_ADDRS]
    return {
        "generated_at": raw.get("generated_at"),
        "os": raw.get("os"),
        "total_open_ports": len(all_ports),
        "externally_bound_count": len(exposed),
        "localhost_only_count": len(local_only),
        "externally_bound_ports": [
            {
                "protocol": p.get("protocol"),
                "address": p.get("address"),
                "port": p.get("port"),
                "process": p.get("process_name"),
                "pid": p.get("pid"),
                "opened_at": p.get("opened_at"),
            }
            for p in exposed[:max_ports]
        ],
    }


def read_system_resources(path: Path) -> dict[str, Any] | None:
    """Extract CPU, RAM, disks, top processes, and anomaly flags from data/system_resources.json."""
    raw = read_json_safe(path)
    if raw is None:
        return None
    return {
        "generated_at": raw.get("generated_at"),
        "os": raw.get("os"),
        "cpu_percent": raw.get("cpu_percent"),
        "memory_percent": raw.get("memory_percent"),
        "anomalies": raw.get("anomalies", []),
        "disks": raw.get("disks", []),
        "top_cpu_processes": raw.get("top_cpu_processes", [])[:5],
        "top_memory_processes": raw.get("top_memory_processes", [])[:5],
    }


def read_user_sessions(path: Path) -> dict[str, Any] | None:
    """Extract active sessions, privileged accounts, and hygiene flags from data/user_sessions.json."""
    raw = read_json_safe(path)
    if raw is None:
        return None
    return {
        "generated_at": raw.get("generated_at"),
        "accounts_with_hygiene_flags": raw.get("accounts_with_hygiene_flags", 0),
        "hygiene_flag_counts": raw.get("hygiene_flag_counts", {}),
        "active_sessions": raw.get("active_sessions", []),
        "privileged_users": raw.get("privileged_users", []),
    }


def read_firewall(
    path: Path,
    max_rules: int = 20,
    listening_ports: set[int] | None = None,
) -> dict[str, Any] | None:
    """Extract firewall posture and broad inbound allow rules matching active listeners."""
    raw = read_json_safe(path)
    if raw is None:
        return None
    rules = raw.get("inbound_rules") or []
    target_ports = listening_ports or _PRIORITY_PORTS

    def _serialize(r: dict[str, Any]) -> dict[str, Any]:
        return {
            "name": r.get("name"),
            "protocol": r.get("protocol"),
            "local_port": r.get("local_port"),
            "remote_address": r.get("remote_address"),
            "profile": r.get("profile"),
            "program": r.get("program"),
        }

    open_remote_allows = [
        r
        for r in rules
        if r.get("enabled")
        and r.get("action") == "allow"
        and str(r.get("local_port") or "any").lower() not in ("any", "")
        and str(r.get("remote_address") or "any").lower() in ("any", "*", "0.0.0.0/0", "::/0")
    ]
    matching_listeners = [
        _serialize(r)
        for r in open_remote_allows
        if _port_spec_matches(str(r.get("local_port") or ""), target_ports)
    ]
    matching_listeners.sort(
        key=lambda item: (
            not _port_spec_matches(str(item.get("local_port") or ""), _PRIORITY_PORTS),
            str(item.get("name") or "").lower(),
        )
    )
    other_allows = [
        _serialize(r)
        for r in open_remote_allows
        if not _port_spec_matches(str(r.get("local_port") or ""), target_ports)
    ][: max(0, max_rules - len(matching_listeners[:max_rules]))]
    return {
        "generated_at": raw.get("generated_at"),
        "os": raw.get("os"),
        "backend": raw.get("backend"),
        "any_enabled": raw.get("any_enabled"),
        "disabled_profiles": raw.get("disabled_profiles", []),
        "profiles": raw.get("profiles", []),
        "total_inbound_rules": raw.get("total_inbound_rules", 0),
        "total_inbound_allow_rules": raw.get("total_inbound_allow_rules", 0),
        "total_open_remote_allow_rules": raw.get("total_open_remote_allow_rules", 0),
        "warnings": raw.get("warnings", []),
        "open_remote_allows_matching_listeners": matching_listeners[:max_rules],
        "sample_other_open_remote_allows": other_allows,
    }


def read_network_map(path: Path, max_peers: int = 25) -> dict[str, Any] | None:
    """Extract active interfaces, gateway, and visible unicast peers from data/network_map.json."""
    raw = read_json_safe(path)
    if raw is None:
        return None
    ifaces = [
        {
            "alias": i.get("alias"),
            "scope": i.get("scope"),
            "status": i.get("status"),
            "ipv4": i.get("ipv4", []),
            "subnets": i.get("subnets", []),
            "gateway": i.get("gateway"),
            "is_default_route": i.get("is_default_route", False),
        }
        for i in (raw.get("interfaces") or [])
        if i.get("status") == "up" and i.get("scope") != "loopback"
    ]
    peers = [
        {
            "ip": d.get("ip"),
            "role": d.get("role"),
            "hostname": d.get("hostname"),
            "vendor_hint": d.get("vendor_hint"),
            "interface": d.get("interface_alias"),
            "state": d.get("state"),
        }
        for d in (raw.get("devices") or [])
        if d.get("role") in ("gateway", "peer")
    ][:max_peers]
    return {
        "generated_at": raw.get("generated_at"),
        "os": raw.get("os"),
        "hostname": raw.get("hostname"),
        "primary_ip": raw.get("primary_ip"),
        "primary_interface": raw.get("primary_interface"),
        "default_gateway": raw.get("default_gateway"),
        "total_unicast_peers": raw.get("total_unicast_peers", 0),
        "active_interfaces": ifaces,
        "visible_peers": peers,
    }


def read_running_software_summary(path: Path) -> dict[str, Any] | None:
    """Extract compact running-software count summary from data/running_software.json."""
    raw = read_json_safe(path)
    if raw is None:
        return None
    return {
        "generated_at": raw.get("generated_at"),
        "total_apps": raw.get("total_apps", 0),
    }


def read_services_summary(path: Path) -> dict[str, Any] | None:
    """Extract compact service count summary from data/services.json."""
    raw = read_json_safe(path)
    if raw is None:
        return None
    return {
        "generated_at": raw.get("generated_at"),
        "total_services": raw.get("total_services", 0),
        "running_services": raw.get("running_services", 0),
    }


def read_scheduled_tasks_summary(path: Path, max_entries: int = 25) -> dict[str, Any] | None:
    """Extract scheduled task totals plus startup/cron persistence entries."""
    raw = read_json_safe(path)
    if raw is None:
        return None
    startup_or_cron = [
        {"name": t.get("name"), "source": t.get("source"), "command": t.get("command"), "user": t.get("user")}
        for t in raw.get("scheduled_tasks", [])
        if t.get("source") in ("windows_startup_run", "cron")
    ][:max_entries]
    return {
        "generated_at": raw.get("generated_at"),
        "total_tasks": raw.get("total_tasks", 0),
        "active_or_enabled_tasks": raw.get("active_or_enabled_tasks", 0),
        "startup_or_cron_entries": startup_or_cron,
    }


def read_suspicious_processes(path: Path, max_items: int = 30) -> dict[str, Any] | None:
    """Extract flagged suspicious running processes from data/suspicious_processes.json."""
    raw = read_json_safe(path)
    if raw is None:
        return None
    return {
        "generated_at": raw.get("generated_at"),
        "os": raw.get("os"),
        "total_processes_scanned": raw.get("total_processes_scanned", 0),
        "total_suspicious": raw.get("total_suspicious", 0),
        "processes": [
            {
                "pid": p.get("pid"),
                "ppid": p.get("ppid"),
                "name": p.get("name"),
                "parent_name": p.get("parent_name"),
                "user": p.get("user"),
                "executable_path": p.get("executable_path"),
                "command_line": p.get("command_line"),
                "severity": p.get("severity"),
                "matched_rules": p.get("matched_rules", []),
                "reasons": p.get("reasons", []),
            }
            for p in raw.get("suspicious_processes", [])[:max_items]
        ],
    }
