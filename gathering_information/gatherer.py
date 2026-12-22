"""Combines all HostGuard telemetry sources into one compact dictionary."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from gathering_information.readers import (
    read_cve_service_matches,
    read_cve_software_matches,
    read_firewall,
    read_network_map,
    read_open_ports,
    read_running_software_summary,
    read_scheduled_tasks_summary,
    read_services_summary,
    read_suspicious_logs,
    read_suspicious_processes,
    read_system_resources,
    read_user_sessions,
)

DEFAULT_DATA_DIR = Path("data")


def gather_information(
    data_dir: Path | str = DEFAULT_DATA_DIR,
    max_log_lines: int = 50,
    max_ports: int = 60,
    max_cve_matches: int = 30,
) -> dict[str, Any]:
    """Read all available HostGuard data/ files and return one consolidated dictionary."""
    base = Path(data_dir)
    gathered: dict[str, Any] = {}
    sources_loaded: list[str] = []

    open_ports_data = read_open_ports(base / "open_ports.json", max_ports=max_ports)
    listening_port_nums: set[int] = set()
    if open_ports_data:
        for entry in open_ports_data.get("externally_bound_ports", []):
            pnum = entry.get("port")
            if isinstance(pnum, int) or (isinstance(pnum, str) and pnum.isdigit()):
                listening_port_nums.add(int(pnum))

    collectors: list[tuple[str, str, dict[str, Any] | None]] = [
        ("suspicious_logs", "logs.jsonl", read_suspicious_logs(base / "logs.jsonl", max_lines=max_log_lines)),
        ("suspicious_processes", "suspicious_processes.json", read_suspicious_processes(base / "suspicious_processes.json")),
        ("cve_service_matches", "cve_service_match.json", read_cve_service_matches(base / "cve_service_match.json", max_matches=max_cve_matches)),
        ("cve_software_matches", "cve_software_match.json", read_cve_software_matches(base / "cve_software_match.json", max_matches=max_cve_matches)),
        ("open_ports", "open_ports.json", open_ports_data),
        ("firewall", "firewall.json", read_firewall(base / "firewall.json", listening_ports=listening_port_nums or None)),
        ("network_map", "network_map.json", read_network_map(base / "network_map.json")),
        ("system_resources", "system_resources.json", read_system_resources(base / "system_resources.json")),
        ("user_sessions", "user_sessions.json", read_user_sessions(base / "user_sessions.json")),
        ("running_software_summary", "running_software.json", read_running_software_summary(base / "running_software.json")),
        ("services_summary", "services.json", read_services_summary(base / "services.json")),
        ("scheduled_tasks_summary", "scheduled_tasks.json", read_scheduled_tasks_summary(base / "scheduled_tasks.json")),
    ]

    for section_key, filename, section_data in collectors:
        if section_data is not None:
            sources_loaded.append(filename)
            gathered[section_key] = section_data

    # Surface host_os explicitly at top level for OS-specific AI remediation
    for key in ("network_map", "firewall", "open_ports", "system_resources", "suspicious_processes"):
        os_val = gathered.get(key, {}).get("os")
        if os_val:
            gathered["host_os"] = os_val
            break

    gathered["sources_loaded"] = sources_loaded
    return gathered
