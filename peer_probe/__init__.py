"""Standalone, strictly opt-in LAN peer probe module (never touches passive network_map)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from peer_probe.guard import DEFAULT_NETWORK_MAP_PATH, validate_peer_target
from peer_probe.nmap_probe import is_nmap_installed, run_nmap_probe
from peer_probe.quick_probe import COMMON_LAN_PORTS, run_quick_probe
from peer_probe.reporter import DEFAULT_PEER_PROBES_PATH, load_peer_probes, save_peer_probe


def probe_peer(
    raw_ip: str,
    *,
    mode: str = "quick",
    network_map_path: Path | str = DEFAULT_NETWORK_MAP_PATH,
    probes_path: Path | str = DEFAULT_PEER_PROBES_PATH,
    require_in_map: bool = True,
) -> dict[str, Any]:
    """Validate a private LAN target and run one explicit on-demand quick or nmap probe."""
    mode_norm = str(mode or "quick").strip().lower()
    if mode_norm not in ("quick", "nmap"):
        raise ValueError("Probe mode must be 'quick' or 'nmap'.")

    target_ip = validate_peer_target(
        raw_ip,
        network_map_path=network_map_path,
        require_in_map=require_in_map,
    )
    if mode_norm == "nmap":
        result = run_nmap_probe(target_ip)
    else:
        result = run_quick_probe(target_ip)

    if not result.get("error"):
        return save_peer_probe(result, path=probes_path)
    return result


__all__ = [
    "COMMON_LAN_PORTS",
    "DEFAULT_NETWORK_MAP_PATH",
    "DEFAULT_PEER_PROBES_PATH",
    "is_nmap_installed",
    "load_peer_probes",
    "probe_peer",
    "run_nmap_probe",
    "run_quick_probe",
    "save_peer_probe",
    "validate_peer_target",
]
