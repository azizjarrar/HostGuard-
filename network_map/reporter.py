"""Dedicated reporter for network topology snapshots (atomic JSON under data/).

This module is the SOLE writer for data/network_map.json.
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from network_map.models import NetworkMapSnapshot

DEFAULT_NETWORK_MAP_JSON_PATH = Path("data/network_map.json")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def report_network_map(
    snapshot: NetworkMapSnapshot,
    output_path: Path | str = DEFAULT_NETWORK_MAP_JSON_PATH,
) -> dict[str, Any]:
    """Atomically write current interfaces, routes, and visible devices to data/network_map.json."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)

    peers = [d for d in snapshot.devices if d.role in ("gateway", "peer")]
    gateways = [d for d in snapshot.devices if d.role == "gateway"]
    active_peers = [d for d in peers if d.is_active]

    payload: dict[str, Any] = {
        "generated_at": _utc_now_iso(),
        "os": snapshot.os.lower(),
        "hostname": snapshot.hostname,
        "primary_ip": snapshot.primary_ip,
        "primary_interface": snapshot.primary_interface,
        "default_gateway": snapshot.default_gateway,
        "total_interfaces": len(snapshot.interfaces),
        "total_devices": len(snapshot.devices),
        "total_unicast_peers": len(peers),
        "total_active_peers": len(active_peers),
        "total_gateways": len(gateways),
        "warnings": list(snapshot.warnings),
        "interfaces": [asdict(i) for i in snapshot.interfaces],
        "devices": [asdict(d) for d in snapshot.devices],
    }

    encoded = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=".network_map_",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            tmp_file.write(encoded)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_path, target)
    except Exception:
        if tmp_path and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise

    return payload
