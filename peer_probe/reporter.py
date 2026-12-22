"""Sole atomic JSON writer/reader for on-demand probe cache (data/peer_probes.json)."""

from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_PEER_PROBES_PATH = Path("data/peer_probes.json")
_MAX_CACHED_PEERS = 50
_LOCK = threading.Lock()


def load_peer_probes(path: Path | str = DEFAULT_PEER_PROBES_PATH) -> dict[str, dict[str, Any]]:
    target = Path(path)
    if not target.is_file():
        return {}
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
        probes = raw.get("probes") if isinstance(raw, dict) else {}
        return probes if isinstance(probes, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def save_peer_probe(
    result: dict[str, Any],
    path: Path | str = DEFAULT_PEER_PROBES_PATH,
) -> dict[str, Any]:
    ip_key = str(result.get("ip") or "").strip()
    if not ip_key:
        return result
    stamped = {
        **result,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
    }
    target = Path(path)
    with _LOCK:
        target.parent.mkdir(parents=True, exist_ok=True)
        existing = load_peer_probes(target)
        existing[ip_key] = stamped
        if len(existing) > _MAX_CACHED_PEERS:
            ordered = sorted(
                existing.items(),
                key=lambda kv: str((kv[1] or {}).get("scanned_at") or ""),
                reverse=True,
            )[:_MAX_CACHED_PEERS]
            existing = dict(ordered)
        payload = {
            "generated_at": stamped["scanned_at"],
            "total_probed_peers": len(existing),
            "probes": existing,
        }
        tmp = target.with_suffix(target.suffix + ".tmp")
        tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, target)
    return stamped
