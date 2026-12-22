"""Dedicated reporter for firewall snapshots (atomic JSON under data/).

This module is the SOLE writer for data/firewall.json.
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from firewall.models import FirewallSnapshot

DEFAULT_FIREWALL_JSON_PATH = Path("data/firewall.json")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def report_firewall(
    snapshot: FirewallSnapshot,
    output_path: Path | str = DEFAULT_FIREWALL_JSON_PATH,
) -> dict[str, Any]:
    """Atomically write current firewall profiles & inbound rules to data/firewall.json."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)

    allow_rules = [r for r in snapshot.inbound_rules if r.enabled and r.action == "allow"]
    any_remote_allow = [
        r for r in allow_rules
        if (r.remote_address or "").strip().lower() in ("any", "*", "0.0.0.0/0", "::/0", "")
    ]
    disabled_profiles = [p.name for p in snapshot.profiles if not p.enabled]

    payload: dict[str, Any] = {
        "generated_at": _utc_now_iso(),
        "os": snapshot.os.lower(),
        "backend": snapshot.backend,
        "any_enabled": snapshot.any_enabled,
        "disabled_profiles": disabled_profiles,
        "total_profiles": len(snapshot.profiles),
        "total_inbound_rules": len(snapshot.inbound_rules),
        "total_inbound_allow_rules": len(allow_rules),
        "total_open_remote_allow_rules": len(any_remote_allow),
        "warnings": list(snapshot.warnings),
        "profiles": [asdict(p) for p in snapshot.profiles],
        "inbound_rules": [asdict(r) for r in snapshot.inbound_rules],
    }

    encoded = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=".firewall_",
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
