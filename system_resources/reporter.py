"""Dedicated reporter for system-resource snapshots (atomic JSON under data/).

This module is the SOLE writer for data/system_resources.json.
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from system_resources.models import SystemResourcesSnapshot

DEFAULT_RESOURCES_JSON_PATH = Path("data/system_resources.json")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def report_system_resources(
    snapshot: SystemResourcesSnapshot,
    output_path: Path | str = DEFAULT_RESOURCES_JSON_PATH,
) -> dict:
    """Atomically write the latest CPU, memory, disk, and anomaly snapshot to JSON."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)

    payload = {
        "generated_at": _utc_now_iso(),
        **asdict(snapshot),
    }

    encoded = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")

    # Atomic write: write to temp file in same directory, flush, fsync, close, then os.replace
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=".system_resources_",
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
