"""Dedicated reporter for installed OS service snapshots (atomic JSON under data/).

This module is the SOLE writer for data/services.json.
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from services.models import SystemService

DEFAULT_SERVICES_JSON_PATH = Path("data/services.json")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def report_services(
    services: list[SystemService],
    os_name: str,
    output_path: Path | str = DEFAULT_SERVICES_JSON_PATH,
) -> dict:
    """Atomically write the current list of installed/running OS services to JSON."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)

    running_count = sum(1 for svc in services if svc.status in ("running", "active"))
    payload = {
        "generated_at": _utc_now_iso(),
        "os": os_name.lower(),
        "total_services": len(services),
        "running_services": running_count,
        "services": [asdict(svc) for svc in services],
    }

    encoded = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=".services_",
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
