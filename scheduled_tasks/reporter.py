"""Dedicated reporter for scheduled-tasks & persistence snapshots (atomic JSON under data/).

This module is the SOLE writer for data/scheduled_tasks.json.
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from scheduled_tasks.models import ScheduledTask

DEFAULT_TASKS_JSON_PATH = Path("data/scheduled_tasks.json")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def report_scheduled_tasks(
    tasks: list[ScheduledTask],
    os_name: str,
    output_path: Path | str = DEFAULT_TASKS_JSON_PATH,
) -> dict:
    """Atomically write the current list of scheduled tasks & startup entries to JSON."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)

    enabled_count = sum(1 for t in tasks if t.state in ("enabled", "ready", "running"))
    payload = {
        "generated_at": _utc_now_iso(),
        "os": os_name.lower(),
        "total_tasks": len(tasks),
        "active_or_enabled_tasks": enabled_count,
        "scheduled_tasks": [asdict(task) for task in tasks],
    }

    encoded = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=".scheduled_tasks_",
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
