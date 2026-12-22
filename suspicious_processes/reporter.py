"""Dedicated reporter for process snapshots (atomic JSON under data/).

This module is the SOLE writer for:
  - data/suspicious_processes.json (flagged suspicious processes only -> fed to AI)
  - data/all_processes.json        (full live process inventory -> displayed in web UI)
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from suspicious_processes.models import ProcessInfo, SuspiciousProcess

DEFAULT_SUSPICIOUS_PROCESSES_JSON_PATH = Path("data/suspicious_processes.json")
DEFAULT_ALL_PROCESSES_JSON_PATH = Path("data/all_processes.json")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _write_json_atomic(target: Path, payload: dict[str, Any], prefix: str) -> dict[str, Any]:
    target.parent.mkdir(parents=True, exist_ok=True)
    encoded = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=prefix,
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


def report_suspicious_processes(
    suspicious: list[SuspiciousProcess],
    total_processes_scanned: int,
    os_name: str,
    output_path: Path | str = DEFAULT_SUSPICIOUS_PROCESSES_JSON_PATH,
) -> dict[str, Any]:
    """Atomically write only flagged suspicious processes to data/suspicious_processes.json."""
    payload = {
        "generated_at": _utc_now_iso(),
        "os": os_name.lower(),
        "total_processes_scanned": total_processes_scanned,
        "total_suspicious": len(suspicious),
        "suspicious_processes": [asdict(item) for item in suspicious],
    }
    return _write_json_atomic(Path(output_path), payload, prefix=".suspicious_processes_")


def report_all_processes(
    processes: list[ProcessInfo],
    os_name: str,
    output_path: Path | str = DEFAULT_ALL_PROCESSES_JSON_PATH,
) -> dict[str, Any]:
    """Atomically write all discovered running processes to data/all_processes.json."""
    ordered = sorted(processes, key=lambda p: (p.name.lower(), p.pid))
    payload = {
        "generated_at": _utc_now_iso(),
        "os": os_name.lower(),
        "total_processes": len(ordered),
        "processes": [asdict(item) for item in ordered],
    }
    return _write_json_atomic(Path(output_path), payload, prefix=".all_processes_")
