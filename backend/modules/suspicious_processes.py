"""API handler for Suspicious Processes & All Running Processes detail page."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from backend.modules.common import DEFAULT_DATA_DIR, build_snapshot_payload, file_mtime_iso, read_json_file

SLUG = "suspicious_processes_page"


def load_payload(data_dir: Path | str = DEFAULT_DATA_DIR) -> dict[str, Any]:
    base = Path(data_dir)
    payload = build_snapshot_payload(
        slug=SLUG,
        filename="suspicious_processes.json",
        title="Processes & Suspicious Detections",
        subtitle="Flagged anomaly detections plus the complete live inventory of all running processes.",
        schedule="Every 5 minutes",
        data_dir=base,
    )

    all_path = base / "all_processes.json"
    exists = all_path.is_file()
    parsed, error = read_json_file(all_path)
    payload["extras"] = {
        "all_processes": {
            "source_file": "data/all_processes.json",
            "exists": exists,
            "size_bytes": all_path.stat().st_size if exists else 0,
            "modified_at": file_mtime_iso(all_path) if exists else None,
            "error": error,
            "data": parsed,
        }
    }
    return payload
