"""API handler for Gathering Information Bundle & delta watcher state."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from backend.modules.common import DEFAULT_DATA_DIR, build_snapshot_payload, file_mtime_iso, read_json_file

SLUG = "gathering_information_page"


def load_payload(data_dir: Path | str = DEFAULT_DATA_DIR) -> dict[str, Any]:
    base = Path(data_dir)
    payload = build_snapshot_payload(
        slug=SLUG,
        filename="gathering_information.json",
        title="Gathering Information Bundle",
        subtitle="Consolidated telemetry snapshot prepared for delta diffing and AI security triage.",
        schedule="Every 1 hour",
        data_dir=base,
    )

    new_path = base / "gathering_information_new.json"
    sent_path = base / "gathering_information_sent.json"
    new_data, _ = read_json_file(new_path)
    sent_data, _ = read_json_file(sent_path)

    pending_sections: list[str] = []
    if isinstance(new_data, dict):
        delta = new_data.get("delta")
        if isinstance(delta, dict):
            pending_sections = sorted(str(k) for k in delta.keys())
        else:
            pending_sections = sorted(
                str(k)
                for k in new_data.keys()
                if k not in {"generated_at", "source_sha256", "is_initial_baseline", "pending"}
            )

    sent_log_hashes = 0
    sent_generated_at = None
    if isinstance(sent_data, dict):
        sent_generated_at = sent_data.get("updated_at") or sent_data.get("generated_at")
        hashes = sent_data.get("sent_log_hashes")
        if isinstance(hashes, list):
            sent_log_hashes = len(hashes)

    payload["extras"] = {
        "watcher_new": {
            "exists": new_path.is_file(),
            "size_bytes": new_path.stat().st_size if new_path.is_file() else 0,
            "modified_at": file_mtime_iso(new_path) if new_path.is_file() else None,
            "pending_sections": pending_sections,
        },
        "watcher_sent": {
            "exists": sent_path.is_file(),
            "size_bytes": sent_path.stat().st_size if sent_path.is_file() else 0,
            "updated_at": sent_generated_at or (file_mtime_iso(sent_path) if sent_path.is_file() else None),
            "sent_log_hashes": sent_log_hashes,
        },
    }
    return payload
