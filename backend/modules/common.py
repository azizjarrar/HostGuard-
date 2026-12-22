"""Shared read-only JSON loading helpers for backend module API handlers."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_DATA_DIR = Path("data")


def file_mtime_iso(path: Path) -> str | None:
    try:
        return datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc).isoformat()
    except OSError:
        return None


def read_json_file(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    if not path.is_file():
        return None, None
    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(parsed, dict):
            return None, "Expected a JSON object at top level."
        return parsed, None
    except json.JSONDecodeError as exc:
        return None, f"Invalid JSON: {exc}"
    except OSError as exc:
        return None, f"Could not read file: {exc}"


def build_snapshot_payload(
    *,
    slug: str,
    filename: str,
    title: str,
    subtitle: str,
    schedule: str,
    data_dir: Path | str = DEFAULT_DATA_DIR,
) -> dict[str, Any]:
    """Read a module's JSON snapshot from data/ and return the standard API envelope."""
    base = Path(data_dir)
    target = base / filename
    exists = target.is_file()
    size_bytes = target.stat().st_size if exists else 0
    modified_at = file_mtime_iso(target) if exists else None
    parsed, error = read_json_file(target)

    return {
        "ok": True,
        "slug": slug,
        "title": title,
        "subtitle": subtitle,
        "schedule": schedule,
        "source_file": f"data/{filename}",
        "exists": exists,
        "size_bytes": size_bytes,
        "modified_at": modified_at,
        "generated_at": (parsed.get("generated_at") if isinstance(parsed, dict) else None) or modified_at,
        "error": error,
        "data": parsed,
    }
