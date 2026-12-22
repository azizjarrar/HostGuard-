"""Atomic JSON state helpers for gathering_information_watcher (stored under data/)."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_SOURCE_PATH = Path("data/gathering_information.json")
DEFAULT_SENT_PATH = Path("data/gathering_information_sent.json")
DEFAULT_NEW_PATH = Path("data/gathering_information_new.json")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def file_sha256(path: Path) -> str | None:
    """Return hex SHA-256 digest of a file, or None if missing."""
    if not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_json_dict(path: Path) -> dict[str, Any]:
    """Load a JSON object from disk, returning {} if missing, empty, or malformed."""
    if not path.is_file():
        return {}
    try:
        raw = path.read_text(encoding="utf-8").strip()
        if not raw:
            return {}
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    """Atomically write a JSON object via same-directory temp file + fsync + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    encoded = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            tmp_file.write(encoded)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


@dataclass(frozen=True)
class WatcherStatePaths:
    """Paths used by the gathering_information_watcher state machine."""

    source_path: Path = DEFAULT_SOURCE_PATH
    sent_path: Path = DEFAULT_SENT_PATH
    new_path: Path = DEFAULT_NEW_PATH
