"""Dedicated reporter for consolidated HostGuard telemetry snapshots (atomic JSON under data/).

This module is the SOLE writer for data/gathering_information.json.
"""

from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_GATHERED_OUTPUT_PATH = Path("data/gathering_information.json")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def report_gathered_information(
    gathered: dict[str, Any],
    output_path: Path | str = DEFAULT_GATHERED_OUTPUT_PATH,
) -> dict[str, Any]:
    """Atomically write the gathered telemetry dictionary to data/gathering_information.json."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)

    payload = {
        "generated_at": _utc_now_iso(),
        **gathered,
    }
    encoded = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=".gathering_information_",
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
