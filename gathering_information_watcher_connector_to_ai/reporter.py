"""Dedicated reporter for AI security analysis reports (atomic JSON under data/).

This module is the SOLE writer for data/ai_security_report.json.
"""

from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_AI_REPORT_PATH = Path("data/ai_security_report.json")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def report_ai_triage(
    report: dict[str, Any],
    output_path: Path | str = DEFAULT_AI_REPORT_PATH,
) -> dict[str, Any]:
    """Atomically write the latest grounded AI security report to data/ai_security_report.json."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)

    payload = {
        "generated_at": report.get("generated_at") or _utc_now_iso(),
        **report,
    }
    encoded = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=".ai_security_report_",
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
