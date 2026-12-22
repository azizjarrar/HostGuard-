"""Dedicated reporter for CVE-to-software match snapshots (atomic JSON under data/).

This module is the SOLE writer for data/cve_software_match.json.
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from match_cve_with_software.models import CveSoftwareMatch

DEFAULT_MATCH_OUTPUT_PATH = Path("data/cve_software_match.json")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def report_cve_matches(
    matches: list[CveSoftwareMatch],
    software_source: Path | str,
    cve_db_path: Path | str,
    total_software_checked: int,
    total_cves_checked: int,
    output_path: Path | str = DEFAULT_MATCH_OUTPUT_PATH,
) -> dict:
    """Atomically write the latest CVE-to-software match report to a fresh JSON snapshot."""
    high_count = sum(1 for m in matches if m.match_confidence == "HIGH")
    medium_count = sum(1 for m in matches if m.match_confidence == "MEDIUM")

    payload = {
        "generated_at": _utc_now_iso(),
        "software_source": str(software_source),
        "cve_db_path": str(cve_db_path),
        "total_software_checked": total_software_checked,
        "total_cves_checked": total_cves_checked,
        "total_matches": len(matches),
        "high_confidence_matches": high_count,
        "medium_confidence_matches": medium_count,
        "matches": [asdict(m) for m in matches],
    }

    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    encoded = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")

    # Atomic write: write to temp file in same directory, flush, fsync, close, then os.replace
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=".cve_software_match_",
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
