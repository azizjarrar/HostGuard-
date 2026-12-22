"""API handler for CVE <-> Software Match detail page."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from backend.modules.common import DEFAULT_DATA_DIR, build_snapshot_payload

SLUG = "cve_software_match_page"


def load_payload(data_dir: Path | str = DEFAULT_DATA_DIR) -> dict[str, Any]:
    return build_snapshot_payload(
        slug=SLUG,
        filename="cve_software_match.json",
        title="CVE ↔ Software Matches",
        subtitle="Deterministic correlation of running applications against local CVE intelligence.",
        schedule="Every 2 hours",
        data_dir=data_dir,
    )
