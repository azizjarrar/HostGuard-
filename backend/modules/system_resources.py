"""API handler for System Resources detail page."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from backend.modules.common import DEFAULT_DATA_DIR, build_snapshot_payload

SLUG = "system_resources_page"


def load_payload(data_dir: Path | str = DEFAULT_DATA_DIR) -> dict[str, Any]:
    return build_snapshot_payload(
        slug=SLUG,
        filename="system_resources.json",
        title="System Resources",
        subtitle="CPU, RAM, uptime, disk utilization, anomaly thresholds, and top resource-consuming processes.",
        schedule="Every 5 minutes",
        data_dir=data_dir,
    )
