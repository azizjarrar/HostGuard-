"""API handler for Open Listening Ports detail page."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from backend.modules.common import DEFAULT_DATA_DIR, build_snapshot_payload

SLUG = "open_ports_page"


def load_payload(data_dir: Path | str = DEFAULT_DATA_DIR) -> dict[str, Any]:
    return build_snapshot_payload(
        slug=SLUG,
        filename="open_ports.json",
        title="Open Listening Ports",
        subtitle="Current TCP/UDP listening sockets, owning processes/PIDs, exposure scope, and open timestamps.",
        schedule="Every 30 minutes",
        data_dir=data_dir,
    )
