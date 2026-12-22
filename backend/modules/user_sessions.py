"""API handler for User Sessions & Privileged Accounts detail page."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from backend.modules.common import DEFAULT_DATA_DIR, build_snapshot_payload

SLUG = "user_sessions_page"


def load_payload(data_dir: Path | str = DEFAULT_DATA_DIR) -> dict[str, Any]:
    return build_snapshot_payload(
        slug=SLUG,
        filename="user_sessions.json",
        title="User Sessions & Privileged Accounts",
        subtitle="Active login sessions, privileged/admin accounts, and account hygiene flags.",
        schedule="Every 10 minutes",
        data_dir=data_dir,
    )
