"""Backend API handler for the HostGuard Settings & Webhooks page."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from backend.modules.common import DEFAULT_DATA_DIR
from settings import WEBHOOK_EVENT_CATALOG, WEBHOOK_PAYLOAD_EXAMPLES, load_settings, mask_settings_for_ui

SLUG = "settings_page"
FILENAME = "settings.json"


def load_payload(data_dir: Path | str = DEFAULT_DATA_DIR) -> dict[str, Any]:
    path = Path(data_dir) / FILENAME
    raw = load_settings(path)
    masked = mask_settings_for_ui(raw)
    return {
        "ok": True,
        "slug": SLUG,
        "title": "Settings & Webhooks",
        "subtitle": "Configure your outbound webhook URL, event filters, optional secret header, and inspect the exact JSON payloads HostGuard sends.",
        "schedule": "On event",
        "source_file": f"data/{FILENAME}",
        "exists": True,
        "size_bytes": path.stat().st_size if path.is_file() else 0,
        "modified_at": masked.get("updated_at"),
        "generated_at": masked.get("updated_at"),
        "error": None,
        "data": {
            "settings": masked,
            "event_catalog": WEBHOOK_EVENT_CATALOG,
            "payload_examples": WEBHOOK_PAYLOAD_EXAMPLES,
        },
    }
