"""Backend API handler for the HostGuard AI Infrastructure Chat page."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ai.config import load_ai_config
from ai_chat.agent import DEFAULT_WINDOW_SIZE, MAX_TOOL_HOPS
from ai_tools import list_tools_public
from backend.modules.common import DEFAULT_DATA_DIR

SLUG = "ai_chat_page"


def load_payload(data_dir: Path | str = DEFAULT_DATA_DIR) -> dict[str, Any]:
    _ = data_dir
    ai_cfg = load_ai_config()
    tools = list_tools_public()
    return {
        "ok": True,
        "slug": SLUG,
        "title": "AI Infrastructure Chat",
        "subtitle": "Multi-conversation security assistant with sliding-window memory (last 20 messages) and 11 read-only HostGuard tools.",
        "schedule": "Interactive",
        "source_file": "data/hostguard.db",
        "exists": True,
        "size_bytes": 0,
        "modified_at": None,
        "generated_at": None,
        "error": None,
        "data": {
            "ai_configured": bool(ai_cfg.is_configured),
            "ai_provider": ai_cfg.provider,
            "ai_model": ai_cfg.model,
            "window_size": DEFAULT_WINDOW_SIZE,
            "max_tool_hops": MAX_TOOL_HOPS,
            "tool_count": len(tools),
            "tools": tools,
        },
    }
