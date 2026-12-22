"""API handler for AI Security Report detail page."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from backend.modules.common import DEFAULT_DATA_DIR, build_snapshot_payload

SLUG = "ai_security_report_result_page"


def load_payload(data_dir: Path | str = DEFAULT_DATA_DIR) -> dict[str, Any]:
    return build_snapshot_payload(
        slug=SLUG,
        filename="ai_security_report.json",
        title="AI Security Report",
        subtitle="Latest stateless AI triage findings, risk rating, actions, and email delivery status.",
        schedule="On delta (every 60s check)",
        data_dir=data_dir,
    )
