"""Backend API handler for the AI Telemetry (OpenTelemetry) trace viewer page."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from ai_telemetry.reporter import read_traces
from backend.modules.common import DEFAULT_DATA_DIR, file_mtime_iso

SLUG = "ai_telemetry_page"
FILENAME = "ai_traces.jsonl"


def load_payload(data_dir: Path | str = DEFAULT_DATA_DIR) -> dict[str, Any]:
    """Load OpenTelemetry-compatible AI run traces and roll-up stats from data/ai_traces.jsonl."""
    base = Path(data_dir)
    target = base / FILENAME
    exists = target.is_file()
    size_bytes = target.stat().st_size if exists else 0
    modified_at = file_mtime_iso(target) if exists else None
    traces = read_traces(target) if exists else []

    ok_count = 0
    error_count = 0
    durations: list[float] = []
    total_tokens = 0
    total_input_tokens = 0
    total_output_tokens = 0
    total_reasoning_tokens = 0
    total_cves_stripped = 0

    for trace in traces:
        code = str((trace.get("status") or {}).get("code") or "OK").upper()
        if code == "ERROR":
            error_count += 1
        else:
            ok_count += 1
        dur = trace.get("duration_ms")
        if isinstance(dur, (int, float)):
            durations.append(float(dur))
        summary = trace.get("summary") or {}
        if isinstance(summary.get("total_tokens"), int):
            total_tokens += summary["total_tokens"]
        if isinstance(summary.get("input_tokens"), int):
            total_input_tokens += summary["input_tokens"]
        if isinstance(summary.get("output_tokens"), int):
            total_output_tokens += summary["output_tokens"]
        if isinstance(summary.get("reasoning_tokens"), int):
            total_reasoning_tokens += summary["reasoning_tokens"]
        if isinstance(summary.get("unverified_cves_removed"), int):
            total_cves_stripped += summary["unverified_cves_removed"]

    avg_duration_ms = round(sum(durations) / len(durations), 1) if durations else 0.0
    otlp_endpoint = (
        os.getenv("HOSTGUARD_OTEL_ENDPOINT") or os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT") or ""
    ).strip()
    latest_ts = traces[0].get("ended_at") if traces else modified_at

    return {
        "ok": True,
        "slug": SLUG,
        "title": "AI Telemetry (OTel)",
        "subtitle": "OpenTelemetry-compatible execution traces, span waterfalls, token usage, latency, and grounding audits for every AI run.",
        "schedule": "Per AI run",
        "source_file": f"data/{FILENAME}",
        "exists": exists,
        "size_bytes": size_bytes,
        "modified_at": modified_at,
        "generated_at": latest_ts,
        "error": None,
        "data": {
            "generated_at": latest_ts,
            "total_traces": len(traces),
            "ok_count": ok_count,
            "error_count": error_count,
            "avg_duration_ms": avg_duration_ms,
            "total_tokens": total_tokens,
            "total_input_tokens": total_input_tokens,
            "total_output_tokens": total_output_tokens,
            "total_reasoning_tokens": total_reasoning_tokens,
            "total_cves_stripped": total_cves_stripped,
            "otlp_export_configured": bool(otlp_endpoint),
            "traces": traces,
        },
    }
