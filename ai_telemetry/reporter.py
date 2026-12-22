"""Sole rolling FIFO JSONL writer and reader for data/ai_traces.jsonl."""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import Any

from ai_telemetry.models import TraceRecord

DEFAULT_TRACES_PATH = Path("data/ai_traces.jsonl")
DEFAULT_MAX_TRACES = 500
DEFAULT_MAX_BYTES = 50 * 1024 * 1024  # 50 MB hard cap

_WRITE_LOCK = threading.Lock()


def _trim_lines(lines: list[str], max_traces: int, max_bytes: int) -> list[str]:
    kept = lines[-max_traces:] if max_traces > 0 else []
    total = sum(len(line.encode("utf-8")) + 1 for line in kept)
    while kept and total > max_bytes:
        dropped = kept.pop(0)
        total -= len(dropped.encode("utf-8")) + 1
    return kept


def _atomic_write_lines(path: Path, lines: list[str]) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    content = ("\n".join(lines) + "\n") if lines else ""
    tmp.write_text(content, encoding="utf-8")
    os.replace(tmp, path)


def record_trace(
    trace: TraceRecord,
    output_path: Path | str = DEFAULT_TRACES_PATH,
    max_traces: int = DEFAULT_MAX_TRACES,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> dict[str, Any]:
    """Append one OpenTelemetry-compatible trace record to data/ai_traces.jsonl safely."""
    target = Path(output_path)
    payload = trace.to_dict()
    encoded = json.dumps(payload, ensure_ascii=False)

    with _WRITE_LOCK:
        target.parent.mkdir(parents=True, exist_ok=True)
        existing: list[str] = []
        if target.is_file():
            try:
                existing = [
                    line.strip()
                    for line in target.read_text(encoding="utf-8", errors="replace").splitlines()
                    if line.strip()
                ]
            except OSError:
                existing = []

        existing.append(encoded)
        if len(existing) > max_traces or (
            sum(len(line.encode("utf-8")) + 1 for line in existing) > max_bytes
        ):
            existing = _trim_lines(existing, max_traces=max_traces, max_bytes=max_bytes)

        _atomic_write_lines(target, existing)

    return payload


def read_traces(
    traces_path: Path | str = DEFAULT_TRACES_PATH,
    limit: int | None = None,
) -> list[dict[str, Any]]:
    """Read traces from data/ai_traces.jsonl ordered newest-first."""
    target = Path(traces_path)
    if not target.is_file():
        return []
    records: list[dict[str, Any]] = []
    try:
        with target.open("r", encoding="utf-8", errors="replace") as handle:
            for raw in handle:
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    parsed = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                if isinstance(parsed, dict) and parsed.get("trace_id"):
                    records.append(parsed)
    except OSError:
        return []

    records.reverse()
    if limit is not None and limit > 0:
        return records[:limit]
    return records
