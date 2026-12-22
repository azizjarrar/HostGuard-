"""Rolling FIFO JSONL writer and reader for data/rag_runs.jsonl."""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import Any

DEFAULT_RAG_RUNS_PATH = Path("data/rag_runs.jsonl")
DEFAULT_MAX_RUNS = 100
DEFAULT_MAX_BYTES = 20 * 1024 * 1024  # 20 MB

_LOCK = threading.Lock()


def save_rag_run(
    run_record: dict[str, Any],
    output_path: Path | str = DEFAULT_RAG_RUNS_PATH,
    max_runs: int = DEFAULT_MAX_RUNS,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> dict[str, Any]:
    target = Path(output_path)
    encoded = json.dumps(run_record, ensure_ascii=False)
    with _LOCK:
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
        kept = existing[-max_runs:]
        total = sum(len(line.encode("utf-8")) + 1 for line in kept)
        while kept and total > max_bytes:
            dropped = kept.pop(0)
            total -= len(dropped.encode("utf-8")) + 1
        tmp = target.with_suffix(target.suffix + ".tmp")
        tmp.write_text(("\n".join(kept) + "\n") if kept else "", encoding="utf-8")
        os.replace(tmp, target)
    return run_record


def read_rag_runs(
    runs_path: Path | str = DEFAULT_RAG_RUNS_PATH,
    limit: int | None = None,
) -> list[dict[str, Any]]:
    target = Path(runs_path)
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
                if isinstance(parsed, dict) and parsed.get("run_id"):
                    records.append(parsed)
    except OSError:
        return []
    records.reverse()
    return records[:limit] if (limit is not None and limit > 0) else records
