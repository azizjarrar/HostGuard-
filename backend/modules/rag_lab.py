"""Backend API handler for the HostGuard RAG Lab evaluation page."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ai.config import load_ai_config
from backend.modules.common import DEFAULT_DATA_DIR, file_mtime_iso
from rag_lab.datasets import (
    DATASET_SCHEMA_VERSION,
    DATASET_TEMPLATE,
    list_all_datasets,
)
from rag_lab.reporter import read_rag_runs

SLUG = "rag_lab_page"
RUNS_FILENAME = "rag_runs.jsonl"
DATASETS_SUBDIR = "rag_datasets"


def load_payload(data_dir: Path | str = DEFAULT_DATA_DIR) -> dict[str, Any]:
    base = Path(data_dir)
    runs_path = base / RUNS_FILENAME
    datasets_dir = base / DATASETS_SUBDIR

    datasets = list_all_datasets(datasets_dir=datasets_dir)
    runs = read_rag_runs(runs_path) if runs_path.is_file() else []
    ai_cfg = load_ai_config()

    scores = [
        float((r.get("metrics") or {}).get("overall_score") or 0)
        for r in runs
        if isinstance(r.get("metrics"), dict)
    ]
    recalls = [
        float((r.get("metrics") or {}).get("retrieval_recall") or 0)
        for r in runs
        if isinstance(r.get("metrics"), dict)
    ]

    latest_ts = runs[0].get("ended_at") if runs else (file_mtime_iso(runs_path) if runs_path.is_file() else None)
    builtin_count = sum(1 for d in datasets if d.source == "builtin")
    custom_count = sum(1 for d in datasets if d.source == "custom")

    return {
        "ok": True,
        "slug": SLUG,
        "title": "RAG Agent Lab",
        "subtitle": "Test the HostGuard BM25 RAG agent & automated judge against 3 built-in datasets or upload your own predefined JSON dataset.",
        "schedule": "On demand",
        "source_file": f"data/{RUNS_FILENAME}",
        "exists": True,
        "size_bytes": runs_path.stat().st_size if runs_path.is_file() else 0,
        "modified_at": file_mtime_iso(runs_path) if runs_path.is_file() else None,
        "generated_at": latest_ts,
        "error": None,
        "data": {
            "generated_at": latest_ts,
            "schema_version": DATASET_SCHEMA_VERSION,
            "template": DATASET_TEMPLATE,
            "ai_configured": bool(ai_cfg.is_configured),
            "ai_provider": ai_cfg.provider,
            "ai_model": ai_cfg.model,
            "builtin_count": builtin_count,
            "custom_count": custom_count,
            "total_runs": len(runs),
            "best_score": round(max(scores), 1) if scores else None,
            "avg_recall": round(sum(recalls) / len(recalls), 1) if recalls else None,
            "datasets": [d.to_dict(include_items=True) for d in datasets],
            "runs": runs,
        },
    }
