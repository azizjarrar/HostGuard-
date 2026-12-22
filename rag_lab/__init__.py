"""Standalone zero-dependency HostGuard RAG Lab (BM25 retriever + AI agent + evaluator)."""

from rag_lab.datasets import (
    BUILTIN_DATASETS,
    DATASET_SCHEMA_VERSION,
    DATASET_TEMPLATE,
    DEFAULT_CUSTOM_DATASETS_DIR,
    delete_custom_dataset,
    get_dataset_by_id,
    list_all_datasets,
    save_custom_dataset,
    validate_dataset_payload,
)
from rag_lab.evaluator import evaluate_rag_dataset, run_rag_by_dataset_id
from rag_lab.models import RagDataset, RagDocument, RagQuestion
from rag_lab.reporter import DEFAULT_RAG_RUNS_PATH, read_rag_runs, save_rag_run
from rag_lab.retriever import BM25Retriever

__all__ = [
    "BM25Retriever",
    "BUILTIN_DATASETS",
    "DATASET_SCHEMA_VERSION",
    "DATASET_TEMPLATE",
    "DEFAULT_CUSTOM_DATASETS_DIR",
    "DEFAULT_RAG_RUNS_PATH",
    "RagDataset",
    "RagDocument",
    "RagQuestion",
    "delete_custom_dataset",
    "evaluate_rag_dataset",
    "get_dataset_by_id",
    "list_all_datasets",
    "read_rag_runs",
    "run_rag_by_dataset_id",
    "save_custom_dataset",
    "save_rag_run",
    "validate_dataset_payload",
]
