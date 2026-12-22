"""CLI runner for HostGuard RAG Lab (`python -m rag_lab --dataset hostguard_ops`)."""

from __future__ import annotations

import argparse

from rag_lab.datasets import list_all_datasets
from rag_lab.evaluator import run_rag_by_dataset_id


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate the HostGuard RAG Agent on built-in or custom datasets")
    parser.add_argument("--list", action="store_true", help="List available RAG datasets and exit")
    parser.add_argument("--dataset", default="hostguard_ops", help="Dataset ID to evaluate")
    parser.add_argument("--top-k", type=int, default=3, help="Number of chunks to retrieve per question")
    parser.add_argument("--retrieval-only", action="store_true", help="Benchmark BM25 retrieval only (offline, no AI call)")
    args = parser.parse_args()

    if args.list:
        for ds in list_all_datasets():
            print(f"  • {ds.id:<26} [{ds.source:<7}] {len(ds.documents)} docs, {len(ds.questions)} questions — {ds.name}")
        return

    mode = "retrieval_only" if args.retrieval_only else "full_ai"
    print(f"[RAG-LAB] Running dataset={args.dataset} (mode={mode}, top_k={args.top_k})...")
    run = run_rag_by_dataset_id(args.dataset, top_k=args.top_k, mode=mode)
    m = run["metrics"]
    print(
        f"[RAG-LAB] Complete (run={run['run_id']}, trace={run['trace_id'][:12]}): "
        f"score={m['overall_score']}/100 | recall={m['retrieval_recall']}% | "
        f"keywords={m['keyword_accuracy']}% | citations={m['citation_accuracy']}% | "
        f"tokens={m['total_tokens']} | {run['duration_ms']:.1f} ms"
    )


if __name__ == "__main__":
    main()
