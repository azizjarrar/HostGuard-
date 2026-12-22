"""HostGuard RAG Agent runner & evaluator (BM25 retriever + LLM generator + OTel tracing)."""

from __future__ import annotations

import json
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ai.config import AIConfig, load_ai_config
from ai_telemetry import DEFAULT_TRACES_PATH, TraceSession
from gathering_information_watcher_connector_to_ai.client import (
    AIConnectorError,
    send_conversation_with_metadata,
)
from rag_lab.datasets import DEFAULT_CUSTOM_DATASETS_DIR, get_dataset_by_id
from rag_lab.models import RagDataset
from rag_lab.reporter import DEFAULT_RAG_RUNS_PATH, save_rag_run
from rag_lab.retriever import BM25Retriever

RAG_SYSTEM_PROMPT = """You are HostGuard RAG Agent, a precise defensive security assistant answering ONLY from the provided retrieved context documents.

RULES:
1. Answer strictly using facts from the retrieved documents. If the context does not contain the answer, say so honestly.
2. Always cite the exact document ID(s) you used in `cited_doc_ids` (e.g. ["hg_port_3306"]).
3. Keep `answer` concise, clear, and include exact commands when present in the context.
4. Return ONE valid JSON object (no markdown fences, no extra prose):

{
  "answer": "Concise grounded answer citing facts from the retrieved documents.",
  "cited_doc_ids": ["doc_id_1"],
  "confidence": "HIGH" | "MEDIUM" | "LOW"
}
"""


def _extract_json_dict(raw_text: str) -> dict[str, Any]:
    cleaned = str(raw_text or "").strip()
    if cleaned.startswith("```"):
        cleaned = cleaned.strip("`")
        if cleaned.lower().startswith("json"):
            cleaned = cleaned[4:].strip()
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start != -1 and end > start:
        try:
            parsed = json.loads(cleaned[start : end + 1])
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass
    return {"answer": str(raw_text or "").strip(), "cited_doc_ids": [], "confidence": "LOW"}


def _build_rag_messages(query: str, retrieved: list[dict[str, Any]]) -> list[dict[str, str]]:
    if retrieved:
        ctx_blocks = [
            f"[{doc['id']}] {doc['title']} (score={doc['score']})\n{doc['content']}"
            for doc in retrieved
        ]
        context_text = "\n\n---\n\n".join(ctx_blocks)
    else:
        context_text = "(No relevant documents retrieved.)"

    user_content = (
        f"RETRIEVED CONTEXT:\n{context_text}\n\n"
        f"QUESTION:\n{query}\n\n"
        "Respond with the JSON object only."
    )
    return [
        {"role": "system", "content": RAG_SYSTEM_PROMPT},
        {"role": "user", "content": user_content},
    ]


def _compute_recall(expected_ids: list[str], retrieved_ids: list[str]) -> float:
    if not expected_ids:
        return 1.0
    hits = sum(1 for eid in expected_ids if eid in retrieved_ids)
    return hits / len(expected_ids)


def _compute_mrr(expected_ids: list[str], retrieved_ids: list[str]) -> float:
    if not expected_ids:
        return 1.0
    exp_set = set(expected_ids)
    for rank, rid in enumerate(retrieved_ids, start=1):
        if rid in exp_set:
            return 1.0 / rank
    return 0.0


def evaluate_rag_dataset(
    dataset: RagDataset,
    *,
    top_k: int = 3,
    mode: str = "full_ai",  # "full_ai" | "retrieval_only"
    ai_config: AIConfig | None = None,
    runs_path: Path | str = DEFAULT_RAG_RUNS_PATH,
    traces_path: Path | str = DEFAULT_TRACES_PATH,
) -> dict[str, Any]:
    """Run the RAG agent on every question in a dataset, score it, trace it, and save history."""
    if mode not in ("full_ai", "retrieval_only"):
        raise ValueError("mode must be 'full_ai' or 'retrieval_only'.")
    top_k = max(1, min(10, int(top_k)))

    cfg_ai = ai_config or load_ai_config()
    if mode == "full_ai" and not cfg_ai.is_configured:
        raise AIConnectorError(
            f"AI provider '{cfg_ai.provider}' is not configured in .env. Use retrieval_only mode or configure an API key."
        )

    run_id = secrets.token_hex(6)
    started_at = datetime.now(timezone.utc).isoformat()
    t0 = time.perf_counter()

    tracer = TraceSession(
        operation_name="rag.evaluate_dataset",
        service_name="hostguard-rag-agent",
        traces_path=traces_path,
    )
    tracer.set_attribute("hostguard.rag.dataset_id", dataset.id)
    tracer.set_attribute("hostguard.rag.mode", mode)
    tracer.set_attribute("hostguard.rag.top_k", top_k)
    tracer.set_attribute("hostguard.rag.question_count", len(dataset.questions))
    tracer.set_summary(
        provider=cfg_ai.provider if mode == "full_ai" else "local_bm25",
        model=cfg_ai.model if mode == "full_ai" else "bm25-only",
        report_mode=f"rag_{mode}",
    )

    retriever = BM25Retriever(dataset.documents)
    question_results: list[dict[str, Any]] = []
    total_input_tokens = 0
    total_output_tokens = 0
    total_tokens = 0
    caught_err: BaseException | None = None

    try:
        for q in dataset.questions:
            q_t0 = time.perf_counter()
            with tracer.span(
                f"rag.retrieve:{q.id}",
                attributes={"hostguard.rag.query": q.query[:200], "hostguard.rag.top_k": top_k},
            ) as sp_ret:
                retrieved = retriever.retrieve(q.query, top_k=top_k)
                retrieved_ids = [r["id"] for r in retrieved]
                recall = _compute_recall(q.expected_doc_ids, retrieved_ids)
                mrr = _compute_mrr(q.expected_doc_ids, retrieved_ids)
                sp_ret.set_attribute("hostguard.rag.retrieved_ids", retrieved_ids)
                sp_ret.set_attribute("hostguard.rag.recall", round(recall, 3))

            answer_text = ""
            cited_ids: list[str] = []
            valid_citations: list[str] = []
            hallucinated_citations: list[str] = []
            keyword_hits: list[str] = []
            keyword_misses: list[str] = []
            keyword_score = 0.0
            citation_score = 0.0
            confidence = "LOCAL"
            q_in_tok: int | None = None
            q_out_tok: int | None = None
            q_tot_tok: int | None = None

            if mode == "full_ai":
                messages = _build_rag_messages(q.query, retrieved)
                with tracer.span(
                    f"rag.generate:{q.id}",
                    kind="CLIENT",
                    attributes={
                        "gen_ai.system": cfg_ai.provider,
                        "gen_ai.request.model": cfg_ai.model,
                    },
                ) as sp_gen:
                    llm_res = send_conversation_with_metadata(cfg_ai, messages, timeout=60.0, max_tokens=2000)
                    parsed = _extract_json_dict(llm_res.content)
                    answer_text = str(parsed.get("answer") or "").strip()
                    raw_cites = parsed.get("cited_doc_ids") or []
                    cited_ids = [str(c).strip() for c in raw_cites if str(c).strip()] if isinstance(raw_cites, list) else []
                    confidence = str(parsed.get("confidence") or "MEDIUM").upper()
                    q_in_tok = llm_res.input_tokens
                    q_out_tok = llm_res.output_tokens
                    q_tot_tok = llm_res.total_tokens
                    if isinstance(q_in_tok, int):
                        total_input_tokens += q_in_tok
                    if isinstance(q_out_tok, int):
                        total_output_tokens += q_out_tok
                    if isinstance(q_tot_tok, int):
                        total_tokens += q_tot_tok
                    sp_gen.set_attribute("gen_ai.usage.input_tokens", q_in_tok)
                    sp_gen.set_attribute("gen_ai.usage.output_tokens", q_out_tok)
                    sp_gen.set_attribute("gen_ai.usage.total_tokens", q_tot_tok)
                    sp_gen.set_attribute("hostguard.rag.cited_doc_ids", cited_ids)

                retrieved_set = set(retrieved_ids)
                valid_citations = [c for c in cited_ids if c in retrieved_set]
                hallucinated_citations = [c for c in cited_ids if c not in retrieved_set]
                if q.expected_doc_ids:
                    citation_score = (
                        sum(1 for eid in q.expected_doc_ids if eid in valid_citations) / len(q.expected_doc_ids)
                        if not hallucinated_citations
                        else max(
                            0.0,
                            (sum(1 for eid in q.expected_doc_ids if eid in valid_citations) / len(q.expected_doc_ids))
                            - 0.25,
                        )
                    )
                else:
                    citation_score = 1.0 if (valid_citations and not hallucinated_citations) else 0.0

                lower_answer = answer_text.lower()
                for kw in q.expected_keywords:
                    if kw.lower() in lower_answer:
                        keyword_hits.append(kw)
                    else:
                        keyword_misses.append(kw)
                keyword_score = (len(keyword_hits) / len(q.expected_keywords)) if q.expected_keywords else 1.0
                q_score = round((0.40 * recall + 0.35 * keyword_score + 0.25 * citation_score) * 100, 1)
            else:
                # Offline BM25 retrieval-only benchmark (checks keyword presence inside retrieved chunks)
                combined_ctx = " ".join(r["content"] for r in retrieved).lower()
                for kw in q.expected_keywords:
                    if kw.lower() in combined_ctx:
                        keyword_hits.append(kw)
                    else:
                        keyword_misses.append(kw)
                keyword_score = (len(keyword_hits) / len(q.expected_keywords)) if q.expected_keywords else 1.0
                answer_text = (
                    f"[Retrieval-only] Retrieved {len(retrieved)} chunk(s): {', '.join(retrieved_ids) or 'none'}."
                )
                citation_score = recall
                q_score = round((0.60 * recall + 0.40 * keyword_score) * 100, 1)

            q_duration_ms = round((time.perf_counter() - q_t0) * 1000, 1)
            question_results.append(
                {
                    "id": q.id,
                    "query": q.query,
                    "reference_answer": q.reference_answer,
                    "expected_doc_ids": q.expected_doc_ids,
                    "retrieved_docs": [
                        {
                            "id": r["id"],
                            "title": r["title"],
                            "score": r["score"],
                            "matched_terms": r["matched_terms"],
                        }
                        for r in retrieved
                    ],
                    "answer": answer_text,
                    "confidence": confidence,
                    "cited_doc_ids": cited_ids,
                    "valid_citations": valid_citations,
                    "hallucinated_citations": hallucinated_citations,
                    "keyword_hits": keyword_hits,
                    "keyword_misses": keyword_misses,
                    "retrieval_recall": round(recall * 100, 1),
                    "mrr": round(mrr, 3),
                    "keyword_accuracy": round(keyword_score * 100, 1),
                    "citation_accuracy": round(citation_score * 100, 1),
                    "score": q_score,
                    "duration_ms": q_duration_ms,
                    "input_tokens": q_in_tok,
                    "output_tokens": q_out_tok,
                    "total_tokens": q_tot_tok,
                }
            )

        n = max(1, len(question_results))
        avg_recall = round(sum(r["retrieval_recall"] for r in question_results) / n, 1)
        avg_mrr = round(sum(r["mrr"] for r in question_results) / n, 3)
        avg_kw = round(sum(r["keyword_accuracy"] for r in question_results) / n, 1)
        avg_cite = round(sum(r["citation_accuracy"] for r in question_results) / n, 1)
        overall_score = round(sum(r["score"] for r in question_results) / n, 1)
        total_duration_ms = round((time.perf_counter() - t0) * 1000, 1)
        ended_at = datetime.now(timezone.utc).isoformat()

        grade = (
            "LOW"
            if overall_score >= 85
            else "MEDIUM"
            if overall_score >= 65
            else "HIGH"
        )
        tracer.set_summary(
            overall_risk=grade,
            findings_count=len(question_results),
            input_tokens=total_input_tokens if mode == "full_ai" else None,
            output_tokens=total_output_tokens if mode == "full_ai" else None,
            total_tokens=total_tokens if mode == "full_ai" else None,
            unverified_cves_removed=sum(len(r["hallucinated_citations"]) for r in question_results),
        )

        record: dict[str, Any] = {
            "run_id": run_id,
            "trace_id": tracer.trace_id,
            "started_at": started_at,
            "ended_at": ended_at,
            "duration_ms": total_duration_ms,
            "dataset_id": dataset.id,
            "dataset_name": dataset.name,
            "dataset_source": dataset.source,
            "mode": mode,
            "top_k": top_k,
            "provider": cfg_ai.provider if mode == "full_ai" else "local_bm25",
            "model": cfg_ai.model if mode == "full_ai" else "bm25-only",
            "metrics": {
                "overall_score": overall_score,
                "retrieval_recall": avg_recall,
                "mrr": avg_mrr,
                "keyword_accuracy": avg_kw,
                "citation_accuracy": avg_cite,
                "total_questions": len(question_results),
                "total_input_tokens": total_input_tokens,
                "total_output_tokens": total_output_tokens,
                "total_tokens": total_tokens,
            },
            "results": question_results,
        }
        return save_rag_run(record, output_path=runs_path)
    except BaseException as exc:
        caught_err = exc
        raise
    finally:
        tracer.finish(error=caught_err)


def run_rag_by_dataset_id(
    dataset_id: str,
    *,
    top_k: int = 3,
    mode: str = "full_ai",
    datasets_dir: Path | str = DEFAULT_CUSTOM_DATASETS_DIR,
    runs_path: Path | str = DEFAULT_RAG_RUNS_PATH,
) -> dict[str, Any]:
    ds = get_dataset_by_id(dataset_id, datasets_dir=datasets_dir)
    if ds is None:
        raise FileNotFoundError(f"RAG dataset '{dataset_id}' not found.")
    return evaluate_rag_dataset(ds, top_k=top_k, mode=mode, runs_path=runs_path)
