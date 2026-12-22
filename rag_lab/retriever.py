"""Zero-dependency BM25 lexical retriever for HostGuard RAG Lab."""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any

from rag_lab.models import RagDocument

_TOKEN_RE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._:/-]*")
_STOPWORDS = frozenset(
    {
        "a", "an", "and", "are", "as", "at", "be", "by", "do", "for", "from",
        "how", "i", "if", "in", "is", "it", "of", "on", "or", "should", "that",
        "the", "this", "to", "what", "when", "where", "which", "who", "with", "you",
    }
)


def tokenize(text: str) -> list[str]:
    tokens: list[str] = []
    for raw in _TOKEN_RE.findall(str(text or "").lower()):
        if raw in _STOPWORDS or len(raw) < 2:
            continue
        tokens.append(raw)
        # Also index sub-tokens split on punctuation so "CVE-2025-14847" matches "14847" and "2025"
        if any(ch in raw for ch in "._:/-"):
            for part in re.split(r"[._:/-]+", raw):
                if len(part) >= 2 and part not in _STOPWORDS:
                    tokens.append(part)
    return tokens


class BM25Retriever:
    """In-memory Okapi BM25 retriever (zero external dependencies)."""

    def __init__(self, documents: list[RagDocument], k1: float = 1.5, b: float = 0.75) -> None:
        self.documents = documents
        self.k1 = k1
        self.b = b
        self._doc_tokens: list[list[str]] = [
            tokenize(f"{d.title} {d.title} {' '.join(d.tags)} {d.content}") for d in documents
        ]
        self._term_freqs: list[Counter[str]] = [Counter(toks) for toks in self._doc_tokens]
        self._doc_lens: list[int] = [len(toks) for toks in self._doc_tokens]
        self._avgdl = (sum(self._doc_lens) / len(self._doc_lens)) if self._doc_lens else 1.0

        df: Counter[str] = Counter()
        for tf in self._term_freqs:
            for term in tf:
                df[term] += 1
        n_docs = len(documents)
        self._idf: dict[str, float] = {
            term: math.log(1.0 + (n_docs - freq + 0.5) / (freq + 0.5))
            for term, freq in df.items()
        }

    def retrieve(self, query: str, top_k: int = 3) -> list[dict[str, Any]]:
        if not self.documents or top_k <= 0:
            return []
        q_terms = tokenize(query)
        q_unique = list(dict.fromkeys(q_terms))
        scored: list[tuple[float, list[str], RagDocument]] = []

        for idx, doc in enumerate(self.documents):
            tf = self._term_freqs[idx]
            dl = self._doc_lens[idx]
            score = 0.0
            matched: list[str] = []
            for term in q_unique:
                freq = tf.get(term, 0)
                if freq <= 0:
                    continue
                matched.append(term)
                idf = self._idf.get(term, 0.0)
                denom = freq + self.k1 * (1.0 - self.b + self.b * (dl / self._avgdl))
                score += idf * ((freq * (self.k1 + 1.0)) / max(denom, 1e-9))
            if score > 0:
                scored.append((score, matched, doc))

        scored.sort(key=lambda item: item[0], reverse=True)
        return [
            {
                "id": doc.id,
                "title": doc.title,
                "tags": doc.tags,
                "content": doc.content,
                "score": round(score, 4),
                "matched_terms": matched,
            }
            for score, matched, doc in scored[:top_k]
        ]
