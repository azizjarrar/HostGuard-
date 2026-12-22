"""Data models and schema definition for HostGuard RAG Lab datasets and evaluation runs."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

DATASET_SCHEMA_VERSION = "hostguard.rag.dataset/v1"

DATASET_TEMPLATE: dict[str, Any] = {
    "schema": DATASET_SCHEMA_VERSION,
    "id": "my_custom_dataset",
    "name": "My Security Knowledge Base",
    "description": "Short description of what this dataset tests.",
    "documents": [
        {
            "id": "doc_1",
            "title": "Sample Security Runbook",
            "content": "Plain text content of the document the RAG agent will retrieve from.",
            "tags": ["firewall", "windows"],
        }
    ],
    "questions": [
        {
            "id": "q1",
            "query": "What should I check first for an exposed port?",
            "expected_doc_ids": ["doc_1"],
            "expected_keywords": ["firewall", "bind"],
            "reference_answer": "Verify the bind address and check matching inbound firewall rules.",
        }
    ],
}


@dataclass(frozen=True)
class RagDocument:
    id: str
    title: str
    content: str
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "content": self.content,
            "tags": self.tags,
        }


@dataclass(frozen=True)
class RagQuestion:
    id: str
    query: str
    expected_doc_ids: list[str] = field(default_factory=list)
    expected_keywords: list[str] = field(default_factory=list)
    reference_answer: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "query": self.query,
            "expected_doc_ids": self.expected_doc_ids,
            "expected_keywords": self.expected_keywords,
            "reference_answer": self.reference_answer,
        }


@dataclass(frozen=True)
class RagDataset:
    id: str
    name: str
    description: str
    source: str  # "builtin" | "custom"
    documents: list[RagDocument]
    questions: list[RagQuestion]

    def to_dict(self, include_items: bool = True) -> dict[str, Any]:
        base: dict[str, Any] = {
            "schema": DATASET_SCHEMA_VERSION,
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "source": self.source,
            "document_count": len(self.documents),
            "question_count": len(self.questions),
        }
        if include_items:
            base["documents"] = [d.to_dict() for d in self.documents]
            base["questions"] = [q.to_dict() for q in self.questions]
        return base
