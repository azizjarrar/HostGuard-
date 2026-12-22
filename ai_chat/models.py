"""Data models for multi-conversation HostGuard AI Infrastructure Chat."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class ChatConversation:
    id: int
    user_id: int
    title: str
    created_at: str
    updated_at: str
    message_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "user_id": self.user_id,
            "title": self.title,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "message_count": self.message_count,
        }


@dataclass(frozen=True)
class ChatMessage:
    id: int
    conversation_id: int
    role: str  # "user" | "assistant"
    content: str
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    trace_id: str | None = None
    model: str | None = None
    total_tokens: int | None = None
    duration_ms: float | None = None
    created_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "conversation_id": self.conversation_id,
            "role": self.role,
            "content": self.content,
            "tool_calls": self.tool_calls,
            "trace_id": self.trace_id,
            "model": self.model,
            "total_tokens": self.total_tokens,
            "duration_ms": self.duration_ms,
            "created_at": self.created_at,
        }
