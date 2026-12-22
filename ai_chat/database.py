"""Local SQLite persistence for multi-conversation AI Infrastructure Chat (data/hostguard.db)."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ai_chat.models import ChatConversation, ChatMessage

DEFAULT_DB_PATH = Path("data/hostguard.db")
DEFAULT_WINDOW_SIZE = 20


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class ChatDatabase:
    """Stores conversations and messages per user inside data/hostguard.db."""

    def __init__(self, db_path: Path | str = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS chat_conversations (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id     INTEGER NOT NULL,
                    title       TEXT NOT NULL,
                    created_at  TEXT NOT NULL,
                    updated_at  TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_chat_conv_user
                    ON chat_conversations (user_id, updated_at DESC);

                CREATE TABLE IF NOT EXISTS chat_messages (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    conversation_id INTEGER NOT NULL,
                    role            TEXT NOT NULL CHECK (role IN ('user', 'assistant')),
                    content         TEXT NOT NULL,
                    tool_calls_json TEXT NOT NULL DEFAULT '[]',
                    trace_id        TEXT,
                    model           TEXT,
                    total_tokens    INTEGER,
                    duration_ms     REAL,
                    created_at      TEXT NOT NULL,
                    FOREIGN KEY (conversation_id) REFERENCES chat_conversations(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_chat_msg_conv
                    ON chat_messages (conversation_id, id ASC);
                """
            )

    def create_conversation(self, user_id: int, title: str = "New chat") -> ChatConversation:
        now = _utc_now()
        clean_title = (title or "New chat").strip()[:80] or "New chat"
        with self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO chat_conversations (user_id, title, created_at, updated_at) VALUES (?, ?, ?, ?)",
                (int(user_id), clean_title, now, now),
            )
            conv_id = int(cur.lastrowid)
        return ChatConversation(
            id=conv_id,
            user_id=int(user_id),
            title=clean_title,
            created_at=now,
            updated_at=now,
            message_count=0,
        )

    def list_conversations(self, user_id: int) -> list[ChatConversation]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT c.id, c.user_id, c.title, c.created_at, c.updated_at,
                       COUNT(m.id) AS message_count
                FROM chat_conversations c
                LEFT JOIN chat_messages m ON m.conversation_id = c.id
                WHERE c.user_id = ?
                GROUP BY c.id
                ORDER BY c.updated_at DESC, c.id DESC
                """,
                (int(user_id),),
            ).fetchall()
        return [
            ChatConversation(
                id=int(r["id"]),
                user_id=int(r["user_id"]),
                title=str(r["title"]),
                created_at=str(r["created_at"]),
                updated_at=str(r["updated_at"]),
                message_count=int(r["message_count"]),
            )
            for r in rows
        ]

    def get_conversation(self, conversation_id: int, user_id: int) -> ChatConversation | None:
        with self._connect() as conn:
            r = conn.execute(
                """
                SELECT c.id, c.user_id, c.title, c.created_at, c.updated_at,
                       COUNT(m.id) AS message_count
                FROM chat_conversations c
                LEFT JOIN chat_messages m ON m.conversation_id = c.id
                WHERE c.id = ? AND c.user_id = ?
                GROUP BY c.id
                """,
                (int(conversation_id), int(user_id)),
            ).fetchone()
        if not r:
            return None
        return ChatConversation(
            id=int(r["id"]),
            user_id=int(r["user_id"]),
            title=str(r["title"]),
            created_at=str(r["created_at"]),
            updated_at=str(r["updated_at"]),
            message_count=int(r["message_count"]),
        )

    def rename_conversation(self, conversation_id: int, user_id: int, title: str) -> ChatConversation | None:
        clean_title = (title or "").strip()[:80]
        if not clean_title:
            raise ValueError("Conversation title cannot be empty.")
        now = _utc_now()
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE chat_conversations SET title = ?, updated_at = ? WHERE id = ? AND user_id = ?",
                (clean_title, now, int(conversation_id), int(user_id)),
            )
            if cur.rowcount == 0:
                return None
        return self.get_conversation(conversation_id, user_id)

    def delete_conversation(self, conversation_id: int, user_id: int) -> bool:
        with self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM chat_conversations WHERE id = ? AND user_id = ?",
                (int(conversation_id), int(user_id)),
            )
            return cur.rowcount > 0

    def add_message(
        self,
        conversation_id: int,
        role: str,
        content: str,
        *,
        tool_calls: list[dict[str, Any]] | None = None,
        trace_id: str | None = None,
        model: str | None = None,
        total_tokens: int | None = None,
        duration_ms: float | None = None,
    ) -> ChatMessage:
        if role not in ("user", "assistant"):
            raise ValueError("Message role must be 'user' or 'assistant'.")
        now = _utc_now()
        tc_list = list(tool_calls or [])
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO chat_messages
                    (conversation_id, role, content, tool_calls_json, trace_id, model, total_tokens, duration_ms, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    int(conversation_id),
                    role,
                    str(content),
                    json.dumps(tc_list, ensure_ascii=False),
                    trace_id,
                    model,
                    total_tokens,
                    duration_ms,
                    now,
                ),
            )
            msg_id = int(cur.lastrowid)
            conn.execute(
                "UPDATE chat_conversations SET updated_at = ? WHERE id = ?",
                (now, int(conversation_id)),
            )
        return ChatMessage(
            id=msg_id,
            conversation_id=int(conversation_id),
            role=role,
            content=str(content),
            tool_calls=tc_list,
            trace_id=trace_id,
            model=model,
            total_tokens=total_tokens,
            duration_ms=duration_ms,
            created_at=now,
        )

    def get_messages(self, conversation_id: int, limit: int | None = None) -> list[ChatMessage]:
        """Return messages ordered oldest-first (if limit set, returns only the last N messages)."""
        with self._connect() as conn:
            if limit is not None and limit > 0:
                rows = conn.execute(
                    """
                    SELECT * FROM (
                        SELECT * FROM chat_messages
                        WHERE conversation_id = ?
                        ORDER BY id DESC
                        LIMIT ?
                    ) ORDER BY id ASC
                    """,
                    (int(conversation_id), int(limit)),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM chat_messages WHERE conversation_id = ? ORDER BY id ASC",
                    (int(conversation_id),),
                ).fetchall()

        messages: list[ChatMessage] = []
        for r in rows:
            try:
                tcs = json.loads(r["tool_calls_json"] or "[]")
                if not isinstance(tcs, list):
                    tcs = []
            except json.JSONDecodeError:
                tcs = []
            messages.append(
                ChatMessage(
                    id=int(r["id"]),
                    conversation_id=int(r["conversation_id"]),
                    role=str(r["role"]),
                    content=str(r["content"]),
                    tool_calls=tcs,
                    trace_id=r["trace_id"],
                    model=r["model"],
                    total_tokens=r["total_tokens"],
                    duration_ms=r["duration_ms"],
                    created_at=str(r["created_at"]),
                )
            )
        return messages

    def get_recent_messages(
        self,
        conversation_id: int,
        window_size: int = DEFAULT_WINDOW_SIZE,
    ) -> list[ChatMessage]:
        """Return ONLY the last N messages for sliding-window LLM context."""
        return self.get_messages(conversation_id, limit=max(1, int(window_size)))
