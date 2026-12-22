"""OpenTelemetry-compatible data models for HostGuard AI execution traces."""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


def new_trace_id() -> str:
    """Return a W3C Trace Context compatible 128-bit lowercase hex trace ID (32 chars)."""
    return secrets.token_hex(16)


def new_span_id() -> str:
    """Return a W3C Trace Context compatible 64-bit lowercase hex span ID (16 chars)."""
    return secrets.token_hex(8)


def now_unix_nano() -> int:
    return time.time_ns()


def utc_iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class SpanEvent:
    """Timestamped structured event attached to a span."""

    name: str
    time_unix_nano: int = field(default_factory=now_unix_nano)
    attributes: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "time_unix_nano": self.time_unix_nano,
            "attributes": self.attributes,
        }


@dataclass
class Span:
    """OpenTelemetry-compatible span capturing one step of an AI triage run."""

    trace_id: str
    span_id: str
    name: str
    parent_span_id: str | None = None
    kind: str = "INTERNAL"  # INTERNAL | CLIENT | SERVER | PRODUCER | CONSUMER
    start_time_unix_nano: int = field(default_factory=now_unix_nano)
    end_time_unix_nano: int | None = None
    duration_ms: float = 0.0
    status_code: str = "OK"  # OK | ERROR | UNSET
    status_message: str = ""
    attributes: dict[str, Any] = field(default_factory=dict)
    events: list[SpanEvent] = field(default_factory=list)

    def set_attribute(self, key: str, value: Any) -> None:
        if value is not None:
            self.attributes[key] = value

    def add_event(self, name: str, attributes: dict[str, Any] | None = None) -> None:
        self.events.append(SpanEvent(name=name, attributes=dict(attributes or {})))

    def record_error(self, exc: BaseException | str) -> None:
        self.status_code = "ERROR"
        msg = f"{type(exc).__name__}: {exc}" if isinstance(exc, BaseException) else str(exc)
        self.status_message = msg[:500]
        self.add_event(
            "exception",
            {
                "exception.type": type(exc).__name__ if isinstance(exc, BaseException) else "Error",
                "exception.message": str(exc)[:500],
            },
        )

    def finish(self) -> None:
        if self.end_time_unix_nano is None:
            self.end_time_unix_nano = now_unix_nano()
        elapsed_ns = max(0, self.end_time_unix_nano - self.start_time_unix_nano)
        self.duration_ms = round(elapsed_ns / 1_000_000, 2)

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "parent_span_id": self.parent_span_id,
            "name": self.name,
            "kind": self.kind,
            "start_time_unix_nano": self.start_time_unix_nano,
            "end_time_unix_nano": self.end_time_unix_nano or self.start_time_unix_nano,
            "duration_ms": self.duration_ms,
            "status": {
                "code": self.status_code,
                "message": self.status_message,
            },
            "attributes": self.attributes,
            "events": [e.to_dict() for e in self.events],
        }


@dataclass
class TraceRecord:
    """Complete execution trace for one HostGuard AI run (root span + all child spans)."""

    trace_id: str
    service_name: str
    operation_name: str
    started_at: str
    ended_at: str
    duration_ms: float
    status_code: str
    status_message: str
    summary: dict[str, Any] = field(default_factory=dict)
    spans: list[Span] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "hostguard.otel.trace/v1",
            "trace_id": self.trace_id,
            "service_name": self.service_name,
            "operation_name": self.operation_name,
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "duration_ms": self.duration_ms,
            "status": {
                "code": self.status_code,
                "message": self.status_message,
            },
            "summary": self.summary,
            "span_count": len(self.spans),
            "spans": [s.to_dict() for s in self.spans],
        }
