"""Context-manager tracer recording nested spans for HostGuard AI runs."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from ai_telemetry.exporter import export_trace_otlp_if_configured
from ai_telemetry.models import (
    Span,
    TraceRecord,
    new_span_id,
    new_trace_id,
    now_unix_nano,
    utc_iso_now,
)
from ai_telemetry.reporter import DEFAULT_TRACES_PATH, record_trace


class TraceSession:
    """Tracks one complete AI triage run with a root span and ordered child spans."""

    def __init__(
        self,
        operation_name: str = "ai.triage_run",
        service_name: str = "hostguard-ai",
        traces_path: Path | str = DEFAULT_TRACES_PATH,
    ) -> None:
        self.trace_id = new_trace_id()
        self.operation_name = operation_name
        self.service_name = service_name
        self.traces_path = Path(traces_path)
        self.started_at = utc_iso_now()
        self.root_span = Span(
            trace_id=self.trace_id,
            span_id=new_span_id(),
            name=operation_name,
            parent_span_id=None,
            kind="INTERNAL",
            start_time_unix_nano=now_unix_nano(),
        )
        self._spans: list[Span] = [self.root_span]
        self._stack: list[Span] = [self.root_span]
        self.summary: dict[str, Any] = {}
        self._finished = False

    def set_attribute(self, key: str, value: Any) -> None:
        self.root_span.set_attribute(key, value)

    def add_event(self, name: str, attributes: dict[str, Any] | None = None) -> None:
        self.root_span.add_event(name, attributes)

    def set_summary(self, **kwargs: Any) -> None:
        for k, v in kwargs.items():
            if v is not None:
                self.summary[k] = v

    @contextmanager
    def span(
        self,
        name: str,
        *,
        kind: str = "INTERNAL",
        attributes: dict[str, Any] | None = None,
    ) -> Iterator[Span]:
        """Open a nested child span attached to the current active span."""
        parent = self._stack[-1] if self._stack else self.root_span
        child = Span(
            trace_id=self.trace_id,
            span_id=new_span_id(),
            parent_span_id=parent.span_id,
            name=name,
            kind=kind,
            attributes=dict(attributes or {}),
        )
        self._spans.append(child)
        self._stack.append(child)
        try:
            yield child
        except BaseException as exc:
            child.record_error(exc)
            raise
        finally:
            child.finish()
            if self._stack and self._stack[-1] is child:
                self._stack.pop()

    def finish(self, error: BaseException | None = None) -> dict[str, Any]:
        """Finalize root span, persist trace to data/ai_traces.jsonl, and optionally export OTLP."""
        if self._finished:
            return {}
        self._finished = True

        if error is not None:
            self.root_span.record_error(error)
            self.summary.setdefault("error", f"{type(error).__name__}: {error}"[:300])

        self.root_span.finish()
        ended_at = utc_iso_now()

        # Roll up status if any child errored without root recording it
        status_code = self.root_span.status_code
        status_msg = self.root_span.status_message
        if status_code == "OK":
            for s in self._spans[1:]:
                if s.status_code == "ERROR":
                    status_code = "ERROR"
                    status_msg = s.status_message
                    break

        record = TraceRecord(
            trace_id=self.trace_id,
            service_name=self.service_name,
            operation_name=self.operation_name,
            started_at=self.started_at,
            ended_at=ended_at,
            duration_ms=self.root_span.duration_ms,
            status_code=status_code,
            status_message=status_msg,
            summary=self.summary,
            spans=self._spans,
        )
        saved = record_trace(record, output_path=self.traces_path)
        otlp = export_trace_otlp_if_configured(record)
        if otlp.get("configured"):
            saved["otlp_export"] = otlp
        return saved
