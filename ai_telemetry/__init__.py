"""Zero-dependency OpenTelemetry-compatible tracing for HostGuard AI runs."""

from ai_telemetry.exporter import build_otlp_payload, export_trace_otlp_if_configured
from ai_telemetry.models import Span, SpanEvent, TraceRecord
from ai_telemetry.reporter import DEFAULT_TRACES_PATH, read_traces, record_trace
from ai_telemetry.tracer import TraceSession

__all__ = [
    "DEFAULT_TRACES_PATH",
    "Span",
    "SpanEvent",
    "TraceRecord",
    "TraceSession",
    "build_otlp_payload",
    "export_trace_otlp_if_configured",
    "read_traces",
    "record_trace",
]
