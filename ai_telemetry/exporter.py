"""Optional zero-dependency OTLP/HTTP JSON exporter for external OpenTelemetry collectors."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any

from ai_telemetry.models import Span, TraceRecord

DEFAULT_OTEL_TIMEOUT = 5.0

_SPAN_KIND_MAP = {
    "INTERNAL": 1,
    "SERVER": 2,
    "CLIENT": 3,
    "PRODUCER": 4,
    "CONSUMER": 5,
}
_STATUS_CODE_MAP = {
    "UNSET": 0,
    "OK": 1,
    "ERROR": 2,
}


def _to_otlp_any_value(value: Any) -> dict[str, Any]:
    if isinstance(value, bool):
        return {"boolValue": value}
    if isinstance(value, int):
        return {"intValue": str(value)}
    if isinstance(value, float):
        return {"doubleValue": value}
    if isinstance(value, list):
        return {"arrayValue": {"values": [_to_otlp_any_value(v) for v in value[:50]]}}
    if isinstance(value, dict):
        return {"stringValue": json.dumps(value, ensure_ascii=False)[:1000]}
    return {"stringValue": str(value)[:1000]}


def _to_otlp_attributes(attrs: dict[str, Any]) -> list[dict[str, Any]]:
    return [{"key": str(k), "value": _to_otlp_any_value(v)} for k, v in attrs.items()]


def _span_to_otlp(span: Span) -> dict[str, Any]:
    return {
        "traceId": span.trace_id,
        "spanId": span.span_id,
        **({"parentSpanId": span.parent_span_id} if span.parent_span_id else {}),
        "name": span.name,
        "kind": _SPAN_KIND_MAP.get(span.kind.upper(), 1),
        "startTimeUnixNano": str(span.start_time_unix_nano),
        "endTimeUnixNano": str(span.end_time_unix_nano or span.start_time_unix_nano),
        "attributes": _to_otlp_attributes(span.attributes),
        "events": [
            {
                "name": ev.name,
                "timeUnixNano": str(ev.time_unix_nano),
                "attributes": _to_otlp_attributes(ev.attributes),
            }
            for ev in span.events
        ],
        "status": {
            "code": _STATUS_CODE_MAP.get(span.status_code.upper(), 0),
            "message": span.status_message,
        },
    }


def build_otlp_payload(trace: TraceRecord) -> dict[str, Any]:
    """Convert a TraceRecord into standard OTLP/JSON ExportTraceServiceRequest format."""
    return {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": _to_otlp_attributes(
                        {
                            "service.name": trace.service_name,
                            "hostguard.schema": "hostguard.otel.trace/v1",
                        }
                    )
                },
                "scopeSpans": [
                    {
                        "scope": {"name": "hostguard.ai_telemetry", "version": "0.1.0"},
                        "spans": [_span_to_otlp(s) for s in trace.spans],
                    }
                ],
            }
        ]
    }


def export_trace_otlp_if_configured(trace: TraceRecord, timeout: float = DEFAULT_OTEL_TIMEOUT) -> dict[str, Any]:
    """Best-effort OTLP/HTTP JSON export when HOSTGUARD_OTEL_ENDPOINT is set.

    Never raises and never logs header tokens/secrets.
    """
    raw_endpoint = (os.getenv("HOSTGUARD_OTEL_ENDPOINT") or os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT") or "").strip()
    if not raw_endpoint:
        return {"exported": False, "configured": False}

    url = raw_endpoint.rstrip("/")
    if not url.endswith("/v1/traces"):
        url = f"{url}/v1/traces"

    headers: dict[str, str] = {"Content-Type": "application/json"}
    raw_headers = (os.getenv("HOSTGUARD_OTEL_HEADERS") or os.getenv("OTEL_EXPORTER_OTLP_HEADERS") or "").strip()
    if raw_headers:
        for pair in raw_headers.split(","):
            if "=" in pair:
                k, v = pair.split("=", 1)
                if k.strip():
                    headers[k.strip()] = v.strip()

    body = json.dumps(build_otlp_payload(trace), ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return {"exported": 200 <= resp.status < 300, "configured": True, "status": resp.status}
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError) as exc:
        return {"exported": False, "configured": True, "error": str(exc)[:200]}
