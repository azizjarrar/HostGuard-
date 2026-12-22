"""CLI viewer for HostGuard AI execution traces (`python -m ai_telemetry`)."""

from __future__ import annotations

import argparse

from ai_telemetry.reporter import DEFAULT_TRACES_PATH, read_traces


def main() -> None:
    parser = argparse.ArgumentParser(description="Inspect HostGuard OpenTelemetry-compatible AI traces")
    parser.add_argument("--path", default=str(DEFAULT_TRACES_PATH), help="Path to ai_traces.jsonl")
    parser.add_argument("--limit", type=int, default=10, help="Maximum recent traces to display")
    args = parser.parse_args()

    traces = read_traces(args.path, limit=args.limit)
    if not traces:
        print(f"[AI-TELEMETRY] No traces found in {args.path}.")
        return

    print(f"[AI-TELEMETRY] Showing {len(traces)} most recent trace(s) from {args.path}:")
    for t in traces:
        s = t.get("summary") or {}
        st = (t.get("status") or {}).get("code", "OK")
        tok = s.get("total_tokens")
        tok_txt = f"tokens={tok}" if tok is not None else "tokens=n/a"
        print(
            f"  • {t['trace_id'][:12]} | {st:<5} | {t.get('duration_ms', 0):>8.1f} ms | "
            f"{s.get('provider', '?')}/{s.get('model', '?')} | mode={s.get('report_mode', '?')} | "
            f"risk={s.get('overall_risk', '?')} | findings={s.get('findings_count', 0)} | {tok_txt} | "
            f"spans={t.get('span_count', 0)}"
        )


if __name__ == "__main__":
    main()
