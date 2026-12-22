"""Real-time log monitor: reads each source, clears normal logs, and builds one unified batch."""

from __future__ import annotations

import time
from typing import Callable

from log_watchers.filters import clear_normal_logs
from log_watchers.logs import LogFetcher
from log_watchers.models import LogEntry, LogSource

MAX_PRINTED_LINES = 20


def collect_suspicious_from_source(log_fetcher: LogFetcher, source: LogSource) -> list[LogEntry]:
    """Read new lines from ONE source and clear normal logs before returning."""
    raw_entries = log_fetcher.fetch_for_source(source)
    if not raw_entries:
        return []
    return clear_normal_logs(raw_entries)


def format_tagged_line(entry: LogEntry) -> str:
    """Attach the source tag at the end of a log line so the AI knows where it came from."""
    return f"{entry.line} [source={entry.source_name} | kind={entry.source_kind}]"


def collect_unified_batch(log_fetcher: LogFetcher, sources: list[LogSource]) -> list[str]:
    """Run per-source collection + normal-log clearing, then regroup into ONE tagged batch."""
    batch: list[str] = []

    for source in sources:
        suspicious_entries = collect_suspicious_from_source(log_fetcher, source)
        for entry in suspicious_entries:
            batch.append(format_tagged_line(entry))

    return batch


def run_monitor(
    sources: list[LogSource],
    current_os: str,
    poll_seconds: float = 2.0,
    max_cycles: int | None = None,
    on_batch: Callable[[list[str]], None] | None = None,
) -> None:
    """Continuously collect per-source suspicious logs into one unified tagged batch."""
    print(f"Detected OS: {current_os}")
    print("\n[Log Sources]")
    for s in sources:
        status = "FOUND" if s.path.exists() else "waiting (not found yet)"
        print(f"  - [{s.kind}] {s.path} ({status})")

    # Jump to the end of each existing file so old rows (even millions) are skipped.
    log_fetcher = LogFetcher(sources, start_at_end=True)

    print(f"\nWatching logs every {poll_seconds}s (normal logs cleared)... (Press Ctrl+C to stop)\n")

    cycle = 0
    try:
        while max_cycles is None or cycle < max_cycles:
            try:
                # Read each source -> clear normal logs -> regroup into ONE batch
                batch = collect_unified_batch(log_fetcher, sources)
                if batch:
                    print(f"[SUSPICIOUS BATCH] {len(batch)} item(s):")
                    for tagged_line in batch[:MAX_PRINTED_LINES]:
                        print(f"  - {tagged_line!a}")
                    if len(batch) > MAX_PRINTED_LINES:
                        print(f"  ... and {len(batch) - MAX_PRINTED_LINES} more")
                    if on_batch:
                        on_batch(batch)
            except Exception as exc:  # noqa: BLE001 - one bad batch must never stop the whole agent
                print(f"[LOGS] WARNING: log cycle failed: {exc!r}")

            cycle += 1
            if max_cycles is None or cycle < max_cycles:
                time.sleep(poll_seconds)
    except KeyboardInterrupt:
        print("\nStopped cleanly.")
