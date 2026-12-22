"""HostGuard entry point: parses CLI flags, configures LogReporter, and starts the live log monitor."""

from __future__ import annotations

import argparse
import os
from pathlib import Path

from ai.config import apply_dotenv
from log_watchers import (
    DEFAULT_LOG_REPORT_PATH,
    LogReporter,
    LogSource,
    detect_os,
    get_default_sources,
    run_monitor,
)


def _build_demo_source() -> LogSource:
    """Create a local demo log file so live log reading can be tested on any machine."""
    demo_path = Path("data/demo_nginx_access.log")
    demo_path.parent.mkdir(parents=True, exist_ok=True)
    if not demo_path.exists():
        demo_path.write_text("", encoding="utf-8")
    return LogSource(name="demo_nginx", kind="nginx", path=demo_path)


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for HostGuard."""
    parser = argparse.ArgumentParser(description="HostGuard live suspicious log monitor")
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Watch a local data/demo_nginx_access.log file for quick live testing",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=2.0,
        help="Log polling interval in seconds (default: 2.0)",
    )
    parser.add_argument(
        "--report-file",
        type=Path,
        default=DEFAULT_LOG_REPORT_PATH,
        help=f"Path to local rolling JSONL suspicious-log report (default: {DEFAULT_LOG_REPORT_PATH})",
    )
    parser.add_argument(
        "--max-report-mb",
        type=float,
        default=100.0,
        help="Maximum rolling report file size in MB (default: 100.0)",
    )
    parser.add_argument(
        "--webhook",
        type=str,
        default="",
        help="Optional HTTP/HTTPS webhook URL for JSON event delivery (fallback: HOSTGUARD_WEBHOOK_URL)",
    )
    return parser


def main() -> None:
    apply_dotenv()
    parser = build_parser()
    args = parser.parse_args()

    if args.interval <= 0:
        parser.error("--interval must be greater than 0.")
    if args.max_report_mb <= 0:
        parser.error("--max-report-mb must be greater than 0.")

    max_bytes = max(1, int(args.max_report_mb * 1024 * 1024))
    webhook_url = (args.webhook or os.getenv("HOSTGUARD_WEBHOOK_URL", "")).strip()

    try:
        log_reporter = LogReporter(
            file_path=args.report_file,
            max_bytes=max_bytes,
            webhook_url=webhook_url,
        )
    except ValueError as exc:
        parser.error(str(exc))

    print(
        f"[Log Reporter]\n"
        f"  - Local JSONL: {log_reporter.file_path} (rolling cap: {args.max_report_mb:g} MB)\n"
        f"  - Webhook:     {log_reporter.webhook_reporter.url if log_reporter.webhook_reporter else 'disabled'}"
    )

    current_os = detect_os()
    sources = [_build_demo_source()] if args.demo else get_default_sources(current_os)
    run_monitor(
        sources=sources,
        current_os=current_os,
        poll_seconds=args.interval,
        on_batch=log_reporter.report_log_batch,
    )


if __name__ == "__main__":
    main()
