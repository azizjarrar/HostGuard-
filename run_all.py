"""Unified HostGuard launcher: runs all collectors, CVE matchers, diff watcher, AI connector & live log monitor together."""

from __future__ import annotations

import argparse
import os
import signal
import threading
import time
from collections import deque
from pathlib import Path

from ai.config import apply_dotenv, load_ai_config
from backend.auth import ensure_default_admin
from gathering_information import GatheringInformationScheduler, write_gathered_information
from gathering_information_watcher import GatheringWatcherScheduler
from gathering_information_watcher_connector_to_ai import (
    WatcherToAIConnectorScheduler,
    load_email_config,
    run_connector,
)
from intel import DailyIntelScheduler, sync_if_due
from log_watchers import (
    DEFAULT_LOG_REPORT_PATH,
    LogReporter,
    LogSource,
    detect_os,
    get_default_sources,
    run_monitor,
)
from match_cve_with_services import CveServiceMatchScheduler, write_service_match_report
from match_cve_with_software import CveMatchScheduler, write_match_report
from open_ports import OpenPortsScannerScheduler, write_open_ports_snapshot
from firewall import FirewallScheduler, write_firewall_snapshot
from network_map import NetworkMapScheduler, write_network_map_snapshot
from scheduled_tasks import ScheduledTasksScheduler, write_scheduled_tasks_snapshot
from services import ServicesScannerScheduler, write_services_snapshot
from software import SoftwareScannerScheduler, write_software_snapshot
from suspicious_processes import SuspiciousProcessesScheduler, write_suspicious_processes_snapshot
from system_resources import SystemResourcesScheduler, write_system_resources_snapshot
from user_sessions import UserSessionsScheduler, write_user_sessions_snapshot


def _build_demo_source() -> LogSource:
    demo_path = Path("data/demo_nginx_access.log")
    demo_path.parent.mkdir(parents=True, exist_ok=True)
    if not demo_path.exists():
        demo_path.write_text("", encoding="utf-8")
    return LogSource(name="demo_nginx", kind="nginx", path=demo_path)


def run_once_sweep(
    skip_intel: bool = False,
    no_ai: bool = False,
    dry_run_override: bool | None = None,
) -> None:
    """Run one complete ordered sweep across all HostGuard modules and exit."""
    print("[HOSTGUARD] Running full one-shot sweep across all modules...")
    if not skip_intel:
        sync_if_due()

    write_open_ports_snapshot()
    write_firewall_snapshot()
    write_network_map_snapshot()
    write_software_snapshot()
    write_services_snapshot()
    write_suspicious_processes_snapshot()
    write_system_resources_snapshot()
    write_scheduled_tasks_snapshot()
    write_user_sessions_snapshot()

    write_match_report()
    write_service_match_report()
    write_gathered_information()

    ai_cfg = load_ai_config()
    if not no_ai and ai_cfg.is_configured:
        email_cfg = load_email_config(dry_run_override=dry_run_override)
        run_connector(max_cycles=1, ai_config=ai_cfg, email_config=email_cfg)
    else:
        from gathering_information_watcher import run_watcher

        run_watcher(max_cycles=1)
    print("[HOSTGUARD] Full one-shot sweep complete.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="HostGuard unified runner: launches all background monitors, CVE matchers, AI connector, and live log watcher"
    )
    parser.add_argument("--demo", action="store_true", help="Watch data/demo_nginx_access.log for quick testing")
    parser.add_argument("--interval", type=float, default=2.0, help="Live log polling interval in seconds (default: 2.0)")
    parser.add_argument("--report-file", type=Path, default=DEFAULT_LOG_REPORT_PATH, help=f"Suspicious logs JSONL path (default: {DEFAULT_LOG_REPORT_PATH})")
    parser.add_argument("--max-report-mb", type=float, default=100.0, help="Max rolling log report size in MB (default: 100.0)")
    parser.add_argument("--webhook", type=str, default="", help="Optional HTTP/HTTPS webhook URL")
    parser.add_argument("--once", action="store_true", help="Run one complete ordered sweep of all modules and exit")
    parser.add_argument("--no-ai", action="store_true", help="Run all collectors, matchers, and diff watcher without calling the AI API")
    parser.add_argument("--skip-intel", action="store_true", help="Skip CVE feed sync during --once")
    parser.add_argument("--send-email", action="store_true", help="Enable live SMTP email alerts (overrides HOSTGUARD_EMAIL_DRY_RUN)")
    parser.add_argument("--dry-run-email", action="store_true", help="Preview alert emails without sending SMTP")
    return parser


class SchedulerSupervisor:
    """Watches background scheduler threads and restarts crashed threads (capped per hour)."""

    def __init__(
        self,
        schedulers: list,
        check_interval_seconds: float = 30.0,
        max_restarts_per_hour: int = 5,
    ) -> None:
        self.schedulers = list(schedulers)
        self.check_interval_seconds = check_interval_seconds
        self.max_restarts_per_hour = max_restarts_per_hour
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._restarts: dict[str, deque[float]] = {}

    def check_once(self, now: float | None = None) -> list[str]:
        """Inspect all scheduler threads once; restart dead ones within hourly budget."""
        ts = time.monotonic() if now is None else now
        cutoff = ts - 3600.0
        restarted: list[str] = []
        for sched in self.schedulers:
            t = getattr(sched, "_thread", None)
            if t is None or t.is_alive():
                continue
            name = type(sched).__name__
            history = self._restarts.setdefault(name, deque())
            while history and history[0] < cutoff:
                history.popleft()
            if len(history) >= self.max_restarts_per_hour:
                print(f"[SUPERVISOR] {name} exceeded {self.max_restarts_per_hour} restarts/hr — leaving stopped.")
                continue
            print(f"[SUPERVISOR] {name} thread stopped unexpectedly — restarting...")
            try:
                stop_ev = getattr(sched, "_stop_event", None)
                if stop_ev is not None:
                    stop_ev.clear()
                sched.start()
                history.append(ts)
                restarted.append(name)
            except Exception as exc:  # noqa: BLE001
                print(f"[SUPERVISOR] Failed to restart {name}: {exc}")
        return restarted

    def _loop(self) -> None:
        while not self._stop_event.wait(self.check_interval_seconds):
            self.check_once()

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._loop, name="hostguard-supervisor", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()


def main() -> None:
    apply_dotenv()
    os.umask(0o077)     # Files under data/ stay private to this user
    signal.signal(signal.SIGTERM, signal.default_int_handler)   # systemd/PM2 stop = clean shutdown
    parser = build_parser()
    args = parser.parse_args()

    ensure_default_admin()

    dry_override: bool | None = None
    if args.send_email:
        dry_override = False
    elif args.dry_run_email:
        dry_override = True

    if args.once:
        run_once_sweep(
            skip_intel=args.skip_intel,
            no_ai=args.no_ai,
            dry_run_override=dry_override,
        )
        return

    max_bytes = max(1, int(args.max_report_mb * 1024 * 1024))
    webhook_url = (args.webhook or os.getenv("HOSTGUARD_WEBHOOK_URL", "")).strip()
    log_reporter = LogReporter(
        file_path=args.report_file,
        max_bytes=max_bytes,
        webhook_url=webhook_url,
    )

    ai_cfg = load_ai_config()
    email_cfg = load_email_config(dry_run_override=dry_override)

    schedulers = [
        DailyIntelScheduler(),
        OpenPortsScannerScheduler(),
        FirewallScheduler(),
        NetworkMapScheduler(),
        SoftwareScannerScheduler(),
        ServicesScannerScheduler(),
        SuspiciousProcessesScheduler(),
        SystemResourcesScheduler(),
        ScheduledTasksScheduler(),
        UserSessionsScheduler(),
        CveMatchScheduler(),
        CveServiceMatchScheduler(),
        GatheringInformationScheduler(),
    ]

    if not args.no_ai and ai_cfg.is_configured:
        schedulers.append(WatcherToAIConnectorScheduler(ai_config=ai_cfg, email_config=email_cfg))
        ai_label = f"{ai_cfg.provider}/{ai_cfg.model} (email_dry_run={email_cfg.dry_run})"
    else:
        schedulers.append(GatheringWatcherScheduler())
        ai_label = "diff-only (AI disabled or no key in .env)"

    print("=================================================================")
    print("  HostGuard Unified Agent — Starting All Modules")
    print("=================================================================")
    print("  • CVE Intel Sync:      daily at 03:00 -> data/hostguard.db")
    print("  • Suspicious Procs:    every 5m       -> data/suspicious_processes.json")
    print("  • System Resources:    every 5m       -> data/system_resources.json")
    print("  • User Sessions:       every 10m      -> data/user_sessions.json")
    print("  • Ports/Apps/Services: every 30m      -> data/open_ports|running_software|services.json")
    print("  • Scheduled Tasks:     every 30m      -> data/scheduled_tasks.json")
    print("  • Gatherer Bundle:     every 1h       -> data/gathering_information.json")
    print("  • CVE Matchers:        every 2h       -> data/cve_software|service_match.json")
    print(f"  • Watcher & AI:        every 60s      -> {ai_label}")
    print(f"  • Live Log Monitor:    every {args.interval:g}s      -> {log_reporter.file_path}")
    print("=================================================================\n")

    for sched in schedulers:
        sched.start()

    supervisor = SchedulerSupervisor(schedulers)
    supervisor.start()

    try:
        current_os = detect_os()
        sources = [_build_demo_source()] if args.demo else get_default_sources(current_os)
        run_monitor(
            sources=sources,
            current_os=current_os,
            poll_seconds=args.interval,
            on_batch=log_reporter.report_log_batch,
        )
    finally:
        print("\n[HOSTGUARD] Stopping background schedulers...")
        supervisor.stop()
        for sched in schedulers:
            sched.stop()
        print("[HOSTGUARD] All modules stopped cleanly.")


if __name__ == "__main__":
    main()
