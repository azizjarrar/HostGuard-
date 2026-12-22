"""Data model for HostGuard standalone scheduled-tasks & persistence monitor."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ScheduledTask:
    """Represents a single scheduled job or startup persistence entry."""

    name: str
    source: str            # e.g. "cron", "systemd_timer", "windows_task", "windows_startup_run"
    schedule: str | None   # cron expression, timer schedule, or trigger summary
    command: str | None    # command / executable + arguments
    user: str | None       # run-as account
    state: str             # e.g. "enabled", "ready", "running", "disabled"
    path: str | None       # crontab file path, task folder, or registry key


def classify_task_triggers(schedule: str | None, source: str | None = None) -> list[str]:
    """Normalize Windows Task Scheduler and Linux cron/systemd triggers into filterable categories."""
    sched = str(schedule or "").lower()
    src = str(source or "").lower()
    tags: list[str] = []

    if src == "windows_startup_run":
        tags.append("logon")
    if "boot" in sched or "@reboot" in sched or "onbootsec" in sched or "onstartupsec" in sched:
        tags.append("boot")
    if "logon" in sched or "startup" in sched:
        tags.append("logon")
    if "daily" in sched or "@daily" in sched or "calendar=daily" in sched:
        tags.append("daily")
    if "weekly" in sched or "@weekly" in sched:
        tags.append("weekly")
    if "monthly" in sched or "@monthly" in sched:
        tags.append("monthly")
    if "timetrigger" in sched or "hourly" in sched or "@hourly" in sched or "onunitactivesec" in sched:
        tags.append("time")
    if "eventtrigger" in sched:
        tags.append("event")
    if "idletrigger" in sched:
        tags.append("idle")
    if "registrationtrigger" in sched:
        tags.append("registration")
    if "sessionstatechangetrigger" in sched:
        tags.append("session_change")
    if src == "cron" and not tags:
        tags.append("cron")

    if not tags:
        tags.append("other" if sched.strip() else "none")
    return sorted(set(tags))
