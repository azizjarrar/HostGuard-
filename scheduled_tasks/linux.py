"""Linux scheduled-tasks & persistence collector (cron files + systemd timers, stdlib only)."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from scheduled_tasks.models import ScheduledTask


def _parse_crontab_file(path: Path, has_user_field: bool, default_user: str | None = None) -> list[ScheduledTask]:
    tasks: list[ScheduledTask] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return tasks

    for idx, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line or line.startswith("#") or ("=" in line.split()[0]):
            continue

        if line.startswith("@"):
            parts = line.split(None, 2 if has_user_field else 1)
            if has_user_field and len(parts) >= 3:
                schedule, user, command = parts[0], parts[1], parts[2]
            elif not has_user_field and len(parts) >= 2:
                schedule, user, command = parts[0], default_user, parts[1]
            else:
                continue
        else:
            min_fields = 7 if has_user_field else 6
            parts = line.split(None, min_fields - 1)
            if len(parts) < min_fields:
                continue
            schedule = " ".join(parts[:5])
            if has_user_field:
                user = parts[5]
                command = parts[6]
            else:
                user = default_user
                command = parts[5]

        tasks.append(
            ScheduledTask(
                name=f"{path.name}:{idx}",
                source="cron",
                schedule=schedule,
                command=command,
                user=user,
                state="enabled",
                path=str(path),
            )
        )
    return tasks


def _collect_cron_jobs() -> list[ScheduledTask]:
    tasks: list[ScheduledTask] = []

    etc_crontab = Path("/etc/crontab")
    if etc_crontab.is_file():
        tasks.extend(_parse_crontab_file(etc_crontab, has_user_field=True))

    cron_d = Path("/etc/cron.d")
    if cron_d.is_dir():
        for entry in sorted(cron_d.iterdir()):
            if entry.is_file() and not entry.name.startswith("."):
                tasks.extend(_parse_crontab_file(entry, has_user_field=True))

    for period in ("hourly", "daily", "weekly", "monthly"):
        folder = Path(f"/etc/cron.{period}")
        if not folder.is_dir():
            continue
        for script in sorted(folder.iterdir()):
            if script.is_file() and not script.name.startswith("."):
                tasks.append(
                    ScheduledTask(
                        name=script.name,
                        source="cron",
                        schedule=f"@{period}",
                        command=str(script),
                        user="root",
                        state="enabled",
                        path=str(script),
                    )
                )

    for spool_dir in (Path("/var/spool/cron/crontabs"), Path("/var/spool/cron")):
        if not spool_dir.is_dir():
            continue
        try:
            entries = sorted(spool_dir.iterdir())
        except OSError:
            continue
        for entry in entries:
            if entry.is_file() and not entry.name.startswith("."):
                tasks.extend(_parse_crontab_file(entry, has_user_field=False, default_user=entry.name))

    return tasks


def _collect_systemd_timers() -> list[ScheduledTask]:
    if not shutil.which("systemctl"):
        return []

    proc = subprocess.run(
        ["systemctl", "list-timers", "--all", "--no-legend", "--no-pager"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    tasks: list[ScheduledTask] = []
    for line in proc.stdout.splitlines():
        tokens = line.split()
        unit = next((t for t in tokens if t.endswith(".timer")), None)
        activates = next((t for t in tokens if t.endswith(".service")), None)
        if not unit:
            continue
        tasks.append(
            ScheduledTask(
                name=unit,
                source="systemd_timer",
                schedule="systemd_timer",
                command=activates,
                user="root",
                state="enabled",
                path="/etc/systemd/system",
            )
        )
    return tasks


def fetch_scheduled_tasks_linux() -> list[ScheduledTask]:
    """Collect Linux cron jobs and systemd timers."""
    return _collect_cron_jobs() + _collect_systemd_timers()
