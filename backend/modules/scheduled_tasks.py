"""API handler for Scheduled Tasks & Persistence detail page (supports state/trigger/user/source filters)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from backend.modules.common import DEFAULT_DATA_DIR, build_snapshot_payload
from scheduled_tasks.models import classify_task_triggers

SLUG = "scheduled_tasks_page"
_ACTIVE_STATES = {"enabled", "ready", "running", "active"}


def load_payload(
    data_dir: Path | str = DEFAULT_DATA_DIR,
    filters: dict[str, str] | None = None,
) -> dict[str, Any]:
    payload = build_snapshot_payload(
        slug=SLUG,
        filename="scheduled_tasks.json",
        title="Scheduled Tasks & Persistence",
        subtitle="Cron jobs, systemd timers, Windows Task Scheduler entries, and Run/Startup registry keys.",
        schedule="Every 30 minutes",
        data_dir=data_dir,
    )
    data = payload.get("data")
    if not isinstance(data, dict):
        return payload

    raw_tasks = data.get("scheduled_tasks") or []
    enriched: list[dict[str, Any]] = []
    sources_set: set[str] = set()
    states_set: set[str] = set()
    triggers_set: set[str] = set()
    users_set: set[str] = set()

    for item in raw_tasks:
        if not isinstance(item, dict):
            continue
        trig = classify_task_triggers(item.get("schedule"), item.get("source"))
        row = {**item, "trigger_types": trig}
        enriched.append(row)
        sources_set.add(str(item.get("source") or "unknown"))
        states_set.add(str(item.get("state") or "unknown").lower())
        triggers_set.update(trig)
        uname = str(item.get("user") or "").strip()
        if uname:
            users_set.add(uname)

    # Apply optional API-level query filters (e.g. ?state=ready&trigger=boot&user=jarra)
    f = filters or {}
    f_source = str(f.get("source") or "").strip().lower()
    f_state = str(f.get("state") or "").strip().lower()
    f_trigger = str(f.get("trigger") or "").strip().lower()
    f_user = str(f.get("user") or "").strip().lower()
    f_q = str(f.get("q") or "").strip().lower()

    if any((f_source, f_state, f_trigger, f_user, f_q)):
        filtered: list[dict[str, Any]] = []
        for row in enriched:
            if f_source and f_source != "all" and str(row.get("source") or "").lower() != f_source:
                continue
            r_state = str(row.get("state") or "").lower()
            if f_state and f_state != "all":
                if f_state == "active_any":
                    if r_state not in _ACTIVE_STATES:
                        continue
                elif r_state != f_state:
                    continue
            if f_trigger and f_trigger != "all" and f_trigger not in (row.get("trigger_types") or []):
                continue
            if f_user and f_user != "all" and str(row.get("user") or "").strip().lower() != f_user:
                continue
            if f_q:
                hay = f"{row.get('name')} {row.get('source')} {row.get('schedule')} {row.get('command')} {row.get('user')} {row.get('path')} {row.get('state')}".lower()
                if f_q not in hay:
                    continue
            filtered.append(row)
        data["scheduled_tasks"] = filtered
        data["filtered_count"] = len(filtered)
        data["active_filters"] = {
            k: v for k, v in (("source", f_source), ("state", f_state), ("trigger", f_trigger), ("user", f_user), ("q", f_q))
            if v and v != "all"
        }
    else:
        data["scheduled_tasks"] = enriched
        data["filtered_count"] = len(enriched)

    data["facets"] = {
        "sources": sorted(sources_set),
        "states": sorted(states_set),
        "triggers": sorted(triggers_set),
        "users": sorted(users_set, key=str.lower),
    }
    return payload
