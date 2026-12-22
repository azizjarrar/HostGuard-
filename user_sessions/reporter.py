"""Dedicated reporter for active user-sessions snapshots (atomic JSON under data/).

This module is the SOLE writer for data/user_sessions.json.
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from user_sessions.models import UserSessionsSnapshot

DEFAULT_SESSIONS_JSON_PATH = Path("data/user_sessions.json")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def report_user_sessions(
    snapshot: UserSessionsSnapshot,
    output_path: Path | str = DEFAULT_SESSIONS_JSON_PATH,
) -> dict:
    """Atomically write the current active sessions and privileged users to JSON."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)

    flag_counts: dict[str, int] = {}
    accounts_with_flags = 0
    for u in snapshot.privileged_users:
        if u.hygiene_flags:
            accounts_with_flags += 1
            for flag in u.hygiene_flags:
                flag_counts[flag] = flag_counts.get(flag, 0) + 1

    payload = {
        "generated_at": _utc_now_iso(),
        "os": snapshot.os.lower(),
        "total_active_sessions": len(snapshot.active_sessions),
        "total_privileged_or_local_users": len(snapshot.privileged_users),
        "accounts_with_hygiene_flags": accounts_with_flags,
        "hygiene_flag_counts": flag_counts,
        "active_sessions": [asdict(s) for s in snapshot.active_sessions],
        "privileged_users": [asdict(u) for u in snapshot.privileged_users],
    }

    encoded = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=".user_sessions_",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            tmp_file.write(encoded)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_path, target)
    except Exception:
        if tmp_path and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise

    return payload
