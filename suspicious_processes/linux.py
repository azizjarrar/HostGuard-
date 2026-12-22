"""Linux process collector with parent PID, parent name, executable path, and full command line."""

from __future__ import annotations

import os
import subprocess

from suspicious_processes.models import ProcessInfo


def _read_proc_exe(pid: int) -> str | None:
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return None


def fetch_processes_linux() -> list[ProcessInfo]:
    """Collect running Linux processes with full command-line arguments and parent names."""
    try:
        proc = subprocess.run(
            ["ps", "-eo", "pid=,ppid=,user=,comm=,args="],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []

    raw_rows: list[tuple[int, int | None, str, str, str]] = []
    pid_to_name: dict[int, str] = {}

    for line in (proc.stdout or "").splitlines():
        parts = line.split(None, 4)
        if len(parts) < 4 or not parts[0].isdigit():
            continue
        pid = int(parts[0])
        ppid = int(parts[1]) if parts[1].isdigit() else None
        user = parts[2]
        comm = parts[3]
        args = parts[4].strip() if len(parts) > 4 else comm
        pid_to_name[pid] = comm
        raw_rows.append((pid, ppid, user, comm, args))

    results: list[ProcessInfo] = []
    for pid, ppid, user, comm, args in raw_rows:
        results.append(
            ProcessInfo(
                pid=pid,
                ppid=ppid,
                name=comm,
                parent_name=pid_to_name.get(ppid) if ppid is not None else None,
                user=user,
                executable_path=_read_proc_exe(pid),
                command_line=args,
            )
        )
    return results
