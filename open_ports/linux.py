"""Linux open-port collector using `ss` (with `netstat` fallback) and socket/process timestamps."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from open_ports.models import OpenPort

_SS_PID_RE = re.compile(r'"([^"]+)",pid=(\d+),fd=(\d+)')


def _split_host_port(endpoint: str) -> tuple[str, int] | None:
    """Split '0.0.0.0:80', '[::]:443', or '*:22' into (address, port)."""
    endpoint = endpoint.strip()
    if not endpoint or ":" not in endpoint:
        return None

    host, port_str = endpoint.rsplit(":", 1)
    host = host.strip("[]")
    if host == "*":
        host = "0.0.0.0"

    if not port_str.isdigit():
        return None
    return host, int(port_str)


def _get_socket_opened_at(pid: int | None, fd_num: int | None = None) -> tuple[str | None, str]:
    """Find when a Linux listening port was opened.

    1. Exact socket FD creation time via /proc/<pid>/fd/<fd> ctime (when readable).
    2. Process start time via `ps -o lstart=` (accurate for almost all server daemons).
    """
    if pid is None:
        return None, "scanned_at"

    if fd_num is not None:
        fd_path = Path(f"/proc/{pid}/fd/{fd_num}")
        try:
            ctime = os.lstat(fd_path).st_ctime
            return datetime.fromtimestamp(ctime, tz=timezone.utc).isoformat(), "fd_ctime"
        except OSError:
            pass

    try:
        proc = subprocess.run(
            ["ps", "-o", "lstart=", "-p", str(pid)],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        raw_start = proc.stdout.strip()
        if raw_start:
            parsed = datetime.strptime(raw_start, "%a %b %d %H:%M:%S %Y")
            return parsed.astimezone(timezone.utc).isoformat(), "process_start_time"
    except (OSError, ValueError, subprocess.SubprocessError):
        pass

    return None, "scanned_at"


def fetch_open_ports_linux(now_iso: str) -> list[OpenPort]:
    """Collect currently listening TCP/UDP ports on Linux using `ss` (or `netstat` fallback)."""
    results: list[OpenPort] = []

    if shutil.which("ss"):
        proc = subprocess.run(
            ["ss", "-tulnpH"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if (
            proc.stdout
            and "pid=" not in proc.stdout
            and hasattr(os, "geteuid")
            and os.geteuid() != 0
            and shutil.which("sudo")
        ):
            sudo_proc = subprocess.run(
                ["sudo", "-n", "ss", "-tulnpH"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if sudo_proc.returncode == 0 and sudo_proc.stdout:
                proc = sudo_proc
        for line in proc.stdout.splitlines():
            parts = line.split()
            if len(parts) < 5:
                continue
            proto = parts[0].lower()
            if proto.startswith("tcp"):
                proto = "tcp"
            elif proto.startswith("udp"):
                proto = "udp"
            else:
                continue

            parsed_ep = _split_host_port(parts[4])
            if not parsed_ep:
                continue
            address, port = parsed_ep

            process_name: str | None = None
            pid: int | None = None
            fd_num: int | None = None
            match = _SS_PID_RE.search(line)
            if match:
                process_name = match.group(1)
                pid = int(match.group(2))
                fd_num = int(match.group(3))

            opened_at, opened_src = _get_socket_opened_at(pid, fd_num)
            results.append(
                OpenPort(
                    protocol=proto,
                    address=address,
                    port=port,
                    pid=pid,
                    process_name=process_name,
                    opened_at=opened_at or now_iso,
                    opened_at_source=opened_src,
                )
            )
        return results

    if shutil.which("netstat"):
        proc = subprocess.run(
            ["netstat", "-tulnp"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        for line in proc.stdout.splitlines():
            parts = line.split()
            if len(parts) < 4 or not parts[0].lower().startswith(("tcp", "udp")):
                continue
            proto = "tcp" if parts[0].lower().startswith("tcp") else "udp"
            parsed_ep = _split_host_port(parts[3])
            if not parsed_ep:
                continue
            address, port = parsed_ep

            pid = None
            process_name = None
            last_col = parts[-1]
            if "/" in last_col and last_col.split("/", 1)[0].isdigit():
                pid_str, process_name = last_col.split("/", 1)
                pid = int(pid_str)

            opened_at, opened_src = _get_socket_opened_at(pid, None)
            results.append(
                OpenPort(
                    protocol=proto,
                    address=address,
                    port=port,
                    pid=pid,
                    process_name=process_name,
                    opened_at=opened_at or now_iso,
                    opened_at_source=opened_src,
                )
            )

    return results
