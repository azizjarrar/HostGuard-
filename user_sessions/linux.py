"""Linux active user-sessions & privileged-account collector (who, /etc/passwd, /etc/group, chage, passwd, lastlog)."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

from user_sessions.models import (
    PrivilegedUser,
    UserSession,
    UserSessionsSnapshot,
    compute_hygiene_flags,
)

_NOLOGIN_SHELLS = ("/nologin", "/false", "/sync", "/halt", "/shutdown")
_PRIVILEGED_GROUPS = ("sudo", "wheel", "admin", "root", "adm")
_WHO_HOST_RE = re.compile(r"\(([^)]+)\)\s*$")


def _collect_sessions_linux() -> list[UserSession]:
    if not shutil.which("who"):
        return []

    proc = subprocess.run(
        ["who"],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    sessions: list[UserSession] = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue

        source_host = "local"
        host_match = _WHO_HOST_RE.search(line)
        if host_match:
            source_host = host_match.group(1).strip() or "local"
            line_no_host = line[: host_match.start()].strip()
        else:
            line_no_host = line

        parts = line_no_host.split()
        if len(parts) < 2:
            continue
        username = parts[0]
        terminal = parts[1]
        login_time = " ".join(parts[2:]) if len(parts) > 2 else None

        sessions.append(
            UserSession(
                username=username,
                terminal=terminal,
                source_host=source_host,
                state="active",
                login_time=login_time,
            )
        )
    return sessions


def _read_account_hygiene_linux(username: str) -> dict[str, object]:
    """Gather best-effort password/lockout/last-logon hygiene fields on Linux (fails soft if unprivileged)."""
    password_last_set: str | None = None
    password_expires: str | None = None
    password_never_expires: bool | None = None
    password_required: bool | None = None
    locked_out: bool | None = None
    last_logon: str | None = None

    def _run_priv_cmd(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        if hasattr(os, "geteuid") and os.geteuid() != 0 and shutil.which("sudo"):
            sp = subprocess.run(["sudo", "-n", *cmd], capture_output=True, text=True, timeout=5, check=False)
            if sp.returncode == 0:
                return sp
        return subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)

    if shutil.which("chage"):
        try:
            proc = _run_priv_cmd(["chage", "-l", username])
            if proc.returncode == 0:
                for raw in proc.stdout.splitlines():
                    if ":" not in raw:
                        continue
                    key, val = raw.split(":", 1)
                    k = key.strip().lower()
                    v = val.strip()
                    if "last password change" in k:
                        password_last_set = None if v.lower() in ("never", "password must be changed") else v
                    elif "password expires" in k:
                        if v.lower() == "never":
                            password_never_expires = True
                            password_expires = "never"
                        else:
                            password_never_expires = False
                            password_expires = v
        except (OSError, subprocess.SubprocessError):
            pass

    if shutil.which("passwd"):
        try:
            proc = _run_priv_cmd(["passwd", "-S", username])
            if proc.returncode == 0:
                parts = proc.stdout.strip().split()
                if len(parts) >= 2:
                    status = parts[1].upper()
                    if status == "L":
                        locked_out = True
                        password_required = True
                    elif status == "NP":
                        locked_out = False
                        password_required = False
                    elif status == "P":
                        locked_out = False
                        password_required = True
        except (OSError, subprocess.SubprocessError):
            pass

    if shutil.which("lastlog"):
        try:
            proc = subprocess.run(
                ["lastlog", "-u", username],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if proc.returncode == 0:
                lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
                if len(lines) >= 2:
                    entry = lines[1]
                    if "never logged in" not in entry.lower():
                        tokens = entry.split()
                        if len(tokens) >= 4:
                            last_logon = " ".join(tokens[3:])
        except (OSError, subprocess.SubprocessError):
            pass

    return {
        "last_logon": last_logon,
        "password_last_set": password_last_set,
        "password_expires": password_expires,
        "password_never_expires": password_never_expires,
        "password_required": password_required,
        "locked_out": locked_out,
    }


def _collect_privileged_users_linux() -> list[PrivilegedUser]:
    group_members: dict[str, set[str]] = {}
    try:
        for line in Path("/etc/group").read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split(":")
            if len(parts) < 4:
                continue
            grp_name, members_csv = parts[0], parts[3]
            if grp_name not in _PRIVILEGED_GROUPS:
                continue
            for user in members_csv.split(","):
                user = user.strip()
                if user:
                    group_members.setdefault(user, set()).add(grp_name)
    except OSError:
        pass

    users: list[PrivilegedUser] = []
    try:
        for line in Path("/etc/passwd").read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split(":")
            if len(parts) < 7:
                continue
            username = parts[0]
            uid = int(parts[2]) if parts[2].isdigit() else -1
            shell = parts[6].strip()
            groups = sorted(group_members.get(username, set()))
            has_login_shell = bool(shell) and not shell.endswith(_NOLOGIN_SHELLS)

            include = False
            if uid == 0:
                if "uid0" not in groups:
                    groups = ["uid0", *groups]
                include = True
            elif groups or (uid >= 1000 and has_login_shell):
                include = True

            if not include:
                continue

            hygiene = _read_account_hygiene_linux(username)
            flags = compute_hygiene_flags(
                enabled=has_login_shell,
                groups=groups,
                password_required=hygiene["password_required"],  # type: ignore[arg-type]
                password_never_expires=hygiene["password_never_expires"],  # type: ignore[arg-type]
                password_expires=hygiene["password_expires"],  # type: ignore[arg-type]
                locked_out=hygiene["locked_out"],  # type: ignore[arg-type]
                last_logon=hygiene["last_logon"],  # type: ignore[arg-type]
            )
            users.append(
                PrivilegedUser(
                    username=username,
                    groups=groups,
                    enabled=has_login_shell,
                    shell_or_desc=shell,
                    last_logon=hygiene["last_logon"],  # type: ignore[arg-type]
                    password_last_set=hygiene["password_last_set"],  # type: ignore[arg-type]
                    password_expires=hygiene["password_expires"],  # type: ignore[arg-type]
                    password_never_expires=hygiene["password_never_expires"],  # type: ignore[arg-type]
                    password_required=hygiene["password_required"],  # type: ignore[arg-type]
                    locked_out=hygiene["locked_out"],  # type: ignore[arg-type]
                    hygiene_flags=flags,
                )
            )
    except OSError:
        pass

    return sorted(users, key=lambda u: (not bool(u.groups), u.username.lower()))


def fetch_user_sessions_linux() -> UserSessionsSnapshot:
    """Collect active Linux logins (`who`) and sudo/root/interactive local accounts with hygiene flags."""
    return UserSessionsSnapshot(
        os="linux",
        active_sessions=_collect_sessions_linux(),
        privileged_users=_collect_privileged_users_linux(),
    )
