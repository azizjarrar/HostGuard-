"""Data models for HostGuard standalone active user-sessions & privileged-users monitor."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone


def _is_expired_iso(raw: str | None) -> bool:
    if not raw or raw.strip().lower() == "never":
        return False
    try:
        text = raw.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt < datetime.now(timezone.utc)
    except ValueError:
        return False


def compute_hygiene_flags(
    *,
    enabled: bool,
    groups: list[str],
    password_required: bool | None,
    password_never_expires: bool | None,
    password_expires: str | None,
    locked_out: bool | None,
    last_logon: str | None,
) -> list[str]:
    """Compute deterministic account hygiene risk flags across Windows and Linux."""
    flags: list[str] = []
    if locked_out is True:
        flags.append("locked_out")
    if enabled and password_required is False:
        flags.append("no_password_required")
    if enabled and password_never_expires is True:
        flags.append("password_never_expires")
    if enabled and _is_expired_iso(password_expires):
        flags.append("password_expired")
    if enabled and not last_logon:
        flags.append("never_logged_on")
    if not enabled and groups:
        flags.append("disabled_admin")
    return flags


@dataclass(frozen=True)
class UserSession:
    """Represents a currently logged-in user session."""

    username: str
    terminal: str | None     # e.g. "pts/0", "tty1", "console", "rdp-tcp#0"
    source_host: str | None  # remote IP / hostname if SSH or RDP, else "local"
    state: str               # e.g. "active", "disconnected"
    login_time: str | None   # login timestamp string reported by the OS


@dataclass(frozen=True)
class PrivilegedUser:
    """Represents an OS account with admin/sudo privileges or an interactive login shell."""

    username: str
    groups: list[str]
    enabled: bool
    shell_or_desc: str | None
    last_logon: str | None = None
    password_last_set: str | None = None
    password_expires: str | None = None
    password_never_expires: bool | None = None
    password_required: bool | None = None
    locked_out: bool | None = None
    hygiene_flags: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class UserSessionsSnapshot:
    """Combined snapshot of currently active sessions and privileged local accounts."""

    os: str
    active_sessions: list[UserSession]
    privileged_users: list[PrivilegedUser]
