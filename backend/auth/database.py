"""Local SQLite authentication store (users & sessions inside data/hostguard.db)."""

from __future__ import annotations

import os
import re
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator

from backend.auth.models import User
from backend.auth.security import generate_session_token, hash_password, hash_token, verify_password

DEFAULT_DB_PATH = Path("data/hostguard.db")
DEFAULT_ADMIN_EMAIL = "admin@hostguard.local"
DEFAULT_ADMIN_USERNAME = "admin"
LEGACY_DEFAULT_PASSWORD = "admin"   # Shipped before v0.2; still accepted once, then must be changed
INITIAL_PASSWORD_FILENAME = "initial_admin_password.txt"
MIN_PASSWORD_LENGTH = 12
DEFAULT_SESSION_TTL_HOURS = 24

_USERNAME_RE = re.compile(r"^[a-zA-Z0-9._-]{3,32}$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
# Verified when the account does not exist, so response time does not reveal which usernames are real
_DUMMY_HASH = hash_password(secrets.token_urlsafe(16))


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_now_iso() -> str:
    return _utc_now().isoformat()


def _validate_username(username: str) -> str:
    cleaned = (username or "").strip()
    if not _USERNAME_RE.match(cleaned):
        raise ValueError("Username must be 3-32 characters (letters, numbers, '.', '_', '-').")
    return cleaned


def _validate_email(email: str) -> str:
    cleaned = (email or "").strip().lower()
    if not _EMAIL_RE.match(cleaned):
        raise ValueError("Please enter a valid email address.")
    return cleaned


def _validate_new_password(password: str) -> str:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters long.")
    return password


def _write_private_file(path: Path, content: str) -> None:
    """Write a file only its owner can read (POSIX mode 0600)."""
    path.unlink(missing_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(content)


class AuthDatabase:
    """Manages local HostGuard user accounts and sessions inside SQLite."""

    def __init__(self, db_path: Path | str = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys = ON;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    password_hash TEXT NOT NULL,
                    is_default_account INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS auth_sessions (
                    token_hash TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
                )
                """
            )

    @staticmethod
    def _row_to_user(row: sqlite3.Row) -> User:
        return User(
            id=int(row["id"]),
            username=str(row["username"]),
            email=str(row["email"]),
            is_default_account=bool(row["is_default_account"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    def user_count(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
            return int(row["cnt"]) if row else 0

    @property
    def initial_password_path(self) -> Path:
        return self.db_path.parent / INITIAL_PASSWORD_FILENAME

    def ensure_default_admin(self) -> bool:
        """Create the first admin account ONLY when the users table is completely empty.

        The password comes from HOSTGUARD_ADMIN_PASSWORD or is random. It is written to an owner-only
        file, never printed, because process output usually ends up in log files.

        Returns True if the account was created on this call, False if users already exist.
        """
        with self._connect() as conn:
            # The agent and the web console start together: lock first so only one creates the account
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
            if row and int(row["cnt"]) > 0:
                return False

            password = os.getenv("HOSTGUARD_ADMIN_PASSWORD", "").strip() or secrets.token_urlsafe(16)
            _validate_new_password(password)
            now = _utc_now_iso()
            conn.execute(
                """
                INSERT INTO users (username, email, password_hash, is_default_account, created_at, updated_at)
                VALUES (?, ?, ?, 1, ?, ?)
                """,
                (DEFAULT_ADMIN_USERNAME, DEFAULT_ADMIN_EMAIL, hash_password(password), now, now),
            )
            _write_private_file(self.initial_password_path, password + "\n")
            return True

    def get_user_by_id(self, user_id: int) -> User | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            return self._row_to_user(row) if row else None

    def authenticate(self, identifier: str, password: str) -> User | None:
        """Authenticate using either email or username plus plaintext password."""
        ident = (identifier or "").strip()
        if not ident or not password:
            return None

        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE lower(email) = lower(?) OR lower(username) = lower(?)",
                (ident, ident),
            ).fetchone()
            if not row:
                verify_password(password, _DUMMY_HASH)
                return None
            if not verify_password(password, str(row["password_hash"])):
                return None
            if password == LEGACY_DEFAULT_PASSWORD and not row["is_default_account"]:
                # Older versions let users dismiss the admin/admin warning: require the change now
                conn.execute("UPDATE users SET is_default_account = 1 WHERE id = ?", (row["id"],))
                row = conn.execute("SELECT * FROM users WHERE id = ?", (row["id"],)).fetchone()
            return self._row_to_user(row)

    def create_session(
        self,
        user_id: int,
        ttl_hours: int = DEFAULT_SESSION_TTL_HOURS,
    ) -> tuple[str, str]:
        """Create a new server-side session and return (raw_token, expires_at_iso)."""
        raw_token = generate_session_token()
        token_digest = hash_token(raw_token)
        now = _utc_now()
        expires = now + timedelta(hours=ttl_hours)

        with self._connect() as conn:
            conn.execute("DELETE FROM auth_sessions WHERE expires_at <= ?", (now.isoformat(),))
            conn.execute(
                """
                INSERT INTO auth_sessions (token_hash, user_id, created_at, expires_at)
                VALUES (?, ?, ?, ?)
                """,
                (token_digest, user_id, now.isoformat(), expires.isoformat()),
            )
        return raw_token, expires.isoformat()

    def get_user_by_session(self, raw_token: str) -> User | None:
        """Look up a user from a raw session cookie token, pruning expired sessions."""
        if not raw_token:
            return None
        token_digest = hash_token(raw_token)
        now_iso = _utc_now_iso()

        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT u.*, s.expires_at
                FROM auth_sessions s
                JOIN users u ON u.id = s.user_id
                WHERE s.token_hash = ?
                """,
                (token_digest,),
            ).fetchone()
            if not row:
                return None
            if str(row["expires_at"]) <= now_iso:
                conn.execute("DELETE FROM auth_sessions WHERE token_hash = ?", (token_digest,))
                return None
            return self._row_to_user(row)

    def delete_session(self, raw_token: str) -> None:
        if not raw_token:
            return
        with self._connect() as conn:
            conn.execute("DELETE FROM auth_sessions WHERE token_hash = ?", (hash_token(raw_token),))

    def update_credentials(
        self,
        user_id: int,
        current_password: str,
        new_email: str | None = None,
        new_username: str | None = None,
        new_password: str | None = None,
    ) -> User:
        """Update email, username, and/or password after verifying current_password.

        Changing the password signs out every existing session of that user.
        """
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if not row:
                raise LookupError("User not found.")

            if not verify_password(current_password, str(row["password_hash"])):
                raise PermissionError("Current password is incorrect.")

            final_email = str(row["email"])
            final_username = str(row["username"])
            final_hash = str(row["password_hash"])

            if new_email is not None and new_email.strip() != "":
                final_email = _validate_email(new_email)
            if new_username is not None and new_username.strip() != "":
                final_username = _validate_username(new_username)
            password_changed = bool(new_password)
            if password_changed:
                _validate_new_password(new_password)
                if verify_password(new_password, final_hash):
                    raise ValueError("New password must be different from the current password.")
                final_hash = hash_password(new_password)
            elif row["is_default_account"]:
                raise ValueError("Choose a new password to finish setting up this account.")

            conflict = conn.execute(
                """
                SELECT id FROM users
                WHERE id != ? AND (lower(email) = lower(?) OR lower(username) = lower(?))
                """,
                (user_id, final_email, final_username),
            ).fetchone()
            if conflict:
                raise FileExistsError("That email or username is already in use.")

            now = _utc_now_iso()
            conn.execute(
                """
                UPDATE users
                SET username = ?, email = ?, password_hash = ?, is_default_account = 0, updated_at = ?
                WHERE id = ?
                """,
                (final_username, final_email, final_hash, now, user_id),
            )
            if password_changed:
                conn.execute("DELETE FROM auth_sessions WHERE user_id = ?", (user_id,))
            updated = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

        if password_changed:
            self.initial_password_path.unlink(missing_ok=True)
        return self._row_to_user(updated)


def ensure_default_admin(db_path: Path | str = DEFAULT_DB_PATH) -> bool:
    """Create the first admin account if no users exist yet and say where its password is."""
    db = AuthDatabase(db_path=db_path)
    created = db.ensure_default_admin()
    if created:
        print(
            f"[AUTH] First-time setup: created account '{DEFAULT_ADMIN_USERNAME}'. "
            f"Its one-time password is in {db.initial_password_path} (deleted once you change it)."
        )
    return created
