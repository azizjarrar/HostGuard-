"""Authentication & session management module for HostGuard backend."""

from backend.auth.database import (
    DEFAULT_ADMIN_EMAIL,
    DEFAULT_ADMIN_USERNAME,
    DEFAULT_DB_PATH,
    DEFAULT_SESSION_TTL_HOURS,
    AuthDatabase,
    ensure_default_admin,
)
from backend.auth.models import User
from backend.auth.security import hash_password, verify_password

__all__ = [
    "AuthDatabase",
    "DEFAULT_ADMIN_EMAIL",
    "DEFAULT_ADMIN_USERNAME",
    "DEFAULT_DB_PATH",
    "DEFAULT_SESSION_TTL_HOURS",
    "User",
    "ensure_default_admin",
    "hash_password",
    "verify_password",
]
