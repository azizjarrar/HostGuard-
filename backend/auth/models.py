"""Data model for HostGuard local authentication users."""

from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class User:
    """Public user representation (never includes password hashes)."""

    id: int
    username: str
    email: str
    is_default_account: bool
    created_at: str
    updated_at: str

    def to_public_dict(self) -> dict:
        return asdict(self)
