"""Masks passwords, tokens, and keys before any text leaves this host for an AI provider."""

from __future__ import annotations

import re

REDACTED = "[REDACTED]"

_SECRET_WORD = (
    r"(?:password|passwd|passphrase|pwd|secret|token|api[-_]?key|access[-_]?key|account[-_]?key|"
    r"private[-_]?key|client[-_]?secret|shared[-_]?access[-_]?signature)"
)
# A value is a quoted string (quotes may be JSON-escaped) or runs up to the next separator
_VALUE = r"""(?:\\?"[^"\\]*\\?"|'[^']*'|[^\s"'\\,;&|]+)"""

_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.DOTALL), REDACTED),
    # https://user:password@host
    (re.compile(r"(\b[a-z][a-z0-9+.-]*://[^\s:/@\"']*:)[^\s/@\"']+(@)", re.IGNORECASE), rf"\1{REDACTED}\2"),
    # Authorization: Bearer xyz
    (re.compile(r"(\bAuthorization\\?[\"']?\s*[:=]\s*\\?[\"']?\s*\w+\s+)[A-Za-z0-9._~+/=-]+", re.IGNORECASE), rf"\1{REDACTED}"),
    (re.compile(r"(\bBearer\s+)[A-Za-z0-9._~+/=-]{16,}", re.IGNORECASE), rf"\1{REDACTED}"),
    # DB_PASSWORD=xyz, ?access_token=xyz, --api-key=xyz
    (re.compile(rf"([\w-]*{_SECRET_WORD}\s*=\s*){_VALUE}", re.IGNORECASE), rf"\1{REDACTED}"),
    # --password xyz, -Token xyz
    (re.compile(rf"((?<![\w-])--?[\w-]*{_SECRET_WORD}\s+)(?!-){_VALUE}", re.IGNORECASE), rf"\1{REDACTED}"),
    # {"password": "xyz"} (plain JSON, allowing escaped quotes inside value)
    (re.compile(rf"""(["']{_SECRET_WORD}["']\s*:\s*["'])(?:\\.|[^"'\\])+""", re.IGNORECASE), rf"\1{REDACTED}"),
    # {\"password\": \"xyz\"} (JSON nested inside a serialized command line; handles \\\" inside values, stops at \")
    (re.compile(rf"""(\\"{_SECRET_WORD}\\"\s*:\s*\\")(?:\\\\\\"|\\\\.|[^"\\])+""", re.IGNORECASE), rf"\1{REDACTED}"),
    # Client tools with short password flags
    (re.compile(r"(\b(?:mysql|mysqldump|mysqladmin|mariadb)(?:\.exe)?\b[^\n\"]*?\s-p)[^\s\"\\]+"), rf"\1{REDACTED}"),
    (re.compile(r"(\bsshpass\s+-p\s*)[^\s\"\\]+"), rf"\1{REDACTED}"),
    (re.compile(r"(\bredis-cli\b[^\n\"]*?\s-a\s+)[^\s\"\\]+"), rf"\1{REDACTED}"),
    (re.compile(r"(\bcurl(?:\.exe)?\b[^\n\"]*?\s(?:-u|--user)\s+[^\s:\"\\]+:)[^\s\"\\]+"), rf"\1{REDACTED}"),
    # Well-known token formats
    (
        re.compile(
            r"\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[\w-]{20,}|"
            r"xox[abprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{30,}|"
            r"eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]+)"
        ),
        REDACTED,
    ),
]


def redact_secrets(text: str) -> str:
    """Return text with credential values replaced by [REDACTED]."""
    for pattern, replacement in _RULES:
        text = pattern.sub(replacement, text)
    return text
