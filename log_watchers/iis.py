"""IIS W3C log support: finds the active log files and rewrites lines into the combined access-log format."""

from __future__ import annotations

import time
from pathlib import Path

ACTIVE_LOG_MAX_AGE_SECONDS = 2 * 86400.0   # IIS starts a new file daily; older files never change


def find_active_logs(directory: Path) -> list[Path]:
    """Return recently written *.log files under an IIS LogFiles directory (one subfolder per site)."""
    cutoff = time.time() - ACTIVE_LOG_MAX_AGE_SECONDS
    found: list[Path] = []
    for path in directory.rglob("*.log"):
        try:
            if path.is_file() and path.stat().st_mtime >= cutoff:
                found.append(path)
        except OSError:
            continue
    return sorted(found)


def parse_fields_directive(line: str) -> list[str] | None:
    """Return the column names from a '#Fields: ...' header line, or None for any other line."""
    if not line.lower().startswith("#fields:"):
        return None
    return line.split(":", 1)[1].split()


def to_combined_format(line: str, fields: list[str]) -> str:
    """Rewrite one W3C line as a combined access-log line; return it unchanged if it cannot be mapped."""
    values = line.split(" ")
    if not fields or len(values) != len(fields):
        return line
    row = dict(zip(fields, values))
    if not {"cs-method", "cs-uri-stem", "sc-status"} <= row.keys():
        return line

    query = row.get("cs-uri-query", "-")
    target = row["cs-uri-stem"] + (f"?{query}" if query not in ("-", "") else "")
    # IIS writes spaces in header values as '+'
    agent = row.get("cs(User-Agent)", "-").replace("+", " ")
    return (
        f'{row.get("c-ip", "-")} - {row.get("cs-username", "-")} '
        f'[{row.get("date", "-")} {row.get("time", "-")}] '
        f'"{row["cs-method"].upper()} {target} HTTP/1.1" {row["sc-status"]} {row.get("sc-bytes", "-")} '
        f'"{row.get("cs(Referer)", "-")}" "{agent}"'
    )
