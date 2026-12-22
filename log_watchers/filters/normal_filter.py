"""Fail-safe, high-precision (>=90% benign confidence) log filter.

Design principle (Allowlist-First / Fail-Closed):
  - DEFAULT IS ALWAYS KEEP.
  - A log line is ONLY dropped if:
      1. Zero threat/attack/evasion/scanner indicators match (even after double URL-decoding), AND
      2. The line cleanly matches a strict benign allowlist with confidence >= 0.90.
  - Malformed lines, POST/PUT/DELETE mutations, dynamic query params, 4xx/5xx responses,
    oversized URLs, and unknown log formats are NEVER dropped.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import unquote

from log_watchers.filters.signatures import (
    ACCESS_LOG_RE,
    BENIGN_CACHE_QUERY_RE,
    BENIGN_HTTP_STATUSES,
    BENIGN_METHODS,
    CLEAN_PATH_RE,
    SCANNER_UA_RE,
    SENSITIVE_ROUTE_RE,
    SSH_BENIGN_ALLOWLIST_RE,
    STATIC_ASSET_EXT_RE,
    SYSTEM_BENIGN_ALLOWLIST_RE,
    SYSTEM_SECURITY_OVERRIDE_RE,
    THREAT_PATTERNS,
)
from log_watchers.models import LogEntry

DEFAULT_MIN_DROP_CONFIDENCE = 0.90
MAX_BENIGN_LINE_LENGTH = 1500
MAX_BENIGN_PATH_LENGTH = 200


@dataclass(frozen=True)
class FilterDecision:
    """Auditable filtering decision for a single LogEntry."""

    keep: bool
    benign_confidence: float  # 0.0 (definitely threat) -> 1.0 (definitely benign)
    reason: str


def _normalize_for_inspection(line: str) -> str:
    """Double URL-decode so double-encoded payloads (e.g. %252e%252e%252f) cannot evade checks."""
    return unquote(unquote(line))


def _match_threat_signature(raw_line: str, decoded_line: str) -> str | None:
    """Return the first matched threat category name, or None if clean."""
    if "\x00" in raw_line or "\x00" in decoded_line:
        return "null_byte_evasion"

    for category, pattern in THREAT_PATTERNS:
        if pattern.search(raw_line) or pattern.search(decoded_line):
            return category

    return None


def _evaluate_web_access_log(line: str, decoded_line: str) -> FilterDecision:
    # 1. Oversized lines can hide obfuscated payloads or buffer overflows -> KEEP
    if len(line) > MAX_BENIGN_LINE_LENGTH:
        return FilterDecision(keep=True, benign_confidence=0.10, reason="oversized_log_line")

    # 2. Threat / evasion signatures -> ALWAYS KEEP
    threat = _match_threat_signature(line, decoded_line)
    if threat:
        return FilterDecision(keep=True, benign_confidence=0.0, reason=f"threat_signature:{threat}")

    # 3. Known attack/scanner User-Agent -> ALWAYS KEEP
    if SCANNER_UA_RE.search(decoded_line):
        return FilterDecision(keep=True, benign_confidence=0.05, reason="scanner_user_agent")

    # 4. Must parse cleanly as a standard access log; malformed lines are ALWAYS KEPT
    match = ACCESS_LOG_RE.match(line)
    if not match:
        return FilterDecision(keep=True, benign_confidence=0.30, reason="unparsed_or_malformed_line")

    method = match.group("method")
    target = match.group("target")
    status = int(match.group("status"))

    # 5. Any 4xx/5xx or non-standard status -> ALWAYS KEEP
    if status not in BENIGN_HTTP_STATUSES:
        return FilterDecision(keep=True, benign_confidence=0.20, reason=f"non_benign_status:{status}")

    # 6. Any state-changing or unusual HTTP method (POST/PUT/DELETE/etc.) -> ALWAYS KEEP
    if method not in BENIGN_METHODS:
        return FilterDecision(keep=True, benign_confidence=0.40, reason=f"mutating_or_unusual_method:{method}")

    # 7. Split path & query string
    if "?" in target:
        path, query = target.split("?", 1)
    else:
        path, query = target, ""

    # 8. Oversized or non-clean path -> KEEP
    if len(path) > MAX_BENIGN_PATH_LENGTH or ".." in path or not CLEAN_PATH_RE.match(path):
        return FilterDecision(keep=True, benign_confidence=0.25, reason="unusual_or_long_path")

    # 9. Sensitive routes (login/admin/api/auth/debug/upload) -> NEVER drop even on GET 200
    if SENSITIVE_ROUTE_RE.search(path):
        return FilterDecision(keep=True, benign_confidence=0.45, reason="sensitive_route_kept")

    # 10. Static assets (CSS/JS/images/fonts/robots/favicon) with clean/no query -> >=96% benign
    if STATIC_ASSET_EXT_RE.search(path):
        if not query or BENIGN_CACHE_QUERY_RE.match(query):
            return FilterDecision(keep=False, benign_confidence=0.98, reason="benign_static_asset")
        return FilterDecision(keep=True, benign_confidence=0.60, reason="static_asset_with_dynamic_query")

    # 11. Health checks or clean public pages with NO query string -> 92% benign
    if not query and path in ("/", "/health", "/healthz", "/ready", "/favicon.ico", "/robots.txt"):
        return FilterDecision(keep=False, benign_confidence=0.96, reason="benign_standard_endpoint")

    if not query:
        return FilterDecision(keep=False, benign_confidence=0.92, reason="benign_clean_public_get")

    # 12. Dynamic query string on a non-static page -> NOT 90% sure it's safe -> KEEP!
    return FilterDecision(keep=True, benign_confidence=0.55, reason="dynamic_query_kept_failsafe")


def _evaluate_ssh_log(line: str, decoded_line: str) -> FilterDecision:
    # auth.log is low-volume and high-value: ONLY drop strictly allowlisted routine noise
    if SYSTEM_SECURITY_OVERRIDE_RE.search(line):
        return FilterDecision(keep=True, benign_confidence=0.05, reason="ssh_security_event")

    threat = _match_threat_signature(line, decoded_line)
    if threat:
        return FilterDecision(keep=True, benign_confidence=0.0, reason=f"threat_signature:{threat}")

    if SSH_BENIGN_ALLOWLIST_RE.search(line):
        return FilterDecision(keep=False, benign_confidence=0.95, reason="ssh_routine_cron_or_systemd")

    # Unknown SSH line -> fail-safe KEEP
    return FilterDecision(keep=True, benign_confidence=0.40, reason="ssh_unknown_kept_failsafe")


def _evaluate_system_log(line: str, decoded_line: str) -> FilterDecision:
    if SYSTEM_SECURITY_OVERRIDE_RE.search(line):
        return FilterDecision(keep=True, benign_confidence=0.10, reason="system_security_or_error")

    threat = _match_threat_signature(line, decoded_line)
    if threat:
        return FilterDecision(keep=True, benign_confidence=0.0, reason=f"threat_signature:{threat}")

    if SYSTEM_BENIGN_ALLOWLIST_RE.search(line):
        return FilterDecision(keep=False, benign_confidence=0.93, reason="system_routine_housekeeping")

    # Unknown system log line -> fail-safe KEEP
    return FilterDecision(keep=True, benign_confidence=0.50, reason="system_unknown_kept_failsafe")


def evaluate_log(
    entry: LogEntry,
    min_drop_confidence: float = DEFAULT_MIN_DROP_CONFIDENCE,
) -> FilterDecision:
    """Evaluate a single log entry and decide whether to KEEP or DROP it safely."""
    kind = entry.source_kind.lower()
    raw_line = entry.line
    decoded_line = _normalize_for_inspection(raw_line)

    if kind in ("nginx", "iis"):
        decision = _evaluate_web_access_log(raw_line, decoded_line)
    elif kind == "ssh":
        decision = _evaluate_ssh_log(raw_line, decoded_line)
    elif kind in ("nginx_error", "syslog"):
        decision = _evaluate_system_log(raw_line, decoded_line)
    else:
        # Unknown source kind: NEVER drop unless explicitly proven harmless (fail-safe KEEP)
        decision = FilterDecision(keep=True, benign_confidence=0.40, reason="unknown_source_kept_failsafe")

    # Hard safety floor: if benign confidence is below 90%, ALWAYS KEEP!
    if not decision.keep and decision.benign_confidence < min_drop_confidence:
        return FilterDecision(
            keep=True,
            benign_confidence=decision.benign_confidence,
            reason=f"below_confidence_floor:{decision.reason}",
        )

    return decision


def is_normal_log(
    entry: LogEntry,
    min_drop_confidence: float = DEFAULT_MIN_DROP_CONFIDENCE,
) -> bool:
    """Return True ONLY when we are >= 90% confident the log line is benign normal traffic."""
    return not evaluate_log(entry, min_drop_confidence=min_drop_confidence).keep


def clear_normal_logs(
    entries: list[LogEntry],
    min_drop_confidence: float = DEFAULT_MIN_DROP_CONFIDENCE,
) -> list[LogEntry]:
    """Drop only high-confidence (>=90%) benign logs and keep everything potentially valuable."""
    return [entry for entry in entries if not is_normal_log(entry, min_drop_confidence=min_drop_confidence)]
