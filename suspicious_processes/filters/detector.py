"""Pure-Python $0 filter that evaluates running processes and keeps only suspicious ones."""

from __future__ import annotations

import os
from pathlib import Path

from suspicious_processes.filters.rules import (
    BENIGN_TEMP_ALLOWLIST_RE,
    COMMAND_LINE_RULES,
    HOSTGUARD_SELF_MARKERS,
    SENSITIVE_SERVER_PARENTS,
    SHELL_CHILDREN,
    TEMP_EXEC_RE,
)
from suspicious_processes.models import ProcessInfo, SuspiciousProcess

_SEVERITY_RANK = {"MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


def _stem_lower(name: str | None) -> str:
    if not name:
        return ""
    return Path(name.replace("\\", "/")).stem.lower()


def _is_hostguard_self_process(proc: ProcessInfo) -> bool:
    if proc.pid == os.getpid():
        return True
    cmd = proc.command_line or ""
    return any(marker in cmd for marker in HOSTGUARD_SELF_MARKERS)


def evaluate_process(proc: ProcessInfo) -> SuspiciousProcess | None:
    """Evaluate a single ProcessInfo; return SuspiciousProcess if flagged, else None."""
    if _is_hostguard_self_process(proc):
        return None

    matched_rules: list[str] = []
    reasons: list[str] = []
    highest_sev = "MEDIUM"

    def _add(rule_id: str, severity: str, reason: str) -> None:
        nonlocal highest_sev
        if rule_id not in matched_rules:
            matched_rules.append(rule_id)
            reasons.append(reason)
        if _SEVERITY_RANK.get(severity, 1) > _SEVERITY_RANK.get(highest_sev, 1):
            highest_sev = severity

    cmdline = proc.command_line or ""
    exe_path = proc.executable_path or ""
    name_stem = _stem_lower(proc.name)
    parent_stem = _stem_lower(proc.parent_name)

    # 1. Command-line attack / obfuscation / C2 / miner signatures
    if cmdline:
        for rule_id, severity, desc, pattern in COMMAND_LINE_RULES:
            if pattern.search(cmdline):
                _add(rule_id, severity, desc)

    # 2. Web server or database daemon spawning a shell interpreter
    if parent_stem in SENSITIVE_SERVER_PARENTS and name_stem in SHELL_CHILDREN:
        _add(
            "server_spawning_shell",
            "CRITICAL",
            f"Server/DB process '{proc.parent_name}' spawned shell '{proc.name}'",
        )

    # 3. Executing directly from world-writable / temporary directories
    if exe_path and TEMP_EXEC_RE.search(exe_path) and not BENIGN_TEMP_ALLOWLIST_RE.search(exe_path):
        _add(
            "temp_directory_execution",
            "MEDIUM",
            f"Binary executing from temporary/public directory: {exe_path}",
        )

    if not matched_rules:
        return None

    return SuspiciousProcess(
        pid=proc.pid,
        ppid=proc.ppid,
        name=proc.name,
        parent_name=proc.parent_name,
        user=proc.user,
        executable_path=proc.executable_path,
        command_line=cmdline[:500],
        severity=highest_sev,
        matched_rules=matched_rules,
        reasons=reasons,
    )


def filter_suspicious_processes(processes: list[ProcessInfo]) -> list[SuspiciousProcess]:
    """Filter a full OS process list down to ONLY flagged suspicious processes."""
    flagged: list[SuspiciousProcess] = []
    for proc in processes:
        hit = evaluate_process(proc)
        if hit is not None:
            flagged.append(hit)

    return sorted(
        flagged,
        key=lambda p: (-_SEVERITY_RANK.get(p.severity, 0), p.name.lower(), p.pid),
    )
