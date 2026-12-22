"""Field-aware semantic diff engine for HostGuard gathered telemetry.

Ignores noisy fields (generated_at, routine CPU/RAM/disk fluctuations) and tracks only
meaningful security changes across logs, CVEs, exposed ports, anomalies, sessions, and persistence.
"""

from __future__ import annotations

import hashlib
from typing import Any

MAX_SENT_LOG_HASHES = 2000


def _line_hash(line: str) -> str:
    return hashlib.sha256(line.encode("utf-8", errors="replace")).hexdigest()[:20]


def _index_by_key(items: list[dict[str, Any]], key_fn) -> dict[str, dict[str, Any]]:
    indexed: dict[str, dict[str, Any]] = {}
    for item in items:
        if not isinstance(item, dict):
            continue
        k = key_fn(item)
        if k:
            indexed[k] = item
    return indexed


def _svc_cve_key(m: dict[str, Any]) -> str:
    return f"{str(m.get('service') or '').lower()}|{m.get('version') or ''}|{str(m.get('cve_id') or '').upper()}"


def _sw_cve_key(m: dict[str, Any]) -> str:
    return f"{str(m.get('software') or '').lower()}|{m.get('version') or ''}|{str(m.get('cve_id') or '').upper()}"


def _port_key(p: dict[str, Any]) -> str:
    return f"{str(p.get('protocol') or '').lower()}|{p.get('address') or ''}|{p.get('port')}|{str(p.get('process') or '').lower()}"


def _session_key(s: dict[str, Any]) -> str:
    return f"{str(s.get('username') or '').lower()}|{s.get('terminal') or ''}|{s.get('source_host') or ''}|{s.get('state') or ''}"


def _priv_user_key(u: dict[str, Any]) -> str:
    groups = ",".join(sorted(str(g) for g in (u.get("groups") or [])))
    return f"{str(u.get('username') or '').lower()}|{groups}|{bool(u.get('enabled'))}"


def _task_key(t: dict[str, Any]) -> str:
    return f"{t.get('source') or ''}|{str(t.get('name') or '').lower()}|{t.get('command') or ''}"


def _suspicious_proc_key(p: dict[str, Any]) -> str:
    rules = ",".join(sorted(str(r) for r in (p.get("matched_rules") or [])))
    cmd = str(p.get("command_line") or "")[:160]
    return f"{str(p.get('name') or '').lower()}|{str(p.get('parent_name') or '').lower()}|{rules}|{cmd}"


def _normalize_anomaly_key(raw: Any) -> str:
    """Strip volatile decimal percentage jitter so C:\\ 98.57% -> 98.53% does not re-alert."""
    text = str(raw or "").strip()
    if text.startswith("high_disk:"):
        parts = text.rsplit(":", 1)
        if len(parts) == 2 and parts[1].endswith("%"):
            return parts[0]
    if text.startswith("high_cpu:") or text.startswith("high_memory:"):
        return text.split(":", 1)[0]
    return text


def _extract_comparable_state(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Normalize the meaningful security fields of a gathering_information.json snapshot."""
    return {
        "suspicious_processes": _index_by_key(
            snapshot.get("suspicious_processes", {}).get("processes", []),
            _suspicious_proc_key,
        ),
        "cve_service_matches": _index_by_key(
            snapshot.get("cve_service_matches", {}).get("matches", []),
            _svc_cve_key,
        ),
        "cve_software_matches": _index_by_key(
            snapshot.get("cve_software_matches", {}).get("matches", []),
            _sw_cve_key,
        ),
        "open_ports": _index_by_key(
            snapshot.get("open_ports", {}).get("externally_bound_ports", []),
            _port_key,
        ),
        "anomalies": sorted(
            {_normalize_anomaly_key(a) for a in snapshot.get("system_resources", {}).get("anomalies", []) if a}
        ),
        "firewall_state": {
            "any_enabled": snapshot.get("firewall", {}).get("any_enabled"),
            "disabled_profiles": sorted(str(x) for x in (snapshot.get("firewall", {}).get("disabled_profiles") or [])),
        },
        "network_peers": _index_by_key(
            snapshot.get("network_map", {}).get("visible_peers", []),
            lambda p: f"{p.get('role') or ''}|{p.get('ip') or ''}|{p.get('interface') or ''}",
        ),
        "active_sessions": _index_by_key(
            snapshot.get("user_sessions", {}).get("active_sessions", []),
            _session_key,
        ),
        "privileged_users": _index_by_key(
            snapshot.get("user_sessions", {}).get("privileged_users", []),
            _priv_user_key,
        ),
        "persistence_entries": _index_by_key(
            snapshot.get("scheduled_tasks_summary", {}).get("startup_or_cron_entries", []),
            _task_key,
        ),
    }


def compute_semantic_diff(
    current_snapshot: dict[str, Any],
    sent_state: dict[str, Any],
) -> dict[str, Any]:
    """Return ONLY meaningful new/changed/resolved items compared to sent_state.

    Returns an empty dict `{}` when nothing security-relevant changed.
    """
    diff: dict[str, Any] = {}
    prev = sent_state.get("baseline") or {}
    sent_log_hashes = set(sent_state.get("sent_log_hashes") or [])
    curr = _extract_comparable_state(current_snapshot)

    # 1. Suspicious logs: only lines never sent before
    raw_lines = current_snapshot.get("suspicious_logs", {}).get("lines", [])
    new_logs = [str(line) for line in raw_lines if _line_hash(str(line)) not in sent_log_hashes]
    if new_logs:
        diff["suspicious_logs_added"] = new_logs

    # 1b. Suspicious running processes (command-line / parent-child anomalies)
    prev_procs = prev.get("suspicious_processes") or {}
    curr_procs = curr["suspicious_processes"]
    procs_added = [v for k, v in curr_procs.items() if k not in prev_procs]
    procs_resolved = [v for k, v in prev_procs.items() if k not in curr_procs]
    if procs_added or procs_resolved:
        diff["suspicious_processes"] = {"added": procs_added, "resolved": procs_resolved}

    # 2. CVE matches on services
    prev_svc = prev.get("cve_service_matches") or {}
    curr_svc = curr["cve_service_matches"]
    svc_added = [v for k, v in curr_svc.items() if k not in prev_svc]
    svc_resolved = [v for k, v in prev_svc.items() if k not in curr_svc]
    if svc_added or svc_resolved:
        diff["cve_service_matches"] = {"added": svc_added, "resolved": svc_resolved}

    # 3. CVE matches on software
    prev_sw = prev.get("cve_software_matches") or {}
    curr_sw = curr["cve_software_matches"]
    sw_added = [v for k, v in curr_sw.items() if k not in prev_sw]
    sw_resolved = [v for k, v in prev_sw.items() if k not in curr_sw]
    if sw_added or sw_resolved:
        diff["cve_software_matches"] = {"added": sw_added, "resolved": sw_resolved}

    # 4. Externally bound open ports
    prev_ports = prev.get("open_ports") or {}
    curr_ports = curr["open_ports"]
    ports_opened = [v for k, v in curr_ports.items() if k not in prev_ports]
    ports_closed = [v for k, v in prev_ports.items() if k not in curr_ports]
    if ports_opened or ports_closed:
        diff["open_ports"] = {"opened": ports_opened, "closed": ports_closed}

    # 5. System resource anomalies ONLY (ignores harmless CPU/RAM percentage jitter)
    prev_anom = set(prev.get("anomalies") or [])
    curr_anom = set(curr["anomalies"])
    anom_added = sorted(curr_anom - prev_anom)
    anom_resolved = sorted(prev_anom - curr_anom)
    if anom_added or anom_resolved:
        diff["system_resource_anomalies"] = {"added": anom_added, "resolved": anom_resolved}

    # 5b. Firewall posture changes (disabled profiles or firewall turned off)
    prev_fw = prev.get("firewall_state") or {}
    curr_fw = curr["firewall_state"]
    if prev_fw and prev_fw != curr_fw and curr_fw.get("any_enabled") is not None:
        diff["firewall_state"] = {"previous": prev_fw, "current": curr_fw}

    # 5c. New/removed network peers or gateways
    prev_peers = prev.get("network_peers") or {}
    curr_peers = curr["network_peers"]
    peers_added = [v for k, v in curr_peers.items() if k not in prev_peers]
    peers_removed = [v for k, v in prev_peers.items() if k not in curr_peers]
    if peers_added or peers_removed:
        diff["network_peers"] = {"added": peers_added, "removed": peers_removed}

    # 6. User sessions & privileged accounts
    prev_sess = prev.get("active_sessions") or {}
    curr_sess = curr["active_sessions"]
    sess_started = [v for k, v in curr_sess.items() if k not in prev_sess]
    sess_ended = [v for k, v in prev_sess.items() if k not in curr_sess]

    prev_priv = prev.get("privileged_users") or {}
    curr_priv = curr["privileged_users"]
    priv_added = [v for k, v in curr_priv.items() if k not in prev_priv]
    priv_removed = [v for k, v in prev_priv.items() if k not in curr_priv]
    if sess_started or sess_ended or priv_added or priv_removed:
        diff["user_sessions"] = {
            "sessions_started": sess_started,
            "sessions_ended": sess_ended,
            "privileged_users_added": priv_added,
            "privileged_users_removed": priv_removed,
        }

    # 7. Persistence (startup / cron entries)
    prev_tasks = prev.get("persistence_entries") or {}
    curr_tasks = curr["persistence_entries"]
    tasks_added = [v for k, v in curr_tasks.items() if k not in prev_tasks]
    tasks_removed = [v for k, v in prev_tasks.items() if k not in curr_tasks]
    if tasks_added or tasks_removed:
        diff["persistence_entries"] = {"added": tasks_added, "removed": tasks_removed}

    return diff


def merge_pending_changes(
    existing_pending: dict[str, Any],
    fresh_diff: dict[str, Any],
) -> dict[str, Any]:
    """Merge a newly detected diff into any previously unsent pending diff without losing logs."""
    if not existing_pending:
        return dict(fresh_diff)
    if not fresh_diff:
        return dict(existing_pending)

    merged = dict(fresh_diff)

    # Preserve any earlier unsent suspicious logs (deduplicated in order)
    old_logs = existing_pending.get("suspicious_logs_added") or []
    new_logs = fresh_diff.get("suspicious_logs_added") or []
    combined_logs = list(dict.fromkeys([*old_logs, *new_logs]))
    if combined_logs:
        merged["suspicious_logs_added"] = combined_logs

    return merged


def build_updated_sent_state(
    previous_sent_state: dict[str, Any],
    snapshot: dict[str, Any],
    sent_diff: dict[str, Any],
    source_hash: str | None,
    sent_at_iso: str,
) -> dict[str, Any]:
    """Commit the delivered snapshot & bounded sent-log hashes into data_sent state."""
    existing_hashes: list[str] = list(previous_sent_state.get("sent_log_hashes") or [])
    seen = set(existing_hashes)

    for line in sent_diff.get("suspicious_logs_added") or []:
        h = _line_hash(str(line))
        if h not in seen:
            existing_hashes.append(h)
            seen.add(h)

    # Keep sent_log_hashes bounded (FIFO cap at MAX_SENT_LOG_HASHES)
    if len(existing_hashes) > MAX_SENT_LOG_HASHES:
        existing_hashes = existing_hashes[-MAX_SENT_LOG_HASHES:]

    return {
        "last_sent_at": sent_at_iso,
        "last_source_sha256": source_hash,
        "sent_log_hashes": existing_hashes,
        "baseline": _extract_comparable_state(snapshot),
    }
