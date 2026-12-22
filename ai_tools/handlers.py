"""Read-only infrastructure tool handlers reading HostGuard data/ snapshots safely."""

from __future__ import annotations

import json
from collections import deque
from pathlib import Path
from typing import Any

DEFAULT_DATA_DIR = Path("data")
_LOCAL_ADDRS = {"127.0.0.1", "::1", "localhost"}


def _read_json(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
        return parsed if isinstance(parsed, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def _classify_exposure(address: str) -> str:
    addr = str(address or "").strip().lower().split("%")[0]
    if not addr or addr in _LOCAL_ADDRS or addr.startswith("127."):
        return "local"
    if addr in ("0.0.0.0", "::", "*"):
        return "public"
    if addr.startswith(("10.", "192.168.", "169.254.", "fe80:", "fc", "fd")):
        return "lan"
    if addr.startswith("172."):
        parts = addr.split(".")
        if len(parts) > 1 and parts[1].isdigit() and 16 <= int(parts[1]) <= 31:
            return "lan"
    return "public"


def _clamp_limit(value: Any, default: int = 30, maximum: int = 60) -> int:
    try:
        n = int(value)
    except (TypeError, ValueError):
        return default
    return max(1, min(maximum, n))


def get_open_ports(
    data_dir: Path = DEFAULT_DATA_DIR,
    port: int | None = None,
    process: str | None = None,
    exposure: str | None = None,
    limit: int = 40,
) -> dict[str, Any]:
    raw = _read_json(data_dir / "open_ports.json")
    if raw is None:
        return {"available": False, "error": "data/open_ports.json not found."}
    lim = _clamp_limit(limit, default=40, maximum=80)
    proc_q = (process or "").strip().lower()
    exp_q = (exposure or "").strip().lower()

    matches: list[dict[str, Any]] = []
    for item in raw.get("open_ports") or []:
        pnum = item.get("port")
        if port is not None and str(pnum) != str(port):
            continue
        pname = str(item.get("process_name") or "")
        if proc_q and proc_q not in pname.lower():
            continue
        addr = str(item.get("address") or "")
        exp = _classify_exposure(addr)
        if exp_q and exp != exp_q:
            continue
        matches.append(
            {
                "protocol": item.get("protocol"),
                "port": pnum,
                "address": addr,
                "exposure": exp,
                "process": pname,
                "pid": item.get("pid"),
            }
        )

    matches.sort(key=lambda x: (x["exposure"] != "public", int(x["port"] or 0)))
    return {
        "available": True,
        "generated_at": raw.get("generated_at"),
        "os": raw.get("os"),
        "total_open_ports": len(raw.get("open_ports") or []),
        "matched_count": len(matches),
        "returned_count": min(len(matches), lim),
        "ports": matches[:lim],
    }


def get_firewall_rules(
    data_dir: Path = DEFAULT_DATA_DIR,
    port: int | None = None,
    name: str | None = None,
    action: str | None = None,
    remote_any_only: bool = False,
    limit: int = 30,
) -> dict[str, Any]:
    raw = _read_json(data_dir / "firewall.json")
    if raw is None:
        return {"available": False, "error": "data/firewall.json not found."}
    lim = _clamp_limit(limit, default=30, maximum=60)
    name_q = (name or "").strip().lower()
    act_q = (action or "").strip().lower()
    port_str = str(port) if port is not None else ""

    matches: list[dict[str, Any]] = []
    for r in raw.get("inbound_rules") or []:
        if act_q and str(r.get("action") or "").lower() != act_q:
            continue
        rname = str(r.get("name") or "")
        if name_q and name_q not in rname.lower():
            continue
        lport = str(r.get("local_port") or "")
        if port_str and port_str not in lport.replace(" ", "").split(","):
            if "-" not in lport:
                continue
        raddr = str(r.get("remote_address") or "")
        if remote_any_only and raddr.lower() not in ("any", "*", "0.0.0.0/0", "::/0"):
            continue
        matches.append(
            {
                "name": rname,
                "action": r.get("action"),
                "protocol": r.get("protocol"),
                "local_port": lport,
                "remote_address": raddr,
                "profile": r.get("profile"),
                "program": r.get("program") or "",
            }
        )

    return {
        "available": True,
        "generated_at": raw.get("generated_at"),
        "os": raw.get("os"),
        "backend": raw.get("backend"),
        "any_enabled": raw.get("any_enabled"),
        "disabled_profiles": raw.get("disabled_profiles", []),
        "profiles": raw.get("profiles", []),
        "total_inbound_rules": raw.get("total_inbound_rules", 0),
        "total_inbound_allow_rules": raw.get("total_inbound_allow_rules", 0),
        "total_open_remote_allow_rules": raw.get("total_open_remote_allow_rules", 0),
        "matched_count": len(matches),
        "rules": matches[:lim],
    }


def get_cve_matches(
    data_dir: Path = DEFAULT_DATA_DIR,
    scope: str = "both",
    query: str | None = None,
    kev_only: bool = False,
    limit: int = 25,
) -> dict[str, Any]:
    lim = _clamp_limit(limit, default=25, maximum=50)
    q = (query or "").strip().lower()
    sc = (scope or "both").strip().lower()
    items: list[dict[str, Any]] = []

    if sc in ("both", "service", "services"):
        raw_svc = _read_json(data_dir / "cve_service_match.json") or {}
        for m in raw_svc.get("matches") or []:
            row = {
                "target_type": "service",
                "target_name": m.get("service_name"),
                "version": m.get("service_version"),
                "cve_id": m.get("cve_id"),
                "cve_vendor": m.get("cve_vendor"),
                "cve_product": m.get("cve_product"),
                "severity": m.get("severity"),
                "confidence": m.get("match_confidence"),
                "version_verified": m.get("version_verified"),
                "in_cisa_kev": m.get("in_cisa_kev"),
                "cvss": m.get("cvss_score"),
                "epss": m.get("epss_score"),
                "match_reason": m.get("match_reason"),
            }
            if kev_only and not row["in_cisa_kev"]:
                continue
            if q and q not in json.dumps(row, ensure_ascii=False).lower():
                continue
            items.append(row)

    if sc in ("both", "software", "apps"):
        raw_sw = _read_json(data_dir / "cve_software_match.json") or {}
        for m in raw_sw.get("matches") or []:
            row = {
                "target_type": "software",
                "target_name": m.get("software_name"),
                "version": m.get("software_version"),
                "cve_id": m.get("cve_id"),
                "cve_vendor": m.get("cve_vendor"),
                "cve_product": m.get("cve_product"),
                "severity": m.get("severity"),
                "confidence": m.get("match_confidence"),
                "version_verified": m.get("version_verified"),
                "in_cisa_kev": m.get("in_cisa_kev"),
                "cvss": m.get("cvss_score"),
                "epss": m.get("epss_score"),
                "match_reason": m.get("match_reason"),
            }
            if kev_only and not row["in_cisa_kev"]:
                continue
            if q and q not in json.dumps(row, ensure_ascii=False).lower():
                continue
            items.append(row)

    return {
        "available": True,
        "scope": sc,
        "matched_count": len(items),
        "matches": items[:lim],
    }


def get_running_software(
    data_dir: Path = DEFAULT_DATA_DIR,
    query: str | None = None,
    with_ports_only: bool = False,
    limit: int = 40,
) -> dict[str, Any]:
    raw = _read_json(data_dir / "running_software.json")
    if raw is None:
        return {"available": False, "error": "data/running_software.json not found."}
    lim = _clamp_limit(limit, default=40, maximum=80)
    q = (query or "").strip().lower()

    ports_raw = _read_json(data_dir / "open_ports.json") or {}
    ports_by_pid: dict[int, list[int]] = {}
    for p in ports_raw.get("open_ports") or []:
        pid = p.get("pid")
        pnum = p.get("port")
        if isinstance(pid, int) and isinstance(pnum, int):
            ports_by_pid.setdefault(pid, []).append(pnum)

    rows: list[dict[str, Any]] = []
    for app in raw.get("software") or []:
        name = str(app.get("name") or "")
        exe = str(app.get("executable") or "")
        if q and q not in f"{name} {exe} {app.get('vendor', '')}".lower():
            continue
        pids = [int(x) for x in (app.get("pids") or []) if isinstance(x, int)]
        bound = sorted({p for pid in pids for p in ports_by_pid.get(pid, [])})
        if with_ports_only and not bound:
            continue
        rows.append(
            {
                "name": name,
                "version": app.get("version"),
                "vendor": app.get("vendor"),
                "executable": exe,
                "pids": pids[:10],
                "listening_ports": bound[:15],
            }
        )

    rows.sort(key=lambda r: (len(r["listening_ports"]) == 0, r["name"].lower()))
    return {
        "available": True,
        "generated_at": raw.get("generated_at"),
        "total_apps": raw.get("total_apps", len(raw.get("software") or [])),
        "matched_count": len(rows),
        "software": rows[:lim],
    }


def get_processes(
    data_dir: Path = DEFAULT_DATA_DIR,
    query: str | None = None,
    suspicious_only: bool = True,
    limit: int = 30,
) -> dict[str, Any]:
    filename = "suspicious_processes.json" if suspicious_only else "all_processes.json"
    raw = _read_json(data_dir / filename)
    if raw is None and not suspicious_only:
        raw = _read_json(data_dir / "suspicious_processes.json")
    if raw is None:
        return {"available": False, "error": f"data/{filename} not found."}
    lim = _clamp_limit(limit, default=30, maximum=60)
    q = (query or "").strip().lower()
    source_list = raw.get("suspicious_processes") if suspicious_only else (raw.get("processes") or raw.get("suspicious_processes") or [])

    items: list[dict[str, Any]] = []
    for p in source_list or []:
        if q and q not in f"{p.get('name', '')} {p.get('command_line', '')} {p.get('executable_path', '')}".lower():
            continue
        items.append(
            {
                "pid": p.get("pid"),
                "name": p.get("name"),
                "user": p.get("user"),
                "executable_path": p.get("executable_path"),
                "command_line": str(p.get("command_line") or "")[:240],
                "severity": p.get("severity"),
                "matched_rules": p.get("matched_rules", []),
            }
        )

    return {
        "available": True,
        "generated_at": raw.get("generated_at"),
        "suspicious_only": suspicious_only,
        "total_scanned": raw.get("total_processes_scanned", len(source_list or [])),
        "total_suspicious": raw.get("total_suspicious", 0),
        "matched_count": len(items),
        "processes": items[:lim],
    }


def get_system_resources(data_dir: Path = DEFAULT_DATA_DIR) -> dict[str, Any]:
    raw = _read_json(data_dir / "system_resources.json")
    if raw is None:
        return {"available": False, "error": "data/system_resources.json not found."}
    return {
        "available": True,
        "generated_at": raw.get("generated_at"),
        "os": raw.get("os"),
        "cpu_percent": raw.get("cpu_percent"),
        "memory_percent": raw.get("memory_percent"),
        "uptime_seconds": raw.get("uptime_seconds"),
        "anomalies": raw.get("anomalies", []),
        "disks": raw.get("disks", []),
        "top_cpu_processes": (raw.get("top_cpu_processes") or [])[:5],
        "top_memory_processes": (raw.get("top_memory_processes") or [])[:5],
    }


def get_network_map(
    data_dir: Path = DEFAULT_DATA_DIR,
    role: str | None = None,
    limit: int = 30,
) -> dict[str, Any]:
    raw = _read_json(data_dir / "network_map.json")
    if raw is None:
        return {"available": False, "error": "data/network_map.json not found."}
    lim = _clamp_limit(limit, default=30, maximum=60)
    role_q = (role or "").strip().lower()
    devices = [
        {
            "ip": d.get("ip"),
            "mac": d.get("mac"),
            "role": d.get("role"),
            "hostname": d.get("hostname"),
            "vendor_hint": d.get("vendor_hint"),
            "interface": d.get("interface_alias"),
            "state": d.get("state"),
        }
        for d in (raw.get("devices") or [])
        if not role_q or str(d.get("role") or "").lower() == role_q
    ]
    ifaces = [
        {
            "alias": i.get("alias"),
            "status": i.get("status"),
            "scope": i.get("scope"),
            "ipv4": i.get("ipv4", []),
            "gateway": i.get("gateway"),
        }
        for i in (raw.get("interfaces") or [])
        if i.get("status") == "up"
    ]
    return {
        "available": True,
        "generated_at": raw.get("generated_at"),
        "hostname": raw.get("hostname"),
        "primary_ip": raw.get("primary_ip"),
        "default_gateway": raw.get("default_gateway"),
        "total_unicast_peers": raw.get("total_unicast_peers", 0),
        "active_interfaces": ifaces,
        "devices": devices[:lim],
    }


def get_user_sessions(
    data_dir: Path = DEFAULT_DATA_DIR,
    flagged_only: bool = False,
) -> dict[str, Any]:
    raw = _read_json(data_dir / "user_sessions.json")
    if raw is None:
        return {"available": False, "error": "data/user_sessions.json not found."}
    priv = raw.get("privileged_users") or []
    if flagged_only:
        priv = [u for u in priv if u.get("hygiene_flags")]
    return {
        "available": True,
        "generated_at": raw.get("generated_at"),
        "accounts_with_hygiene_flags": raw.get("accounts_with_hygiene_flags", 0),
        "hygiene_flag_counts": raw.get("hygiene_flag_counts", {}),
        "active_sessions": raw.get("active_sessions", []),
        "privileged_users": priv[:30],
    }


def get_scheduled_tasks(
    data_dir: Path = DEFAULT_DATA_DIR,
    query: str | None = None,
    source: str | None = None,
    state: str | None = None,
    trigger: str | None = None,
    user: str | None = None,
    limit: int = 30,
) -> dict[str, Any]:
    from scheduled_tasks.models import classify_task_triggers

    raw = _read_json(data_dir / "scheduled_tasks.json")
    if raw is None:
        return {"available": False, "error": "data/scheduled_tasks.json not found."}
    lim = _clamp_limit(limit, default=30, maximum=60)
    q = (query or "").strip().lower()
    src_q = (source or "").strip().lower()
    st_q = (state or "").strip().lower()
    tr_q = (trigger or "").strip().lower()
    usr_q = (user or "").strip().lower()
    items: list[dict[str, Any]] = []
    for t in raw.get("scheduled_tasks") or []:
        if src_q and str(t.get("source") or "").lower() != src_q:
            continue
        t_state = str(t.get("state") or "").lower()
        if st_q and t_state != st_q:
            continue
        trigs = classify_task_triggers(t.get("schedule"), t.get("source"))
        if tr_q and tr_q not in trigs:
            continue
        if usr_q and usr_q not in str(t.get("user") or "").lower():
            continue
        if q and q not in f"{t.get('name', '')} {t.get('command', '')} {t.get('schedule', '')}".lower():
            continue
        items.append(
            {
                "name": t.get("name"),
                "source": t.get("source"),
                "state": t.get("state"),
                "schedule": t.get("schedule"),
                "trigger_types": trigs,
                "command": str(t.get("command") or "")[:200],
                "user": t.get("user"),
            }
        )
    return {
        "available": True,
        "generated_at": raw.get("generated_at"),
        "total_tasks": raw.get("total_tasks", 0),
        "active_or_enabled_tasks": raw.get("active_or_enabled_tasks", 0),
        "matched_count": len(items),
        "tasks": items[:lim],
    }


def get_recent_logs(
    data_dir: Path = DEFAULT_DATA_DIR,
    query: str | None = None,
    limit: int = 30,
) -> dict[str, Any]:
    target = data_dir / "logs.jsonl"
    if not target.is_file():
        return {"available": False, "message": "No suspicious log batches recorded yet in data/logs.jsonl."}
    lim = _clamp_limit(limit, default=30, maximum=60)
    q = (query or "").strip().lower()
    recent: deque[str] = deque(maxlen=lim)
    try:
        with target.open("r", encoding="utf-8", errors="replace") as handle:
            for raw_line in handle:
                raw_line = raw_line.strip()
                if not raw_line:
                    continue
                try:
                    rec = json.loads(raw_line)
                except json.JSONDecodeError:
                    continue
                for line in rec.get("data", {}).get("lines", []) or []:
                    s = str(line)[:300]
                    if q and q not in s.lower():
                        continue
                    recent.append(s)
    except OSError as exc:
        return {"available": False, "error": str(exc)}
    lines = list(recent)
    return {"available": True, "returned_count": len(lines), "lines": lines}


def get_latest_ai_report(data_dir: Path = DEFAULT_DATA_DIR) -> dict[str, Any]:
    raw = _read_json(data_dir / "ai_security_report.json")
    if raw is None:
        return {"available": False, "error": "data/ai_security_report.json not found."}
    return {
        "available": True,
        "generated_at": raw.get("generated_at"),
        "overall_risk": raw.get("overall_risk"),
        "model": raw.get("model"),
        "executive_summary": raw.get("executive_summary"),
        "findings": [
            {
                "title": f.get("title"),
                "severity": f.get("severity"),
                "category": f.get("category"),
                "related_cves": f.get("related_cves", []),
            }
            for f in (raw.get("findings") or [])
        ],
        "immediate_actions": raw.get("immediate_actions", []),
    }
