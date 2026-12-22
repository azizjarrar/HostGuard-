"""Live health & summary builder for the authenticated HostGuard dashboard overview."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_DATA_DIR = Path("data")
DEFAULT_DB_PATH = Path("data/hostguard.db")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_iso(raw: str | None) -> datetime | None:
    text = (raw or "").strip()
    if not text:
        return None
    try:
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _file_mtime_iso(path: Path) -> str | None:
    try:
        return datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc).isoformat()
    except OSError:
        return None


def _humanize_anomaly(raw: str) -> str:
    """Turn internal anomaly codes like 'high_disk:C:\\:99.18%' into clean readable text."""
    text = str(raw or "").strip()
    if text.startswith("high_disk:"):
        parts = text.rsplit(":", 1)
        if len(parts) == 2:
            mount = parts[0][len("high_disk:"):]
            pct = parts[1].rstrip("%")
            try:
                return f"Disk {mount} is {float(pct):.1f}% full"
            except ValueError:
                return f"Disk {mount} is {parts[1]} full"
    if text.startswith("high_cpu:"):
        return f"CPU usage at {text[len('high_cpu:'):]}"
    if text.startswith("high_memory:"):
        return f"Memory usage at {text[len('high_memory:'):]}"
    return text.replace("_", " ")


def _truncate_clean(text: str, limit: int = 180) -> str:
    cleaned = " ".join(str(text or "").split())
    if len(cleaned) <= limit:
        return cleaned
    cut = cleaned[:limit].rsplit(" ", 1)[0].rstrip(",;:")
    return cut + "..."


def _age_seconds(timestamp_iso: str | None, now: datetime) -> int | None:
    dt = _parse_iso(timestamp_iso)
    if dt is None:
        return None
    return max(0, int((now - dt).total_seconds()))


def _read_json_safe(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def _freshness_status(age_sec: int | None, expected_max_sec: int) -> str:
    """Return 'ok' if within expected window (+ grace), else 'stale'."""
    if age_sec is None:
        return "missing"
    if age_sec <= expected_max_sec:
        return "ok"
    return "stale"


def _read_logs_jsonl_stats(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"exists": False, "batches": 0, "lines": 0, "size_bytes": 0, "last_ts": None}
    batches = 0
    total_lines = 0
    last_ts: str | None = None
    try:
        size_bytes = path.stat().st_size
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for raw in handle:
                raw = raw.strip()
                if not raw:
                    continue
                batches += 1
                try:
                    rec = json.loads(raw)
                    count = rec.get("data", {}).get("count", 0)
                    total_lines += int(count) if isinstance(count, int) else 0
                    if rec.get("timestamp"):
                        last_ts = str(rec["timestamp"])
                except json.JSONDecodeError:
                    continue
        if last_ts is None:
            last_ts = _file_mtime_iso(path)
        return {
            "exists": True,
            "batches": batches,
            "lines": total_lines,
            "size_bytes": size_bytes,
            "last_ts": last_ts,
        }
    except OSError:
        return {"exists": False, "batches": 0, "lines": 0, "size_bytes": 0, "last_ts": None}


def _read_intel_stats(db_path: Path) -> dict[str, Any]:
    if not db_path.is_file():
        return {"exists": False, "total_cves": 0, "critical": 0, "standard": 0, "last_sync": None, "feed_errors": 0}
    try:
        conn = sqlite3.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        try:
            tables = {r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if "cves" not in tables:
                return {"exists": True, "total_cves": 0, "critical": 0, "standard": 0, "last_sync": None, "feed_errors": 0}
            total = int(conn.execute("SELECT COUNT(*) FROM cves").fetchone()[0])
            critical = int(
                conn.execute(
                    "SELECT COUNT(*) FROM cves WHERE in_cisa_kev = 1 OR upper(severity) = 'CRITICAL' OR cvss_score >= 9.0 OR epss_score >= 0.7"
                ).fetchone()[0]
            )
            last_sync: str | None = None
            feed_errors = 0
            if "sync_runs" in tables:
                row = conn.execute("SELECT ran_at FROM sync_runs WHERE status = 'ok' ORDER BY id DESC LIMIT 1").fetchone()
                last_sync = str(row["ran_at"]) if row else None
                latest_per_source = conn.execute(
                    """
                    SELECT source, status FROM sync_runs
                    WHERE id IN (SELECT MAX(id) FROM sync_runs GROUP BY source)
                    """
                ).fetchall()
                feed_errors = sum(1 for r in latest_per_source if str(r["status"]) != "ok")
            return {
                "exists": True,
                "total_cves": total,
                "critical": critical,
                "standard": max(0, total - critical),
                "last_sync": last_sync,
                "feed_errors": feed_errors,
            }
        finally:
            conn.close()
    except sqlite3.Error:
        return {"exists": False, "total_cves": 0, "critical": 0, "standard": 0, "last_sync": None, "feed_errors": 0}


def build_dashboard_overview(
    data_dir: Path | str = DEFAULT_DATA_DIR,
    db_path: Path | str = DEFAULT_DB_PATH,
) -> dict[str, Any]:
    """Assemble live health status, notes, metrics, and navigation links for every HostGuard module."""
    base = Path(data_dir)
    now = _utc_now()
    modules: list[dict[str, Any]] = []
    notes: list[dict[str, str]] = []
    detected_os = "unknown"

    def _add(
        *,
        mod_id: str,
        title: str,
        category: str,
        schedule: str,
        status: str,
        status_label: str,
        headline: str,
        note: str,
        last_updated: str | None,
        source_file: str,
        href: str | None,
        page_label: str = "Open details",
    ) -> None:
        modules.append(
            {
                "id": mod_id,
                "title": title,
                "category": category,
                "schedule": schedule,
                "status": status,  # "ok" | "warning" | "alert" | "stale" | "waiting"
                "status_label": status_label,
                "headline": headline,
                "note": note,
                "last_updated": last_updated,
                "age_seconds": _age_seconds(last_updated, now),
                "source_file": source_file,
                "href": href,
                "page_label": page_label,
            }
        )

    # 1. AI Security Report
    ai_rep = _read_json_safe(base / "ai_security_report.json")
    overall_risk = "UNKNOWN"
    if ai_rep is not None:
        ts = ai_rep.get("generated_at") or _file_mtime_iso(base / "ai_security_report.json")
        overall_risk = str(ai_rep.get("overall_risk") or "LOW").upper()
        findings = ai_rep.get("findings") or []
        email_info = ai_rep.get("email_delivery") or {}
        if email_info.get("sent"):
            email_note = f"Email sent to {email_info.get('to', 'recipient')}"
        elif email_info.get("dry_run"):
            email_note = "Email dry-run preview only (not sent)"
        else:
            email_note = "Email not sent"
        status = "alert" if overall_risk in ("CRITICAL", "HIGH") else ("warning" if overall_risk == "MEDIUM" else "ok")
        summary = str(ai_rep.get("executive_summary") or "").strip()
        short_summary = _truncate_clean(summary, 160)
        _add(
            mod_id="ai_security_report",
            title="AI Security Report",
            category="security",
            schedule="On delta (60s)",
            status=status,
            status_label=f"Risk: {overall_risk}",
            headline=f"{len(findings)} finding(s) · {ai_rep.get('model', 'LLM')}",
            note=f"{email_note}. {short_summary}" if short_summary else email_note,
            last_updated=ts,
            source_file="data/ai_security_report.json",
            href="../ai_security_report_result_page/",
        )
        if email_info.get("dry_run"):
            notes.append({
                "level": "info",
                "title": "Email alerts are in dry-run mode",
                "text": "AI analysis runs normally, but SMTP alerts won't dispatch until HOSTGUARD_EMAIL_DRY_RUN=false in .env or --send-email is passed.",
                "href": "../ai_security_report_result_page/",
                "cta": "View report",
            })
        if overall_risk in ("CRITICAL", "HIGH"):
            notes.append({
                "level": "alert",
                "title": f"AI flagged overall risk as {overall_risk}",
                "text": f"{len(findings)} finding(s) reported in data/ai_security_report.json. Review immediate remediation steps.",
                "href": "../ai_security_report_result_page/",
                "cta": "Review findings",
            })
    else:
        _add(
            mod_id="ai_security_report",
            title="AI Security Report",
            category="security",
            schedule="On delta (60s)",
            status="waiting",
            status_label="Waiting",
            headline="No AI report yet",
            note="Run python run_all.py or python -m gathering_information_watcher_connector_to_ai --once.",
            last_updated=None,
            source_file="data/ai_security_report.json",
            href="../ai_security_report_result_page/",
        )

    # 1b. AI Telemetry (OpenTelemetry-compatible traces)
    from ai_telemetry.reporter import read_traces as _read_ai_traces

    ai_traces = _read_ai_traces(base / "ai_traces.jsonl", limit=50)
    ai_trace_errors = sum(
        1 for t in ai_traces if str((t.get("status") or {}).get("code") or "OK").upper() == "ERROR"
    )
    if ai_traces:
        latest_trace = ai_traces[0]
        lt_sum = latest_trace.get("summary") or {}
        lt_dur = float(latest_trace.get("duration_ms") or 0) / 1000.0
        lt_tokens = lt_sum.get("total_tokens")
        tok_label = f" · {lt_tokens:,} tok" if isinstance(lt_tokens, int) else ""
        st = "warning" if ai_trace_errors > 0 else "ok"
        label = f"{ai_trace_errors} failed" if ai_trace_errors > 0 else "Running OK"
        _add(
            mod_id="ai_telemetry",
            title="AI Telemetry (OTel)",
            category="security",
            schedule="Per AI run",
            status=st,
            status_label=label,
            headline=f"{len(ai_traces)} trace(s) · latest {lt_dur:.1f}s{tok_label}",
            note="W3C span waterfalls, GenAI token usage, grounding checks, and optional OTLP/HTTP export.",
            last_updated=latest_trace.get("ended_at") or _file_mtime_iso(base / "ai_traces.jsonl"),
            source_file="data/ai_traces.jsonl",
            href="../ai_telemetry_page/",
        )
    else:
        _add(
            mod_id="ai_telemetry",
            title="AI Telemetry (OTel)",
            category="security",
            schedule="Per AI run",
            status="waiting",
            status_label="Waiting",
            headline="No traces yet",
            note="Automatically records a full OpenTelemetry-compatible span waterfall on the next AI run.",
            last_updated=None,
            source_file="data/ai_traces.jsonl",
            href="../ai_telemetry_page/",
        )

    # 1c. RAG Agent Lab
    from rag_lab.datasets import list_all_datasets as _list_rag_datasets
    from rag_lab.reporter import read_rag_runs as _read_rag_runs

    rag_datasets = _list_rag_datasets(base / "rag_datasets")
    rag_runs = _read_rag_runs(base / "rag_runs.jsonl", limit=25)
    if rag_runs:
        latest_rag = rag_runs[0]
        lm = latest_rag.get("metrics") or {}
        score = float(lm.get("overall_score") or 0)
        st = "ok" if score >= 80 else ("warning" if score >= 60 else "alert")
        _add(
            mod_id="rag_lab",
            title="RAG Agent Lab",
            category="security",
            schedule="On demand",
            status=st,
            status_label=f"Score {score:.0f}/100",
            headline=f"{len(rag_datasets)} dataset(s) · {len(rag_runs)} run(s)",
            note=f"Latest: {latest_rag.get('dataset_name', '?')} ({latest_rag.get('mode', '?')}) · Recall {lm.get('retrieval_recall', 0)}%.",
            last_updated=latest_rag.get("ended_at") or _file_mtime_iso(base / "rag_runs.jsonl"),
            source_file="data/rag_runs.jsonl",
            href="../rag_lab_page/",
        )
    else:
        _add(
            mod_id="rag_lab",
            title="RAG Agent Lab",
            category="security",
            schedule="On demand",
            status="waiting",
            status_label="Ready",
            headline=f"{len(rag_datasets)} dataset(s) ready",
            note="3 built-in security RAG datasets + custom JSON upload & automated judge.",
            last_updated=None,
            source_file="data/rag_runs.jsonl",
            href="../rag_lab_page/",
        )

    # 1d. AI Infrastructure Chat
    from ai_tools import TOOL_SPECS as _AI_TOOL_SPECS

    _add(
        mod_id="ai_chat",
        title="AI Infrastructure Chat",
        category="security",
        schedule="Interactive",
        status="ok",
        status_label=f"{len(_AI_TOOL_SPECS)} tools",
        headline="Multi-chat · 20-msg window",
        note="Ask live questions about ports, firewall rules, CVEs, processes, and logs via read-only tools.",
        last_updated=now.isoformat(),
        source_file="data/hostguard.db",
        href="../ai_chat_page/",
    )

    # 2. Gathering Information + Watcher outbox
    gi = _read_json_safe(base / "gathering_information.json")
    gi_new = _read_json_safe(base / "gathering_information_new.json")
    gi_sent = _read_json_safe(base / "gathering_information_sent.json")
    if gi is not None:
        ts = gi.get("generated_at") or _file_mtime_iso(base / "gathering_information.json")
        sources = gi.get("sources_loaded") or []
        age = _age_seconds(ts, now)
        has_pending = bool(gi_new and gi_new.get("has_changes"))
        st = "warning" if has_pending else _freshness_status(age, 2 * 3600)
        label = "Pending diff" if has_pending else ("Running OK" if st == "ok" else "Stale")
        watcher_note = (
            f"Pending sections waiting for AI: {', '.join(sorted((gi_new.get('changes') or {}).keys()))}"
            if has_pending
            else f"All changes synced to AI baseline ({'last sent ' + str(gi_sent.get('last_sent_at', ''))[:16].replace('T', ' ') + ' UTC' if gi_sent and gi_sent.get('last_sent_at') else 'ready'})."
        )
        _add(
            mod_id="gathering_information",
            title="Gathering Information",
            category="security",
            schedule="Every 1h",
            status=st,
            status_label=label,
            headline=f"{len(sources)} source(s) consolidated",
            note=watcher_note,
            last_updated=ts,
            source_file="data/gathering_information.json",
            href="../gathering_information_page/",
        )
    else:
        _add(
            mod_id="gathering_information",
            title="Gathering Information",
            category="security",
            schedule="Every 1h",
            status="waiting",
            status_label="Waiting",
            headline="No bundle yet",
            note="Run python -m gathering_information --once to build the consolidated bundle.",
            last_updated=None,
            source_file="data/gathering_information.json",
            href="../gathering_information_page/",
        )

    # 3. Suspicious Processes
    sp = _read_json_safe(base / "suspicious_processes.json")
    if sp is not None:
        detected_os = str(sp.get("os") or detected_os)
        ts = sp.get("generated_at") or _file_mtime_iso(base / "suspicious_processes.json")
        total_scanned = int(sp.get("total_processes_scanned", 0))
        flagged = int(sp.get("total_suspicious", 0))
        age = _age_seconds(ts, now)
        if flagged > 0:
            st, label = "alert", f"{flagged} flagged"
            note = "Suspicious command-line or parent-child process rule matched. Inspect immediately."
            notes.append({
                "level": "alert",
                "title": f"{flagged} suspicious process(es) detected",
                "text": "Review command lines and parent PIDs in Suspicious Processes.",
            })
        else:
            st = _freshness_status(age, 20 * 60)
            label = "Running OK" if st == "ok" else "Stale"
            note = "No reverse shells, encoded shells, miners, or suspicious temp-dir binaries found."
        _add(
            mod_id="suspicious_processes",
            title="Suspicious Processes",
            category="security",
            schedule="Every 5m",
            status=st,
            status_label=label,
            headline=f"{flagged} suspicious / {total_scanned} scanned",
            note=note,
            last_updated=ts,
            source_file="data/suspicious_processes.json",
            href="../suspicious_processes_page/",
        )
    else:
        _add(
            mod_id="suspicious_processes",
            title="Suspicious Processes",
            category="security",
            schedule="Every 5m",
            status="waiting",
            status_label="Waiting",
            headline="Not scanned yet",
            note="Run python -m suspicious_processes --once to check running command lines.",
            last_updated=None,
            source_file="data/suspicious_processes.json",
            href="../suspicious_processes_page/",
        )

    # 4. System Resources
    sr = _read_json_safe(base / "system_resources.json")
    if sr is not None:
        detected_os = str(sr.get("os") or detected_os)
        ts = sr.get("generated_at") or _file_mtime_iso(base / "system_resources.json")
        anomalies = sr.get("anomalies") or []
        cpu = sr.get("cpu_percent")
        ram = sr.get("memory_percent")
        disks = sr.get("disks") or []
        age = _age_seconds(ts, now)
        if anomalies:
            human_anoms = [_humanize_anomaly(a) for a in anomalies]
            st, label = "warning", f"{len(anomalies)} anomaly"
            note = f"{', '.join(human_anoms)}."
            notes.append({
                "level": "warning",
                "title": "System resource threshold exceeded",
                "text": f"{', '.join(human_anoms)}.",
                "href": "../system_resources_page/",
                "cta": "Inspect resources",
            })
        else:
            st = _freshness_status(age, 20 * 60)
            label = "Running OK" if st == "ok" else "Stale"
            note = f"Healthy across {len(disks)} mounted disk(s) with no threshold alerts."
        _add(
            mod_id="system_resources",
            title="System Resources",
            category="inventory",
            schedule="Every 5m",
            status=st,
            status_label=label,
            headline=f"CPU {cpu}% · RAM {ram}% · {len(disks)} disk(s)",
            note=note,
            last_updated=ts,
            source_file="data/system_resources.json",
            href="../system_resources_page/",
        )
    else:
        _add(
            mod_id="system_resources",
            title="System Resources",
            category="inventory",
            schedule="Every 5m",
            status="waiting",
            status_label="Waiting",
            headline="No snapshot yet",
            note="Run python -m system_resources --once to capture CPU, RAM, and disk usage.",
            last_updated=None,
            source_file="data/system_resources.json",
            href="../system_resources_page/",
        )

    # 5. Open Ports
    op = _read_json_safe(base / "open_ports.json")
    if op is not None:
        detected_os = str(op.get("os") or detected_os)
        ts = op.get("generated_at") or _file_mtime_iso(base / "open_ports.json")
        ports = op.get("open_ports") or []
        tcp = sum(1 for p in ports if p.get("protocol") == "tcp")
        udp = sum(1 for p in ports if p.get("protocol") == "udp")
        external = sum(1 for p in ports if str(p.get("address") or "").lower() not in ("127.0.0.1", "::1", "localhost"))
        age = _age_seconds(ts, now)
        st = _freshness_status(age, 75 * 60)
        label = "Running OK" if st == "ok" else "Stale"
        _add(
            mod_id="open_ports",
            title="Open Ports",
            category="inventory",
            schedule="Every 30m",
            status=st,
            status_label=label,
            headline=f"{len(ports)} open ({tcp} TCP · {udp} UDP)",
            note=f"{external} bound beyond localhost. Closed ports are removed automatically each scan.",
            last_updated=ts,
            source_file="data/open_ports.json",
            href="../open_ports_page/",
        )
    else:
        _add(
            mod_id="open_ports",
            title="Open Ports",
            category="inventory",
            schedule="Every 30m",
            status="waiting",
            status_label="Waiting",
            headline="No snapshot yet",
            note="Run python -m open_ports --once to scan listening TCP/UDP endpoints.",
            last_updated=None,
            source_file="data/open_ports.json",
            href="../open_ports_page/",
        )

    # 5b. Firewall
    fw = _read_json_safe(base / "firewall.json")
    if fw is not None:
        detected_os = str(fw.get("os") or detected_os)
        ts = fw.get("generated_at") or _file_mtime_iso(base / "firewall.json")
        disabled = fw.get("disabled_profiles") or []
        total_rules = int(fw.get("total_inbound_rules", 0))
        allow_rules = int(fw.get("total_inbound_allow_rules", 0))
        any_enabled = bool(fw.get("any_enabled", False))
        age = _age_seconds(ts, now)
        if not any_enabled:
            st, label = "alert", "Disabled"
            note = "No active firewall profile detected."
            notes.append({
                "level": "alert",
                "title": "Host firewall appears disabled",
                "text": "Enable Windows Firewall or ufw/nftables to restrict unsolicited inbound traffic.",
                "href": "../firewall_page/",
                "cta": "Inspect firewall",
            })
        elif disabled:
            st, label = "warning", f"{len(disabled)} profile off"
            note = f"Disabled profile(s): {', '.join(str(x) for x in disabled)}. {allow_rules} allow rule(s) active."
        else:
            st = _freshness_status(age, 75 * 60)
            label = "Running OK" if st == "ok" else "Stale"
            note = f"Backend: {fw.get('backend', 'unknown')}. {allow_rules} inbound allow rule(s)."
        _add(
            mod_id="firewall",
            title="Firewall",
            category="security",
            schedule="Every 30m",
            status=st,
            status_label=label,
            headline=f"{'Active' if any_enabled else 'Disabled'} · {total_rules} rule(s)",
            note=note,
            last_updated=ts,
            source_file="data/firewall.json",
            href="../firewall_page/",
        )
    else:
        _add(
            mod_id="firewall",
            title="Firewall",
            category="security",
            schedule="Every 30m",
            status="waiting",
            status_label="Waiting",
            headline="No snapshot yet",
            note="Run python -m firewall --once to inspect OS firewall profiles and inbound rules.",
            last_updated=None,
            source_file="data/firewall.json",
            href="../firewall_page/",
        )

    # 5c. Network Map
    nm = _read_json_safe(base / "network_map.json")
    if nm is not None:
        detected_os = str(nm.get("os") or detected_os)
        ts = nm.get("generated_at") or _file_mtime_iso(base / "network_map.json")
        ifaces_cnt = int(nm.get("total_interfaces", 0))
        peers_cnt = int(nm.get("total_unicast_peers", 0))
        gw_cnt = int(nm.get("total_gateways", 0))
        age = _age_seconds(ts, now)
        st = _freshness_status(age, 45 * 60)
        label = "Running OK" if st == "ok" else "Stale"
        _add(
            mod_id="network_map",
            title="Network Map",
            category="inventory",
            schedule="Every 15m",
            status=st,
            status_label=label,
            headline=f"{peers_cnt} peer(s) · {ifaces_cnt} interface(s)",
            note=f"{gw_cnt} gateway(s) detected. Primary IP: {nm.get('primary_ip') or 'unknown'}.",
            last_updated=ts,
            source_file="data/network_map.json",
            href="../network_map_page/",
        )
    else:
        _add(
            mod_id="network_map",
            title="Network Map",
            category="inventory",
            schedule="Every 15m",
            status="waiting",
            status_label="Waiting",
            headline="No snapshot yet",
            note="Run python -m network_map --once to map local interfaces and visible network devices.",
            last_updated=None,
            source_file="data/network_map.json",
            href="../network_map_page/",
        )

    # 6. Running Software
    sw = _read_json_safe(base / "running_software.json")
    if sw is not None:
        ts = sw.get("generated_at") or _file_mtime_iso(base / "running_software.json")
        apps = sw.get("software") or []
        with_ver = sum(1 for a in apps if a.get("version"))
        age = _age_seconds(ts, now)
        st = _freshness_status(age, 75 * 60)
        label = "Running OK" if st == "ok" else "Stale"
        _add(
            mod_id="running_software",
            title="Running Software",
            category="inventory",
            schedule="Every 30m",
            status=st,
            status_label=label,
            headline=f"{len(apps)} app(s) · {with_ver} versioned",
            note="Deduplicated by executable path; feeds CVE-to-Software matching.",
            last_updated=ts,
            source_file="data/running_software.json",
            href="../running_software_page/",
        )
    else:
        _add(
            mod_id="running_software",
            title="Running Software",
            category="inventory",
            schedule="Every 30m",
            status="waiting",
            status_label="Waiting",
            headline="No snapshot yet",
            note="Run python -m software --once to inventory running applications.",
            last_updated=None,
            source_file="data/running_software.json",
            href="../running_software_page/",
        )

    # 7. Scheduled Tasks & Persistence
    tk = _read_json_safe(base / "scheduled_tasks.json")
    if tk is not None:
        ts = tk.get("generated_at") or _file_mtime_iso(base / "scheduled_tasks.json")
        total = int(tk.get("total_tasks", 0))
        active = int(tk.get("active_or_enabled_tasks", 0))
        age = _age_seconds(ts, now)
        st = _freshness_status(age, 75 * 60)
        label = "Running OK" if st == "ok" else "Stale"
        _add(
            mod_id="scheduled_tasks",
            title="Scheduled Tasks & Persistence",
            category="inventory",
            schedule="Every 30m",
            status=st,
            status_label=label,
            headline=f"{total} entries ({active} active)",
            note="Tracks cron jobs & systemd timers (Linux) or Task Scheduler & Run keys (Windows).",
            last_updated=ts,
            source_file="data/scheduled_tasks.json",
            href="../scheduled_tasks_page/",
        )
    else:
        _add(
            mod_id="scheduled_tasks",
            title="Scheduled Tasks & Persistence",
            category="inventory",
            schedule="Every 30m",
            status="waiting",
            status_label="Waiting",
            headline="No snapshot yet",
            note="Run python -m scheduled_tasks --once to inventory persistence mechanisms.",
            last_updated=None,
            source_file="data/scheduled_tasks.json",
            href="../scheduled_tasks_page/",
        )

    # 8. User Sessions & Admins
    us = _read_json_safe(base / "user_sessions.json")
    if us is not None:
        ts = us.get("generated_at") or _file_mtime_iso(base / "user_sessions.json")
        sessions = us.get("active_sessions") or []
        priv = us.get("privileged_users") or []
        age = _age_seconds(ts, now)
        st = _freshness_status(age, 30 * 60)
        label = "Running OK" if st == "ok" else "Stale"
        _add(
            mod_id="user_sessions",
            title="User Sessions & Admins",
            category="inventory",
            schedule="Every 10m",
            status=st,
            status_label=label,
            headline=f"{len(sessions)} active · {len(priv)} local/admin",
            note="Monitors logged-in console/SSH/RDP sessions and sudo/Administrators membership.",
            last_updated=ts,
            source_file="data/user_sessions.json",
            href="../user_sessions_page/",
        )
    else:
        _add(
            mod_id="user_sessions",
            title="User Sessions & Admins",
            category="inventory",
            schedule="Every 10m",
            status="waiting",
            status_label="Waiting",
            headline="No snapshot yet",
            note="Run python -m user_sessions --once to check active sessions.",
            last_updated=None,
            source_file="data/user_sessions.json",
            href="../user_sessions_page/",
        )

    # 9. CVE <-> Software Match
    csw = _read_json_safe(base / "cve_software_match.json")
    if csw is not None:
        ts = csw.get("generated_at") or _file_mtime_iso(base / "cve_software_match.json")
        total = int(csw.get("total_matches", 0))
        high = int(csw.get("high_confidence_matches", 0))
        med = int(csw.get("medium_confidence_matches", 0))
        checked_apps = int(csw.get("total_software_checked", 0))
        checked_cves = int(csw.get("total_cves_checked", 0))
        age = _age_seconds(ts, now)
        if high > 0:
            st, label = "alert", f"{high} HIGH match"
            notes.insert(0, {
                "level": "alert",
                "title": f"{high} version-verified software CVE match(es)",
                "text": f"{total} total matches across {checked_apps} running apps ({high} high confidence, {med} candidate).",
                "href": "../cve_software_match_page/",
                "cta": "Review CVEs",
            })
        elif med > 0:
            st, label = "warning", f"{med} candidate"
        else:
            st = _freshness_status(age, 4 * 3600)
            label = "Running OK" if st == "ok" else "Stale"
        _add(
            mod_id="cve_software_match",
            title="CVE ↔ Software Match",
            category="cve",
            schedule="Every 2h",
            status=st,
            status_label=label,
            headline=f"{total} match(es) (HIGH {high} · MED {med})",
            note=f"Checked {checked_apps} apps against {checked_cves} CVEs in SQLite.",
            last_updated=ts,
            source_file="data/cve_software_match.json",
            href="../cve_software_match_page/",
        )
    else:
        _add(
            mod_id="cve_software_match",
            title="CVE ↔ Software Match",
            category="cve",
            schedule="Every 2h",
            status="waiting",
            status_label="Waiting",
            headline="No match report yet",
            note="Run python -m match_cve_with_software --once.",
            last_updated=None,
            source_file="data/cve_software_match.json",
            href="../cve_software_match_page/",
        )

    # 10. CVE <-> Service Match
    csvc = _read_json_safe(base / "cve_service_match.json")
    if csvc is not None:
        ts = csvc.get("generated_at") or _file_mtime_iso(base / "cve_service_match.json")
        total = int(csvc.get("total_matches", 0))
        high = int(csvc.get("high_confidence_matches", 0))
        med = int(csvc.get("medium_confidence_matches", 0))
        checked_svcs = int(csvc.get("total_services_checked", 0))
        checked_cves = int(csvc.get("total_cves_checked", 0))
        age = _age_seconds(ts, now)
        if high > 0:
            st, label = "alert", f"{high} HIGH match"
            notes.insert(0, {
                "level": "alert",
                "title": f"{high} version-verified software CVE match(es)",
                "text": f"{total} total matches across {checked_apps} running apps ({high} high confidence, {med} candidate).",
                "href": "../cve_software_match_page/",
                "cta": "Review CVEs",
            })
        elif med > 0:
            st, label = "warning", f"{med} candidate"
        else:
            st = _freshness_status(age, 4 * 3600)
            label = "Running OK" if st == "ok" else "Stale"
        _add(
            mod_id="cve_service_match",
            title="CVE ↔ Service Match",
            category="cve",
            schedule="Every 2h",
            status=st,
            status_label=label,
            headline=f"{total} match(es) (HIGH {high} · MED {med})",
            note=f"Checked {checked_svcs} services against {checked_cves} CVEs with vendor-conflict guards.",
            last_updated=ts,
            source_file="data/cve_service_match.json",
            href="../cve_service_match_page/",
        )
    else:
        _add(
            mod_id="cve_service_match",
            title="CVE ↔ Service Match",
            category="cve",
            schedule="Every 2h",
            status="waiting",
            status_label="Waiting",
            headline="No match report yet",
            note="Run python -m match_cve_with_services --once.",
            last_updated=None,
            source_file="data/cve_service_match.json",
            href="../cve_service_match_page/",
        )

    # 11. Local SQLite CVE Intel DB & Services & Live Logs (extra health context cards)
    intel = _read_intel_stats(Path(db_path))
    if intel["exists"] and intel["total_cves"] > 0:
        age = _age_seconds(intel["last_sync"], now)
        if intel["feed_errors"] > 0:
            st, label = "warning", f"{intel['feed_errors']} feed error"
            note = "One or more feeds returned an error on the latest sync; existing CVEs remain intact."
        else:
            st = _freshness_status(age, 36 * 3600)
            label = "Running OK" if st == "ok" else "Stale"
            note = f"{intel['critical']} critical (2y tier) · {intel['standard']} standard (6m tier) from CISA KEV, EPSS & NVD."
        _add(
            mod_id="intel_db",
            title="CVE Threat Intel DB",
            category="cve",
            schedule="Daily 03:00",
            status=st,
            status_label=label,
            headline=f"{intel['total_cves']} CVEs stored",
            note=note,
            last_updated=intel["last_sync"],
            source_file="data/hostguard.db",
            href="../cve_service_match_page/",
            page_label="View CVE matches",
        )
    else:
        _add(
            mod_id="intel_db",
            title="CVE Threat Intel DB",
            category="cve",
            schedule="Daily 03:00",
            status="waiting",
            status_label="Waiting",
            headline="DB not synced",
            note="Run python -m intel to pull CISA KEV, FIRST EPSS, and NIST NVD feeds.",
            last_updated=None,
            source_file="data/hostguard.db",
            href=None,
        )

    # Installed Services summary card
    svcs = _read_json_safe(base / "services.json")
    if svcs is not None:
        ts = svcs.get("generated_at") or _file_mtime_iso(base / "services.json")
        total_s = int(svcs.get("total_services", 0))
        running_s = int(svcs.get("running_services", 0))
        age = _age_seconds(ts, now)
        st = _freshness_status(age, 75 * 60)
        _add(
            mod_id="services",
            title="Installed Services",
            category="inventory",
            schedule="Every 30m",
            status=st,
            status_label="Running OK" if st == "ok" else "Stale",
            headline=f"{running_s} running / {total_s} total",
            note="Enriched with binary/package versions; feeds CVE-to-Service matching.",
            last_updated=ts,
            source_file="data/services.json",
            href="../cve_service_match_page/",
            page_label="View service CVEs",
        )

    # Live Log Watcher summary card
    log_stats = _read_logs_jsonl_stats(base / "logs.jsonl")
    if log_stats["exists"]:
        _add(
            mod_id="log_watchers",
            title="Live Log Monitor",
            category="security",
            schedule="Every 2s",
            status="warning" if log_stats["lines"] > 0 else "ok",
            status_label=f"{log_stats['lines']} kept" if log_stats["lines"] > 0 else "Running OK",
            headline=f"{log_stats['batches']} batch(es) · {round(log_stats['size_bytes'] / 1024, 1)} KB",
            note="Filtered suspicious logs (>=90% benign drop floor, 100 MB FIFO cap).",
            last_updated=log_stats["last_ts"],
            source_file="data/logs.jsonl",
            href="../gathering_information_page/",
            page_label="Inspect in Gatherer",
        )
    else:
        _add(
            mod_id="log_watchers",
            title="Live Log Monitor",
            category="security",
            schedule="Every 2s",
            status="waiting",
            status_label="Listening",
            headline="0 suspicious batches",
            note="No suspicious logs recorded yet (on Windows, IIS logs wait until C:\\inetpub\\logs\\LogFiles exists, or use --demo).",
            last_updated=None,
            source_file="data/logs.jsonl",
            href="../gathering_information_page/",
            page_label="Inspect in Gatherer",
        )

    # Roll-up summary counts
    counts = {"ok": 0, "warning": 0, "alert": 0, "stale": 0, "waiting": 0}
    for mod in modules:
        counts[mod["status"]] = counts.get(mod["status"], 0) + 1

    if not notes:
        notes.append({
            "level": "ok",
            "title": "Everything looks calm",
            "text": "No critical anomalies or pending AI alerts detected in the latest telemetry snapshots.",
        })

    # Compact live telemetry widget data & sidebar badges
    nav_badges: dict[str, dict[str, Any]] = {}
    if fw is not None:
        fw_disabled = fw.get("disabled_profiles") or []
        if not bool(fw.get("any_enabled", False)):
            nav_badges["firewall_page"] = {"level": "alert", "count": max(1, len(fw_disabled))}
        elif fw_disabled:
            nav_badges["firewall_page"] = {"level": "warning", "count": len(fw_disabled)}
    if sr is not None and (sr.get("anomalies") or []):
        nav_badges["system_resources_page"] = {"level": "warning", "count": len(sr.get("anomalies") or [])}
    if csw is not None:
        csw_hi = int(csw.get("high_confidence_matches", 0))
        csw_med = int(csw.get("medium_confidence_matches", 0))
        if csw_hi > 0:
            nav_badges["cve_software_match_page"] = {"level": "alert", "count": csw_hi}
        elif csw_med > 0:
            nav_badges["cve_software_match_page"] = {"level": "warning", "count": csw_med}
    if csvc is not None:
        csvc_hi = int(csvc.get("high_confidence_matches", 0))
        csvc_med = int(csvc.get("medium_confidence_matches", 0))
        if csvc_hi > 0:
            nav_badges["cve_service_match_page"] = {"level": "alert", "count": csvc_hi}
        elif csvc_med > 0:
            nav_badges["cve_service_match_page"] = {"level": "warning", "count": csvc_med}
    if ai_rep is not None and overall_risk in ("CRITICAL", "HIGH"):
        nav_badges["ai_security_report_result_page"] = {"level": "alert", "count": len(ai_rep.get("findings") or [])}
    if ai_trace_errors > 0:
        nav_badges["ai_telemetry_page"] = {"level": "warning", "count": ai_trace_errors}

    sr_disks = []
    if sr is not None:
        for d in (sr.get("disks") or []):
            sr_disks.append({
                "mount": d.get("mount", ""),
                "percent_used": float(d.get("percent_used") or 0),
                "free_gb": float(d.get("free_gb") or 0),
                "total_gb": float(d.get("total_gb") or 0),
            })
        sr_disks.sort(key=lambda x: x["percent_used"], reverse=True)

    op_ports = (op.get("open_ports") or []) if op is not None else []
    op_tcp = sum(1 for p in op_ports if p.get("protocol") == "tcp")
    op_udp = sum(1 for p in op_ports if p.get("protocol") == "udp")
    op_ext = sum(1 for p in op_ports if str(p.get("address") or "").lower() not in ("127.0.0.1", "::1", "localhost"))

    telemetry = {
        "cpu_percent": float(sr.get("cpu_percent") or 0) if sr is not None else None,
        "memory_percent": float(sr.get("memory_percent") or 0) if sr is not None else None,
        "uptime_seconds": int(sr.get("uptime_seconds") or 0) if sr is not None else None,
        "top_disk": sr_disks[0] if sr_disks else None,
        "ports": {
            "total": len(op_ports),
            "tcp": op_tcp,
            "udp": op_udp,
            "external": op_ext,
            "local": max(0, len(op_ports) - op_ext),
        },
        "ai": {
            "model": ai_rep.get("model") if ai_rep is not None else None,
            "provider": ai_rep.get("provider") if ai_rep is not None else None,
            "risk": overall_risk,
            "findings": len(ai_rep.get("findings") or []) if ai_rep is not None else 0,
            "summary": _truncate_clean(str(ai_rep.get("executive_summary") or ""), 210) if ai_rep is not None else "",
            "dry_run": bool((ai_rep.get("email_delivery") or {}).get("dry_run")) if ai_rep is not None else False,
            "email_sent": bool((ai_rep.get("email_delivery") or {}).get("sent")) if ai_rep is not None else False,
        },
    }

    return {
        "generated_at": now.isoformat(),
        "os": detected_os,
        "overall_risk": overall_risk,
        "total_modules": len(modules),
        "counts": counts,
        "intel_total_cves": intel["total_cves"],
        "notes": notes,
        "modules": modules,
        "nav_badges": nav_badges,
        "telemetry": telemetry,
    }
