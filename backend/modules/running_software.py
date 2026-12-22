"""API handler for Running Software Inventory (with read-only in-memory open-ports matching)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from backend.modules.common import DEFAULT_DATA_DIR, build_snapshot_payload, file_mtime_iso, read_json_file

SLUG = "running_software_page"


def _normalize_proc_name(raw: object) -> str:
    text = str(raw or "").strip().lower()
    if text.endswith(".exe"):
        text = text[:-4]
    return text


def _is_external_bind(address: object) -> bool:
    addr = str(address or "").strip().lower()
    if not addr:
        return False
    return addr not in ("127.0.0.1", "::1", "localhost")


def _attach_open_ports(data_dir: Path, software_data: dict[str, Any] | None) -> dict[str, Any]:
    """Correlate running_software.json apps with open_ports.json purely in memory.

    Pass 1 matches by exact PID. Pass 2 falls back to normalized executable name ONLY
    for unclaimed ports so there are zero duplicates. Fails soft if open_ports.json is missing.
    """
    ports_path = data_dir / "open_ports.json"
    exists = ports_path.is_file()
    ports_data, error = read_json_file(ports_path)
    ports_list = ports_data.get("open_ports") if isinstance(ports_data, dict) else []
    if not isinstance(ports_list, list):
        ports_list = []

    ports_by_pid: dict[int, list[dict[str, Any]]] = {}
    ports_by_name: dict[str, list[dict[str, Any]]] = {}
    for entry in ports_list:
        if not isinstance(entry, dict):
            continue
        pid = entry.get("pid")
        if isinstance(pid, int):
            ports_by_pid.setdefault(pid, []).append(entry)
        pname = _normalize_proc_name(entry.get("process_name"))
        if pname:
            ports_by_name.setdefault(pname, []).append(entry)

    apps = software_data.get("software") if isinstance(software_data, dict) else None
    apps_with_ports = 0
    matched_port_entries = 0

    if isinstance(apps, list):
        claimed_keys: set[tuple[str, int, str]] = set()
        per_app_matches: list[list[dict[str, Any]]] = []

        # Pass 1: exact PID match
        for app in apps:
            if not isinstance(app, dict):
                per_app_matches.append([])
                continue
            seen: set[tuple[str, int, str]] = set()
            matched: list[dict[str, Any]] = []
            raw_pids = app.get("pids")
            if isinstance(raw_pids, list):
                for pid in raw_pids:
                    if not isinstance(pid, int):
                        continue
                    for entry in ports_by_pid.get(pid, ()):
                        proto = str(entry.get("protocol") or "").lower()
                        port_num = int(entry.get("port") or 0)
                        addr = str(entry.get("address") or "")
                        key = (proto, port_num, addr)
                        if key in seen:
                            continue
                        seen.add(key)
                        claimed_keys.add(key)
                        matched.append({
                            "protocol": proto,
                            "port": port_num,
                            "address": addr,
                            "external": _is_external_bind(addr),
                            "pid": pid,
                            "match_type": "pid",
                        })
            per_app_matches.append(matched)

        # Pass 2: executable-name fallback for unclaimed ports only
        for app, matched in zip(apps, per_app_matches):
            if not isinstance(app, dict):
                continue
            if not matched:
                seen: set[tuple[str, int, str]] = set()
                candidates = {
                    _normalize_proc_name(app.get("executable")),
                    _normalize_proc_name(app.get("name")),
                }
                candidates.discard("")
                for cname in candidates:
                    for entry in ports_by_name.get(cname, ()):
                        proto = str(entry.get("protocol") or "").lower()
                        port_num = int(entry.get("port") or 0)
                        addr = str(entry.get("address") or "")
                        key = (proto, port_num, addr)
                        if key in seen or key in claimed_keys:
                            continue
                        seen.add(key)
                        matched.append({
                            "protocol": proto,
                            "port": port_num,
                            "address": addr,
                            "external": _is_external_bind(addr),
                            "pid": entry.get("pid"),
                            "match_type": "name",
                        })

            matched.sort(key=lambda item: (not item["external"], item["port"], item["protocol"]))
            app["open_ports"] = matched
            if matched:
                apps_with_ports += 1
                matched_port_entries += len(matched)

    return {
        "open_ports_meta": {
            "source_file": "data/open_ports.json",
            "exists": exists,
            "modified_at": file_mtime_iso(ports_path) if exists else None,
            "generated_at": (ports_data.get("generated_at") if isinstance(ports_data, dict) else None),
            "error": error,
            "total_open_ports": len(ports_list),
            "apps_with_ports": apps_with_ports,
            "matched_port_entries": matched_port_entries,
        }
    }


def _attach_cve_matches(data_dir: Path, software_data: dict[str, Any] | None) -> dict[str, Any]:
    """Attach read-only CVE / CISA KEV counts from data/cve_software_match.json purely in memory."""
    cve_path = data_dir / "cve_software_match.json"
    exists = cve_path.is_file()
    cve_data, error = read_json_file(cve_path)
    matches = cve_data.get("matches") if isinstance(cve_data, dict) else []
    if not isinstance(matches, list):
        matches = []

    by_exe: dict[str, dict[str, int]] = {}
    by_name: dict[str, dict[str, int]] = {}
    for m in matches:
        if not isinstance(m, dict):
            continue
        is_kev = 1 if m.get("in_cisa_kev") else 0
        exe_k = _normalize_proc_name(m.get("software_executable"))
        name_k = str(m.get("software_name") or "").strip().lower()
        if exe_k:
            bucket = by_exe.setdefault(exe_k, {"cve_count": 0, "kev_count": 0})
            bucket["cve_count"] += 1
            bucket["kev_count"] += is_kev
        elif name_k:
            bucket = by_name.setdefault(name_k, {"cve_count": 0, "kev_count": 0})
            bucket["cve_count"] += 1
            bucket["kev_count"] += is_kev

    apps = software_data.get("software") if isinstance(software_data, dict) else None
    apps_with_cves = 0
    if isinstance(apps, list):
        for app in apps:
            if not isinstance(app, dict):
                continue
            exe_k = _normalize_proc_name(app.get("executable"))
            name_k = str(app.get("name") or "").strip().lower()
            stats = by_exe.get(exe_k) or by_name.get(name_k) or {"cve_count": 0, "kev_count": 0}
            app["cve_count"] = stats["cve_count"]
            app["kev_count"] = stats["kev_count"]
            if stats["cve_count"] > 0:
                apps_with_cves += 1

    return {
        "cve_meta": {
            "source_file": "data/cve_software_match.json",
            "exists": exists,
            "error": error,
            "total_matches": len(matches),
            "apps_with_cves": apps_with_cves,
        }
    }


def load_payload(data_dir: Path | str = DEFAULT_DATA_DIR) -> dict[str, Any]:
    base = Path(data_dir)
    payload = build_snapshot_payload(
        slug=SLUG,
        filename="running_software.json",
        title="Running Software Inventory",
        subtitle="Deduplicated active applications with versions, vendors, paths, PIDs, and matched listening ports.",
        schedule="Every 30 minutes",
        data_dir=base,
    )
    extras = _attach_open_ports(base, payload.get("data"))
    extras.update(_attach_cve_matches(base, payload.get("data")))
    payload["extras"] = extras
    return payload
