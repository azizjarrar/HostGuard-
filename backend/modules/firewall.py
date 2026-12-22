"""API handler for Firewall profiles & inbound rules detail page.

Includes a read-only in-memory join against data/open_ports.json so each rule
shows whether a non-loopback listening port currently matches it, while keeping
firewall/ and open_ports/ 100% isolated.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from backend.modules.common import DEFAULT_DATA_DIR, build_snapshot_payload, read_json_file

SLUG = "firewall_page"
_LOCAL_ADDRS = {"127.0.0.1", "::1", "localhost"}


def _parse_port_spec(spec: str) -> tuple[list[int], list[tuple[int, int]]]:
    exact: list[int] = []
    ranges: list[tuple[int, int]] = []
    for token in str(spec or "").replace(" ", "").split(","):
        if not token:
            continue
        if token.isdigit():
            exact.append(int(token))
        elif "-" in token:
            parts = token.split("-", 1)
            if parts[0].isdigit() and parts[1].isdigit():
                lo, hi = int(parts[0]), int(parts[1])
                if lo <= hi:
                    ranges.append((lo, hi))
    return exact, ranges


def _exe_basename(raw_path: str) -> str:
    text = str(raw_path or "").strip().lower().replace("\\", "/")
    if not text:
        return ""
    name = text.rsplit("/", 1)[-1]
    return name[:-4] if name.endswith(".exe") else name


def _attach_listening_ports(data_dir: Path, fw_data: dict[str, Any] | None) -> dict[str, Any]:
    ports_path = data_dir / "open_ports.json"
    exists = ports_path.is_file()
    ports_raw, error = read_json_file(ports_path)
    ports_list = ports_raw.get("open_ports") if isinstance(ports_raw, dict) else []
    if not isinstance(ports_list, list):
        ports_list = []

    # Active non-loopback listening endpoints
    listeners: list[tuple[str, int, str]] = []
    seen_ep: set[tuple[str, int, str]] = set()
    for entry in ports_list:
        if not isinstance(entry, dict):
            continue
        addr = str(entry.get("address") or "").strip().lower()
        if addr in _LOCAL_ADDRS or addr.startswith("127."):
            continue
        proto = str(entry.get("protocol") or "").strip().lower()
        port = entry.get("port")
        if not proto or not isinstance(port, int):
            continue
        pname = _exe_basename(str(entry.get("process_name") or ""))
        key = (proto, port, pname)
        if key not in seen_ep:
            seen_ep.add(key)
            listeners.append(key)

    rules = fw_data.get("inbound_rules") if isinstance(fw_data, dict) else None
    listening_rules = 0
    if isinstance(rules, list):
        for r in rules:
            if not isinstance(r, dict):
                continue
            r_proto = str(r.get("protocol") or "any").strip().lower()
            r_port_spec = str(r.get("local_port") or "any").strip().lower()
            r_prog = _exe_basename(str(r.get("program") or ""))
            matched_labels: list[str] = []

            if r_port_spec not in ("", "any", "*"):
                exact, ranges = _parse_port_spec(r_port_spec)
                exact_set = set(exact)
                for l_proto, l_port, l_proc in listeners:
                    if r_proto not in ("any", l_proto):
                        continue
                    if r_prog and l_proc and r_prog != l_proc:
                        continue
                    if l_port in exact_set or any(lo <= l_port <= hi for lo, hi in ranges):
                        label = f"{l_proto.upper()} {l_port}"
                        if label not in matched_labels:
                            matched_labels.append(label)
            elif r_prog:
                # App-wide rule (LocalPort=Any): only flag if that exact executable is actively listening
                for l_proto, l_port, l_proc in listeners:
                    if r_proto not in ("any", l_proto):
                        continue
                    if l_proc == r_prog:
                        label = f"{l_proto.upper()} {l_port}"
                        if label not in matched_labels:
                            matched_labels.append(label)

            matched_labels.sort()
            r["matching_ports"] = matched_labels[:12]
            r["is_listening_now"] = bool(matched_labels)
            if matched_labels:
                listening_rules += 1

    return {
        "open_ports_meta": {
            "source_file": "data/open_ports.json",
            "exists": exists,
            "error": error,
            "active_non_local_endpoints": len(listeners),
            "listening_rules_count": listening_rules,
        }
    }


def load_payload(data_dir: Path | str = DEFAULT_DATA_DIR) -> dict[str, Any]:
    base = Path(data_dir)
    payload = build_snapshot_payload(
        slug=SLUG,
        filename="firewall.json",
        title="Firewall Profiles & Rules",
        subtitle="Cross-platform OS firewall status (Windows Firewall, ufw, iptables, nftables) and active inbound rules.",
        schedule="Every 30 minutes",
        data_dir=base,
    )
    payload["extras"] = _attach_listening_ports(base, payload.get("data"))
    return payload
