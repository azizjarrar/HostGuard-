"""Atomic JSON settings store for HostGuard runtime webhook configuration (data/settings.json)."""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

DEFAULT_SETTINGS_PATH = Path("data/settings.json")
_VALID_RISKS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")

WEBHOOK_EVENT_CATALOG: list[dict[str, Any]] = [
    {"key": "ai_security_report", "label": "AI Security Reports", "group": "Alerts & AI", "source": "data/ai_security_report.json", "default": True},
    {"key": "log_batch", "label": "Suspicious Log Batches", "group": "Alerts & AI", "source": "data/logs.jsonl", "default": False},
    {"key": "suspicious_processes", "label": "Suspicious Processes", "group": "Alerts & AI", "source": "data/suspicious_processes.json", "default": False},
    {"key": "ai_trace", "label": "AI Telemetry Traces (OTel)", "group": "Alerts & AI", "source": "data/ai_traces.jsonl", "default": False},
    {"key": "cve_software_match", "label": "CVE ↔ Software Matches", "group": "CVE Intelligence", "source": "data/cve_software_match.json", "default": False},
    {"key": "cve_service_match", "label": "CVE ↔ Service Matches", "group": "CVE Intelligence", "source": "data/cve_service_match.json", "default": False},
    {"key": "open_ports", "label": "Open Listening Ports", "group": "Host Inventory", "source": "data/open_ports.json", "default": False},
    {"key": "firewall", "label": "Firewall Profiles & Rules", "group": "Host Inventory", "source": "data/firewall.json", "default": False},
    {"key": "network_map", "label": "Network Topology Map", "group": "Host Inventory", "source": "data/network_map.json", "default": False},
    {"key": "system_resources", "label": "System Resources & Disk", "group": "Host Inventory", "source": "data/system_resources.json", "default": False},
    {"key": "running_software", "label": "Running Software", "group": "Host Inventory", "source": "data/running_software.json", "default": False},
    {"key": "services", "label": "Installed Services", "group": "Host Inventory", "source": "data/services.json", "default": False},
    {"key": "scheduled_tasks", "label": "Scheduled Tasks & Persistence", "group": "Host Inventory", "source": "data/scheduled_tasks.json", "default": False},
    {"key": "user_sessions", "label": "User Sessions & Hygiene", "group": "Host Inventory", "source": "data/user_sessions.json", "default": False},
]

_DEFAULT_EVENTS: dict[str, bool] = {item["key"]: bool(item["default"]) for item in WEBHOOK_EVENT_CATALOG}

DEFAULT_SETTINGS: dict[str, Any] = {
    "webhook_url": "",
    "webhook_enabled": False,
    "webhook_events": dict(_DEFAULT_EVENTS),
    "webhook_min_risk": "MEDIUM",
    "webhook_secret_header_name": "X-HostGuard-Token",
    "webhook_secret_header_value": "",
    "updated_at": None,
}


def validate_webhook_url(url: str) -> str:
    clean = str(url or "").strip()
    if not clean:
        return ""
    parsed = urlparse(clean)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("Webhook URL must start with http:// or https:// and include a valid host.")
    if len(clean) > 500:
        raise ValueError("Webhook URL is too long (max 500 characters).")
    return clean


def load_settings(settings_path: Path | str = DEFAULT_SETTINGS_PATH) -> dict[str, Any]:
    path = Path(settings_path)
    merged = {
        **DEFAULT_SETTINGS,
        "webhook_events": dict(DEFAULT_SETTINGS["webhook_events"]),
    }
    if not path.is_file():
        return merged
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return merged
    if not isinstance(raw, dict):
        return merged

    merged["webhook_url"] = str(raw.get("webhook_url") or "").strip()
    merged["webhook_enabled"] = bool(raw.get("webhook_enabled", False))
    raw_events = raw.get("webhook_events")
    if isinstance(raw_events, dict):
        merged["webhook_events"] = {
            key: bool(raw_events.get(key, default))
            for key, default in _DEFAULT_EVENTS.items()
        }
    risk = str(raw.get("webhook_min_risk") or "MEDIUM").upper()
    merged["webhook_min_risk"] = risk if risk in _VALID_RISKS else "MEDIUM"
    hname = str(raw.get("webhook_secret_header_name") or "X-HostGuard-Token").strip()
    merged["webhook_secret_header_name"] = hname if _HEADER_NAME_RE.match(hname) else "X-HostGuard-Token"
    merged["webhook_secret_header_value"] = str(raw.get("webhook_secret_header_value") or "")
    merged["updated_at"] = raw.get("updated_at")
    return merged


def save_settings(
    updates: dict[str, Any],
    settings_path: Path | str = DEFAULT_SETTINGS_PATH,
) -> dict[str, Any]:
    """Validate and atomically save webhook settings to data/settings.json."""
    current = load_settings(settings_path)

    webhook_url = validate_webhook_url(updates.get("webhook_url", current["webhook_url"]))
    enabled = bool(updates.get("webhook_enabled", current["webhook_enabled"]))
    if enabled and not webhook_url:
        raise ValueError("Provide a valid Webhook URL before enabling webhooks.")

    raw_events = updates.get("webhook_events")
    if isinstance(raw_events, dict):
        events = {
            key: bool(raw_events.get(key, current["webhook_events"].get(key, default)))
            for key, default in _DEFAULT_EVENTS.items()
        }
    else:
        events = dict(current["webhook_events"])

    min_risk = str(updates.get("webhook_min_risk", current["webhook_min_risk"])).upper()
    if min_risk not in _VALID_RISKS:
        raise ValueError("webhook_min_risk must be LOW, MEDIUM, HIGH, or CRITICAL.")

    header_name = str(
        updates.get("webhook_secret_header_name", current["webhook_secret_header_name"])
    ).strip() or "X-HostGuard-Token"
    if not _HEADER_NAME_RE.match(header_name):
        raise ValueError("Custom header name may contain only letters, digits, and hyphens.")

    clear_secret = bool(updates.get("clear_secret_header", False))
    new_secret = updates.get("webhook_secret_header_value")
    if clear_secret:
        secret_value = ""
    elif isinstance(new_secret, str) and new_secret != "":
        if len(new_secret) > 256:
            raise ValueError("Custom header value is too long (max 256 characters).")
        secret_value = new_secret
    else:
        secret_value = current["webhook_secret_header_value"]

    saved = {
        "webhook_url": webhook_url,
        "webhook_enabled": enabled,
        "webhook_events": events,
        "webhook_min_risk": min_risk,
        "webhook_secret_header_name": header_name,
        "webhook_secret_header_value": secret_value,
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }

    path = Path(settings_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(saved, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)
    return saved


def mask_settings_for_ui(settings: dict[str, Any]) -> dict[str, Any]:
    """Return UI-safe settings without ever exposing the saved secret header value."""
    return {
        "webhook_url": settings.get("webhook_url", ""),
        "webhook_enabled": bool(settings.get("webhook_enabled", False)),
        "webhook_events": dict(settings.get("webhook_events") or DEFAULT_SETTINGS["webhook_events"]),
        "webhook_min_risk": settings.get("webhook_min_risk", "MEDIUM"),
        "webhook_secret_header_name": settings.get("webhook_secret_header_name", "X-HostGuard-Token"),
        "has_secret_header": bool(settings.get("webhook_secret_header_value")),
        "updated_at": settings.get("updated_at"),
    }
