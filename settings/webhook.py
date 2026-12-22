"""Stdlib HTTP JSON webhook dispatcher and documented payload format examples."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from settings.store import DEFAULT_SETTINGS_PATH, load_settings, validate_webhook_url

WEBHOOK_USER_AGENT = "HostGuard-Webhook/0.1"
_RISK_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

WEBHOOK_PAYLOAD_EXAMPLES: dict[str, dict[str, Any]] = {
    "ai_security_report": {
        "schema": "hostguard.webhook/v1",
        "event": "ai_security_report",
        "sent_at": "2026-12-20T18:25:00+00:00",
        "data": {
            "trace_id": "aee49b336227...",
            "report_mode": "full_snapshot",
            "provider": "azure",
            "model": "gpt-6-luna",
            "overall_risk": "HIGH",
            "executive_summary": "Windows host has firewall enabled, but explicit Allow-Any rules match MySQL ports 3306/33060 and C: is 98.5% full.",
            "findings": [
                {
                    "title": "Wildcard-bound MySQL listeners have broad inbound allow rules",
                    "severity": "HIGH",
                    "category": "exposed_port",
                    "evidence": ["Port 3306 (tcp, remote_address=Any, profile=Any)"],
                    "related_cves": [],
                    "explanation": "Matched explicit enabled Allow rule 'Port 3306'.",
                    "remediation": ["Get-NetFirewallRule -DisplayName 'Port 3306' | Disable-NetFirewallRule"],
                }
            ],
            "immediate_actions": [
                "Disable or scope inbound rules 'Port 3306' and 'Port 33060'.",
                "Free disk space on C: to drop below 98%.",
            ],
        },
    },
    "log_batch": {
        "schema": "hostguard.webhook/v1",
        "event": "log_batch",
        "sent_at": "2026-12-20T18:25:00+00:00",
        "data": {
            "count": 2,
            "lines": [
                "203.0.113.45 - \"GET /../../etc/passwd HTTP/1.1\" 400 [source=nginx | kind=access]",
                "203.0.113.45 Failed password for root from 203.0.113.45 port 55102 ssh2 [source=auth | kind=syslog]",
            ],
        },
    },
    "module_snapshot": {
        "schema": "hostguard.webhook/v1",
        "event": "open_ports",
        "sent_at": "2026-12-20T18:25:00+00:00",
        "data": {
            "module": "open_ports",
            "source_file": "data/open_ports.json",
            "generated_at": "2026-12-20T18:20:00+00:00",
            "summary": {"total_open_ports": 150, "externally_bound": 68},
            "snapshot": {"os": "windows", "open_ports": ["..."]},
        },
    },
    "webhook_test": {
        "schema": "hostguard.webhook/v1",
        "event": "webhook_test",
        "sent_at": "2026-12-20T18:25:00+00:00",
        "data": {
            "message": "HostGuard webhook connectivity check succeeded.",
            "source": "settings_page",
        },
    },
}


def build_webhook_envelope(event_type: str, data: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema": "hostguard.webhook/v1",
        "event": event_type,
        "sent_at": datetime.now(timezone.utc).isoformat(),
        "data": data,
    }


def _post_json(
    url: str,
    envelope: dict[str, Any],
    *,
    secret_header_name: str = "",
    secret_header_value: str = "",
    timeout: float = 10.0,
) -> dict[str, Any]:
    headers = {
        "Content-Type": "application/json",
        "User-Agent": WEBHOOK_USER_AGENT,
        "X-HostGuard-Event": str(envelope.get("event") or "unknown"),
    }
    if secret_header_name and secret_header_value:
        headers[secret_header_name] = secret_header_value

    body = json.dumps(envelope, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", 200))
            return {
                "sent": 200 <= status < 300,
                "status_code": status,
                "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
                "url": url,
            }
    except urllib.error.HTTPError as exc:
        return {
            "sent": False,
            "status_code": int(exc.code),
            "error": f"HTTP {exc.code}: {exc.reason}",
            "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
            "url": url,
        }
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {
            "sent": False,
            "status_code": None,
            "error": str(exc)[:200],
            "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
            "url": url,
        }


def send_webhook_event(
    event_type: str,
    data: dict[str, Any],
    *,
    settings_path: Path | str = DEFAULT_SETTINGS_PATH,
    risk_level: str | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Fail-soft dispatch of a HostGuard event to the configured webhook (if enabled & eligible)."""
    cfg = load_settings(settings_path)
    if not cfg.get("webhook_enabled"):
        return {"sent": False, "skipped": True, "reason": "webhooks_disabled"}
    url = str(cfg.get("webhook_url") or "").strip()
    if not url:
        return {"sent": False, "skipped": True, "reason": "webhook_url_empty"}
    events = cfg.get("webhook_events") or {}
    if event_type in events and not events.get(event_type):
        return {"sent": False, "skipped": True, "reason": f"event_{event_type}_disabled"}
    if risk_level is not None:
        min_rank = _RISK_ORDER.get(str(cfg.get("webhook_min_risk") or "MEDIUM").upper(), 2)
        cur_rank = _RISK_ORDER.get(str(risk_level).upper(), 1)
        if cur_rank < min_rank:
            return {"sent": False, "skipped": True, "reason": f"below_min_risk_{cfg.get('webhook_min_risk')}"}

    envelope = build_webhook_envelope(event_type, data)
    return _post_json(
        url,
        envelope,
        secret_header_name=str(cfg.get("webhook_secret_header_name") or ""),
        secret_header_value=str(cfg.get("webhook_secret_header_value") or ""),
        timeout=timeout,
    )


def send_test_webhook(
    *,
    override_url: str = "",
    override_header_name: str = "",
    override_header_value: str = "",
    settings_path: Path | str = DEFAULT_SETTINGS_PATH,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Send a test JSON payload to the entered or saved webhook URL."""
    cfg = load_settings(settings_path)
    url = validate_webhook_url(override_url or cfg.get("webhook_url", ""))
    if not url:
        raise ValueError("Enter a valid Webhook URL (http:// or https://) first.")
    hname = (override_header_name or cfg.get("webhook_secret_header_name") or "X-HostGuard-Token").strip()
    hval = override_header_value if override_header_value != "" else str(cfg.get("webhook_secret_header_value") or "")
    envelope = build_webhook_envelope(
        "webhook_test",
        {
            "message": "HostGuard webhook connectivity check succeeded.",
            "source": "settings_page",
        },
    )
    return _post_json(
        url,
        envelope,
        secret_header_name=hname,
        secret_header_value=hval,
        timeout=timeout,
    )
