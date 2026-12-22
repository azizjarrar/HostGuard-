"""Registry dispatching /api/modules/<slug> to its dedicated backend module handler."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from backend.modules import (
    ai_chat,
    ai_security_report,
    ai_telemetry,
    cve_intel,
    cve_service_match,
    cve_software_match,
    firewall,
    gathering_information,
    network_map,
    open_ports,
    rag_lab,
    running_software,
    scheduled_tasks,
    settings,
    suspicious_processes,
    system_resources,
    user_sessions,
)
from backend.modules.common import DEFAULT_DATA_DIR

MODULE_HANDLERS: dict[str, Callable[[Path | str], dict[str, Any]]] = {
    ai_chat.SLUG: ai_chat.load_payload,
    ai_security_report.SLUG: ai_security_report.load_payload,
    ai_telemetry.SLUG: ai_telemetry.load_payload,
    suspicious_processes.SLUG: suspicious_processes.load_payload,
    gathering_information.SLUG: gathering_information.load_payload,
    cve_intel.SLUG: cve_intel.load_payload,
    cve_service_match.SLUG: cve_service_match.load_payload,
    cve_software_match.SLUG: cve_software_match.load_payload,
    open_ports.SLUG: open_ports.load_payload,
    network_map.SLUG: network_map.load_payload,
    firewall.SLUG: firewall.load_payload,
    rag_lab.SLUG: rag_lab.load_payload,
    running_software.SLUG: running_software.load_payload,
    system_resources.SLUG: system_resources.load_payload,
    scheduled_tasks.SLUG: scheduled_tasks.load_payload,
    settings.SLUG: settings.load_payload,
    user_sessions.SLUG: user_sessions.load_payload,
}


def load_module_page_payload(slug: str, data_dir: Path | str = DEFAULT_DATA_DIR) -> dict[str, Any] | None:
    """Dispatch an allowlisted page slug to its dedicated backend module handler."""
    handler = MODULE_HANDLERS.get(slug)
    if handler is None:
        return None
    return handler(data_dir)


__all__ = ["DEFAULT_DATA_DIR", "MODULE_HANDLERS", "load_module_page_payload"]
