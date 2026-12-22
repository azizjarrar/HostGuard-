"""Single-source registry of all HostGuard AI tools, JSON schemas, descriptions, and safe execution."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ai_tools import handlers

DEFAULT_DATA_DIR = handlers.DEFAULT_DATA_DIR
_MAX_TOOL_OUTPUT_CHARS = 12_000


@dataclass(frozen=True)
class ToolSpec:
    """Metadata, JSON Schema, and read-only handler for one AI-callable HostGuard tool."""

    name: str
    description: str
    parameters: dict[str, Any]
    handler: Callable[..., dict[str, Any]]
    read_only: bool = True

    def to_openai_schema(self) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters,
            },
        }

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "parameters": self.parameters,
            "read_only": self.read_only,
        }


TOOL_SPECS: dict[str, ToolSpec] = {
    "get_open_ports": ToolSpec(
        name="get_open_ports",
        description="List currently listening TCP/UDP ports with bind address, exposure scope (local/lan/public), process name, and PID.",
        parameters={
            "type": "object",
            "properties": {
                "port": {"type": "integer", "description": "Optional exact port number to filter (e.g. 3306)."},
                "process": {"type": "string", "description": "Optional process name substring (e.g. 'mysqld')."},
                "exposure": {"type": "string", "enum": ["local", "lan", "public"], "description": "Optional scope filter."},
                "limit": {"type": "integer", "description": "Max rows to return (default 40, max 80)."},
            },
            "additionalProperties": False,
        },
        handler=handlers.get_open_ports,
    ),
    "get_firewall_rules": ToolSpec(
        name="get_firewall_rules",
        description="Inspect OS firewall profiles (enabled/default inbound) and enabled inbound rules (filter by port, name, action, or remote=Any).",
        parameters={
            "type": "object",
            "properties": {
                "port": {"type": "integer", "description": "Optional local port to match (e.g. 3306)."},
                "name": {"type": "string", "description": "Optional rule display name substring."},
                "action": {"type": "string", "enum": ["allow", "block"], "description": "Optional action filter."},
                "remote_any_only": {"type": "boolean", "description": "If true, return only rules allowing RemoteAddress=Any."},
                "limit": {"type": "integer", "description": "Max rules to return (default 30, max 60)."},
            },
            "additionalProperties": False,
        },
        handler=handlers.get_firewall_rules,
    ),
    "get_cve_matches": ToolSpec(
        name="get_cve_matches",
        description="Get matched CVEs for running software and/or installed services, including CISA KEV status, CVSS, EPSS, and version_verified flag.",
        parameters={
            "type": "object",
            "properties": {
                "scope": {"type": "string", "enum": ["both", "software", "service"], "description": "Which matcher file to inspect."},
                "query": {"type": "string", "description": "Optional substring filter (CVE ID, software/service name, product)."},
                "kev_only": {"type": "boolean", "description": "If true, return only CISA KEV entries."},
                "limit": {"type": "integer", "description": "Max matches to return (default 25, max 50)."},
            },
            "additionalProperties": False,
        },
        handler=handlers.get_cve_matches,
    ),
    "get_running_software": ToolSpec(
        name="get_running_software",
        description="List running applications with versions, vendors, PIDs, and any associated listening ports.",
        parameters={
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Optional app name, executable, or vendor filter."},
                "with_ports_only": {"type": "boolean", "description": "If true, only return apps that own listening ports."},
                "limit": {"type": "integer", "description": "Max apps to return (default 40, max 80)."},
            },
            "additionalProperties": False,
        },
        handler=handlers.get_running_software,
    ),
    "get_processes": ToolSpec(
        name="get_processes",
        description="Inspect flagged suspicious processes or search all running processes with command lines.",
        parameters={
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Optional process name or command-line substring."},
                "suspicious_only": {"type": "boolean", "description": "True for flagged threats only, false to search all processes."},
                "limit": {"type": "integer", "description": "Max processes to return (default 30, max 60)."},
            },
            "additionalProperties": False,
        },
        handler=handlers.get_processes,
    ),
    "get_system_resources": ToolSpec(
        name="get_system_resources",
        description="Get live CPU %, RAM %, uptime, mounted disk usage, resource anomalies, and top CPU/RAM processes.",
        parameters={"type": "object", "properties": {}, "additionalProperties": False},
        handler=handlers.get_system_resources,
    ),
    "get_network_map": ToolSpec(
        name="get_network_map",
        description="Show active network interfaces, primary IP, default gateway, and visible LAN peers.",
        parameters={
            "type": "object",
            "properties": {
                "role": {"type": "string", "enum": ["gateway", "peer", "self"], "description": "Optional device role filter."},
                "limit": {"type": "integer", "description": "Max devices to return (default 30, max 60)."},
            },
            "additionalProperties": False,
        },
        handler=handlers.get_network_map,
    ),
    "get_user_sessions": ToolSpec(
        name="get_user_sessions",
        description="List active logged-in user sessions, privileged local/admin accounts, and account hygiene flags.",
        parameters={
            "type": "object",
            "properties": {
                "flagged_only": {"type": "boolean", "description": "If true, only return privileged accounts with hygiene flags."},
            },
            "additionalProperties": False,
        },
        handler=handlers.get_user_sessions,
    ),
    "get_scheduled_tasks": ToolSpec(
        name="get_scheduled_tasks",
        description="Inspect scheduled tasks, cron jobs, systemd timers, and Windows Run startup persistence entries with state, trigger, and user filters.",
        parameters={
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Optional task name, schedule, or command substring."},
                "source": {"type": "string", "description": "Optional source filter (e.g. 'windows_startup_run', 'windows_task', 'cron')."},
                "state": {"type": "string", "description": "Optional state filter (e.g. 'enabled', 'ready', 'running', 'disabled')."},
                "trigger": {"type": "string", "description": "Optional trigger filter (e.g. 'boot', 'logon', 'daily', 'weekly', 'time', 'event')."},
                "user": {"type": "string", "description": "Optional run-as user substring filter."},
                "limit": {"type": "integer", "description": "Max entries to return (default 30, max 60)."},
            },
            "additionalProperties": False,
        },
        handler=handlers.get_scheduled_tasks,
    ),
    "get_recent_logs": ToolSpec(
        name="get_recent_logs",
        description="Read the most recent filtered suspicious log lines recorded in data/logs.jsonl.",
        parameters={
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Optional substring filter."},
                "limit": {"type": "integer", "description": "Max log lines to return (default 30, max 60)."},
            },
            "additionalProperties": False,
        },
        handler=handlers.get_recent_logs,
    ),
    "get_latest_ai_report": ToolSpec(
        name="get_latest_ai_report",
        description="Read the latest automated AI security triage report summary, risk level, findings, and immediate actions.",
        parameters={"type": "object", "properties": {}, "additionalProperties": False},
        handler=handlers.get_latest_ai_report,
    ),
}


def get_tool_schemas() -> list[dict[str, Any]]:
    """Return all registered tools in OpenAI-compatible function-calling schema format."""
    return [spec.to_openai_schema() for spec in TOOL_SPECS.values()]


def list_tools_public() -> list[dict[str, Any]]:
    """Return clean metadata for UI display (name, description, JSON Schema, read_only)."""
    return [spec.to_public_dict() for spec in TOOL_SPECS.values()]


def format_tools_for_prompt() -> str:
    """Render a compact, readable tool catalog suitable for any LLM system prompt."""
    lines: list[str] = []
    for spec in TOOL_SPECS.values():
        props = spec.parameters.get("properties") or {}
        if props:
            arg_desc = ", ".join(f"{k}" for k in props.keys())
            lines.append(f"- {spec.name}({arg_desc}): {spec.description}")
        else:
            lines.append(f"- {spec.name}(): {spec.description}")
    return "\n".join(lines)


def execute_tool(
    name: str,
    arguments: dict[str, Any] | None = None,
    data_dir: Path | str = DEFAULT_DATA_DIR,
) -> dict[str, Any]:
    """Safely invoke a registered read-only tool with allowlisted arguments only."""
    spec = TOOL_SPECS.get(str(name or "").strip())
    if spec is None:
        return {"ok": False, "error": f"Unknown tool '{name}'."}

    raw_args = arguments if isinstance(arguments, dict) else {}
    allowed_keys = set((spec.parameters.get("properties") or {}).keys())
    clean_args = {k: v for k, v in raw_args.items() if k in allowed_keys and v is not None}

    try:
        result = spec.handler(data_dir=Path(data_dir), **clean_args)
    except TypeError as exc:
        return {"ok": False, "error": f"Invalid arguments for '{spec.name}': {exc}"}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"Tool '{spec.name}' failed: {exc}"}

    encoded = json.dumps(result, ensure_ascii=False)
    if len(encoded) > _MAX_TOOL_OUTPUT_CHARS:
        return {
            "ok": True,
            "tool": spec.name,
            "truncated": True,
            "preview": encoded[:_MAX_TOOL_OUTPUT_CHARS] + "...(truncated)",
        }
    return {"ok": True, "tool": spec.name, "result": result}
