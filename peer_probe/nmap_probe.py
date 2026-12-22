"""Optional on-demand nmap deep scan wrapper (never required; fails soft if absent)."""

from __future__ import annotations

import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
from typing import Any


def is_nmap_installed() -> bool:
    return shutil.which("nmap") is not None


def _install_hint() -> str:
    return "Install nmap (Windows: `winget install Insecure.Nmap`, Linux: `sudo apt install nmap`) to enable deep service version scans."


def run_nmap_probe(ip_str: str, timeout: float = 30.0) -> dict[str, Any]:
    """Run a narrow, non-intrusive `nmap -sV --top-ports 100 -oX - <ip>` scan if installed."""
    if not is_nmap_installed():
        return {
            "ip": ip_str,
            "mode": "nmap",
            "available": False,
            "installed": False,
            "error": _install_hint(),
            "open_ports": [],
            "device_type_hint": "nmap not installed",
            "duration_ms": 0.0,
        }

    t0 = time.perf_counter()
    cmd = ["nmap", "-Pn", "-sV", "--version-light", "-T4", "--top-ports", "100", "-oX", "-", ip_str]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {
            "ip": ip_str,
            "mode": "nmap",
            "available": True,
            "installed": True,
            "error": f"nmap scan timed out after {int(timeout)}s.",
            "open_ports": [],
            "device_type_hint": "Timed out",
            "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
        }
    except OSError as exc:
        return {
            "ip": ip_str,
            "mode": "nmap",
            "available": True,
            "installed": True,
            "error": f"Could not execute nmap: {exc}",
            "open_ports": [],
            "device_type_hint": "Execution error",
            "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
        }

    if proc.returncode != 0 and not proc.stdout.strip().startswith("<?xml"):
        return {
            "ip": ip_str,
            "mode": "nmap",
            "available": True,
            "installed": True,
            "error": (proc.stderr or proc.stdout or "nmap failed").strip()[:240],
            "open_ports": [],
            "device_type_hint": "Scan failed",
            "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
        }

    open_ports: list[dict[str, Any]] = []
    try:
        root = ET.fromstring(proc.stdout)
        for port_el in root.findall(".//port"):
            state_el = port_el.find("state")
            if state_el is None or state_el.attrib.get("state") != "open":
                continue
            svc_el = port_el.find("service")
            svc_name = svc_el.attrib.get("name", "") if svc_el is not None else ""
            product = svc_el.attrib.get("product", "") if svc_el is not None else ""
            version = svc_el.attrib.get("version", "") if svc_el is not None else ""
            banner = " ".join(part for part in (product, version) if part).strip()
            open_ports.append(
                {
                    "port": int(port_el.attrib.get("portid", "0")),
                    "protocol": port_el.attrib.get("protocol", "tcp"),
                    "service": svc_name or "unknown",
                    "banner": banner,
                }
            )
    except (ET.ParseError, ValueError) as exc:
        return {
            "ip": ip_str,
            "mode": "nmap",
            "available": True,
            "installed": True,
            "error": f"Could not parse nmap XML output: {exc}",
            "open_ports": [],
            "device_type_hint": "Parse error",
            "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
        }

    open_ports.sort(key=lambda item: int(item["port"]))
    return {
        "ip": ip_str,
        "mode": "nmap",
        "available": True,
        "installed": True,
        "ports_checked": 100,
        "open_ports": open_ports,
        "device_type_hint": f"nmap found {len(open_ports)} open port(s)" if open_ports else "No open ports in top 100",
        "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
    }
