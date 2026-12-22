"""Zero-dependency passive-friendly quick TCP probe for a single LAN peer."""

from __future__ import annotations

import concurrent.futures
import ipaddress
import re
import socket
import time
from typing import Any

COMMON_LAN_PORTS: list[tuple[int, str]] = [
    (21, "FTP"),
    (22, "SSH"),
    (23, "Telnet"),
    (53, "DNS"),
    (80, "HTTP"),
    (139, "NetBIOS"),
    (443, "HTTPS"),
    (445, "SMB"),
    (554, "RTSP / Camera"),
    (631, "IPP / Printer"),
    (3306, "MySQL"),
    (3389, "RDP"),
    (5353, "mDNS"),
    (8008, "Chromecast"),
    (8009, "Google Cast"),
    (8080, "HTTP-Alt"),
    (8443, "HTTPS-Alt"),
    (9100, "Raw Printer"),
]

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def _grab_banner(sock: socket.socket, ip_str: str, port: int) -> str:
    try:
        sock.settimeout(0.8)
        if port in (80, 8080, 8008):
            host_hdr = f"[{ip_str}]" if ":" in ip_str else ip_str
            sock.sendall(
                f"GET / HTTP/1.0\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n".encode("ascii", errors="ignore")
            )
            data = sock.recv(2048).decode("utf-8", errors="replace")
            m = _TITLE_RE.search(data)
            if m:
                title = " ".join(m.group(1).split())[:80]
                return f"Title: {title}"
            for line in data.splitlines():
                if line.lower().startswith("server:"):
                    return line.strip()[:80]
            return ""
        if port in (21, 22):
            data = sock.recv(256).decode("utf-8", errors="replace").strip()
            return data.splitlines()[0][:80] if data else ""
    except OSError:
        return ""
    return ""


def _probe_single_port(ip_str: str, port: int, service: str, timeout: float) -> dict[str, Any] | None:
    addr = ipaddress.ip_address(ip_str)
    family = socket.AF_INET6 if addr.version == 6 else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        err = sock.connect_ex((ip_str, port))
        if err != 0:
            return None
        banner = _grab_banner(sock, ip_str, port)
        return {
            "port": port,
            "protocol": "tcp",
            "service": service,
            "banner": banner,
        }
    except OSError:
        return None
    finally:
        sock.close()


def _guess_device_type(open_ports: list[dict[str, Any]]) -> str:
    pnums = {int(p["port"]) for p in open_ports}
    if 8008 in pnums or 8009 in pnums:
        return "Smart TV / Chromecast"
    if 554 in pnums:
        return "IP Camera / Media Stream (RTSP)"
    if 631 in pnums or 9100 in pnums:
        return "Network Printer"
    if 53 in pnums and (80 in pnums or 443 in pnums):
        return "Router / DNS Gateway"
    if 3389 in pnums or (445 in pnums and 139 in pnums):
        return "Windows Host (SMB / RDP)"
    if 22 in pnums and (80 in pnums or 443 in pnums):
        return "Linux Server / Appliance (SSH + Web)"
    if 22 in pnums:
        return "Linux / SSH Device"
    if 80 in pnums or 443 in pnums or 8080 in pnums or 8443 in pnums:
        return "Web-Managed Device / Router"
    if open_ports:
        return "Networked Device"
    return "No common TCP ports open (filtered or asleep)"


def run_quick_probe(ip_str: str, timeout: float = 0.6) -> dict[str, Any]:
    """Run a fast, zero-dependency TCP connect probe on 18 common LAN ports."""
    t0 = time.perf_counter()
    open_ports: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        futures = [
            pool.submit(_probe_single_port, ip_str, port, svc, timeout)
            for port, svc in COMMON_LAN_PORTS
        ]
        for fut in concurrent.futures.as_completed(futures):
            hit = fut.result()
            if hit is not None:
                open_ports.append(hit)

    open_ports.sort(key=lambda item: int(item["port"]))
    return {
        "ip": ip_str,
        "mode": "quick",
        "ports_checked": len(COMMON_LAN_PORTS),
        "open_ports": open_ports,
        "device_type_hint": _guess_device_type(open_ports),
        "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
    }
