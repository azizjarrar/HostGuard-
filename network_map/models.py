"""Data models for HostGuard cross-platform network visibility & topology mapper."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class NetworkInterface:
    """Represents a local network interface, IPv4/IPv6 addresses, subnet, and gateway."""

    name: str
    alias: str
    description: str
    mac: str
    status: str               # "up" | "down" | "unknown"
    scope: str                # "lan" | "virtual" | "hotspot" | "loopback" | "link_local"
    ipv4: list[str] = field(default_factory=list)
    ipv6: list[str] = field(default_factory=list)
    subnets: list[str] = field(default_factory=list)
    gateway: str | None = None
    dns_servers: list[str] = field(default_factory=list)
    is_default_route: bool = False


@dataclass(frozen=True)
class NetworkDevice:
    """Represents a device visible in the host's ARP/neighbor cache or routing table."""

    ip: str
    ip_version: int           # 4 | 6
    mac: str
    hostname: str | None
    vendor_hint: str          # e.g. "VirtualBox", "Apple", "Intel", "Unknown"
    interface_alias: str
    subnet: str               # best-matching CIDR or ""
    role: str                 # "gateway" | "peer" | "multicast" | "broadcast"
    state: str                # "reachable" | "stale" | "delay" | "probe" | "permanent" | "incomplete" | "unknown"
    can_talk_to_host: str     # "bidirectional" | "local_subnet" | "multicast_only" | "unknown"
    is_active: bool = True


@dataclass(frozen=True)
class NetworkMapSnapshot:
    """Complete snapshot of this host's network view and visible neighbors."""

    os: str
    hostname: str
    primary_ip: str | None
    primary_interface: str | None
    default_gateway: str | None
    interfaces: list[NetworkInterface] = field(default_factory=list)
    devices: list[NetworkDevice] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
