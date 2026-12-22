"""Data models for HostGuard standalone cross-platform firewall monitor."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class FirewallProfile:
    """Represents a firewall profile (Windows Domain/Private/Public or Linux ufw/nft/iptables)."""

    name: str
    enabled: bool
    default_inbound: str      # e.g. "block", "drop", "allow", "accept", "unknown"
    default_outbound: str     # e.g. "allow", "accept", "block", "drop", "unknown"


@dataclass(frozen=True)
class FirewallRule:
    """Represents one enabled inbound firewall rule."""

    name: str
    action: str               # "allow" | "block" | "drop" | "reject" | "other"
    direction: str            # "inbound" | "outbound"
    protocol: str             # "tcp" | "udp" | "icmp" | "any" | ...
    local_port: str           # e.g. "443", "5040", "any", "135-139"
    remote_address: str       # e.g. "any", "192.168.1.0/24", "localsubnet"
    program: str              # executable path if restricted to a binary, else ""
    profile: str              # e.g. "Public", "Private, Domain", "any"
    enabled: bool = True


@dataclass(frozen=True)
class FirewallSnapshot:
    """Combined cross-platform firewall state snapshot."""

    os: str
    backend: str              # e.g. "windows_firewall", "ufw", "nftables", "iptables", "none"
    any_enabled: bool
    profiles: list[FirewallProfile] = field(default_factory=list)
    inbound_rules: list[FirewallRule] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
