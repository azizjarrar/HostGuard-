"""Lightweight offline MAC OUI / adapter vendor & IP scope helpers (stdlib only)."""

from __future__ import annotations

import ipaddress

# Common real-world & virtual adapter OUIs (first 3 bytes, uppercase colon-separated)
_OUI_VENDORS: dict[str, str] = {
    "08:00:27": "VirtualBox",
    "0A:00:27": "VirtualBox",
    "00:05:69": "VMware",
    "00:0C:29": "VMware",
    "00:1C:14": "VMware",
    "00:50:56": "VMware",
    "00:15:5D": "Hyper-V",
    "52:54:00": "QEMU / KVM",
    "B8:27:EB": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi",
    "D8:3A:DD": "Raspberry Pi",
    "28:CF:E9": "Apple",
    "3C:22:FB": "Apple",
    "A4:83:E7": "Apple",
    "F0:18:98": "Apple",
    "BC:92:6B": "Apple",
    "00:1B:63": "Apple",
    "18:65:90": "Apple",
    "88:66:5A": "Apple",
    "00:1E:67": "Intel",
    "3C:97:0E": "Intel",
    "4C:34:88": "Intel",
    "A0:36:9F": "Intel",
    "F8:63:3F": "Intel",
    "D8:9E:F3": "Dell",
    "F4:8E:38": "Dell",
    "00:E0:4C": "Realtek",
    "54:BF:64": "Dell",
    "C8:D3:FF": "HP",
    "3C:D9:2B": "HP",
    "04:D4:C4": "ASUS",
    "2C:FD:A1": "ASUS",
    "50:C7:BF": "TP-Link",
    "E8:DE:27": "TP-Link",
    "C0:25:E9": "TP-Link",
    "70:4F:57": "TP-Link",
    "24:5E:BE": "QNAP",
    "00:11:32": "Synology",
    "00:1A:11": "Google",
    "F4:F5:D8": "Google",
    "FC:EC:DA": "Ubiquiti",
    "78:8A:20": "Ubiquiti",
    "18:E8:29": "Ubiquiti",
    "CC:2D:E0": "MikroTik",
    "4C:5E:0C": "MikroTik",
    "D4:CA:6D": "MikroTik",
    "00:17:88": "Philips Hue",
    "9C:8E:99": "HP",
    "B4:2E:99": "Gigabyte",
    "00:D8:61": "MSI",
}


def normalize_mac(raw: str | None) -> str:
    """Normalize MAC strings (AA-BB-CC-DD-EE-FF -> AA:BB:CC:DD:EE:FF)."""
    text = str(raw or "").strip().upper().replace("-", ":")
    if not text or text in ("00:00:00:00:00:00", "INCOMPLETE"):
        return ""
    return text


def guess_vendor_from_mac(mac: str) -> str:
    """Best-effort offline vendor label from a MAC address (zero network calls)."""
    norm = normalize_mac(mac)
    if not norm:
        return "Unknown"
    if norm == "FF:FF:FF:FF:FF:FF":
        return "Broadcast"
    if norm.startswith("01:00:5E") or norm.startswith("33:33:"):
        return "Multicast"
    prefix = ":".join(norm.split(":")[:3])
    if prefix in _OUI_VENDORS:
        return _OUI_VENDORS[prefix]
    # Check locally-administered unicast bit (randomized mobile/VM MAC)
    try:
        first_octet = int(norm.split(":")[0], 16)
        if first_octet & 0x02 and not (first_octet & 0x01):
            return "Randomized / Virtual MAC"
    except ValueError:
        pass
    return "Unknown"


def classify_interface_scope(alias: str, description: str, ipv4_list: list[str]) -> str:
    """Classify a local interface as loopback, virtual, hotspot, lan, or link_local."""
    blob = f"{alias} {description}".lower()
    if "loopback" in blob or alias.lower() == "lo":
        return "loopback"
    if any(k in blob for k in ("virtualbox", "vmware", "hyper-v", "vethernet", "docker", "wsl", "virbr", "veth", "tun", "tap", "tailscale", "zerotier", "wireguard")):
        return "virtual"
    if any(ip.startswith("172.20.10.") for ip in ipv4_list):
        return "hotspot"
    if any(ip.startswith("169.254.") for ip in ipv4_list) and not any(
        not ip.startswith("169.254.") for ip in ipv4_list
    ):
        return "link_local"
    return "lan"


def classify_device_role(ip_str: str, gateway_set: set[str], mac: str) -> str:
    """Return 'gateway' | 'broadcast' | 'multicast' | 'peer'."""
    if ip_str in gateway_set:
        return "gateway"
    norm_mac = normalize_mac(mac)
    if norm_mac == "FF:FF:FF:FF:FF:FF":
        return "broadcast"
    try:
        addr = ipaddress.ip_address(ip_str.split("%")[0])
        if addr.is_multicast:
            return "multicast"
        if isinstance(addr, ipaddress.IPv4Address) and ip_str.endswith(".255"):
            return "broadcast"
    except ValueError:
        pass
    return "peer"


def find_matching_subnet(ip_str: str, subnets: list[str]) -> str:
    """Return the most specific local CIDR containing ip_str, or ''."""
    try:
        addr = ipaddress.ip_address(ip_str.split("%")[0])
    except ValueError:
        return ""
    best = ""
    best_prefix = -1
    for cidr in subnets:
        try:
            net = ipaddress.ip_network(cidr, strict=False)
            if net.version == addr.version and addr in net and net.prefixlen > best_prefix:
                best = str(net)
                best_prefix = net.prefixlen
        except ValueError:
            continue
    return best
