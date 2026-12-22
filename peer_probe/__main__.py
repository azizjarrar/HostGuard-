"""CLI entry point for on-demand HostGuard LAN peer probing (`python -m peer_probe --ip ...`)."""

from __future__ import annotations

import argparse
import json

from peer_probe import is_nmap_installed, probe_peer


def main() -> None:
    parser = argparse.ArgumentParser(description="On-demand single-peer LAN probe (strictly private IPs)")
    parser.add_argument("--ip", required=True, help="Discovered private LAN peer IP to inspect")
    parser.add_argument("--mode", choices=["quick", "nmap"], default="quick", help="Probe mode (default: quick)")
    parser.add_argument("--status", action="store_true", help="Print whether nmap is installed")
    args = parser.parse_args()

    if args.status:
        print(json.dumps({"nmap_installed": is_nmap_installed()}))
        return

    res = probe_peer(args.ip, mode=args.mode)
    print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
