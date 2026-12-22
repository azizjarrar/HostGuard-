"""Unit tests for peer_probe.guard target allowlist checks."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from peer_probe.guard import validate_peer_target


class TestPeerProbeGuard(unittest.TestCase):
    def _write_map(self, tmp: str) -> Path:
        p = Path(tmp) / "network_map.json"
        p.write_text(
            json.dumps(
                {
                    "interfaces": [{"alias": "eth0", "ipv6": ["2001:db8:100:1::10"]}],
                    "devices": [
                        {"ip": "192.168.1.1"},
                        {"ip": "2001:db8:100:1::1"},
                        {"ip": "fe80::1"},
                    ],
                }
            ),
            encoding="utf-8",
        )
        return p

    def test_allows_discovered_lan_and_matching_v6_prefix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mp = self._write_map(tmp)
            self.assertEqual(validate_peer_target("192.168.1.1", network_map_path=mp), "192.168.1.1")
            self.assertEqual(validate_peer_target("2001:db8:100:1::1", network_map_path=mp), "2001:db8:100:1::1")
            self.assertEqual(validate_peer_target("fe80::1%eth0", network_map_path=mp), "fe80::1")

    def test_blocks_public_loopback_multicast_and_undiscovered(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mp = self._write_map(tmp)
            for bad in ("8.8.8.8", "2001:4860:4860::8888", "127.0.0.1", "::1", "224.0.0.1", "192.168.1.99", "not-an-ip"):
                with self.subTest(bad=bad):
                    with self.assertRaises(ValueError):
                        validate_peer_target(bad, network_map_path=mp)


if __name__ == "__main__":
    unittest.main()
