"""Unit tests for Linux firewall parsers (nftables JSON & text, ufw, iptables)."""

from __future__ import annotations

import json
import unittest

from firewall.linux import _parse_nft_json_ruleset, _parse_nft_text_ruleset


class TestFirewallLinuxParsers(unittest.TestCase):
    def test_nft_json_parses_input_chain_and_ignores_output_policy(self) -> None:
        sample = json.dumps(
            {
                "nftables": [
                    {"metainfo": {"version": "1.0.9"}},
                    {"chain": {"family": "inet", "table": "filter", "name": "input", "hook": "input", "policy": "drop"}},
                    {"chain": {"family": "inet", "table": "filter", "name": "output", "hook": "output", "policy": "accept"}},
                    {
                        "rule": {
                            "family": "inet",
                            "table": "filter",
                            "chain": "input",
                            "comment": "allow ssh",
                            "expr": [
                                {"match": {"left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 22}},
                                {"match": {"left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": {"prefix": {"addr": "10.0.0.0", "len": 8}}}},
                                {"accept": None},
                            ],
                        }
                    },
                    {
                        "rule": {
                            "family": "inet",
                            "table": "filter",
                            "chain": "input",
                            "expr": [
                                {"match": {"left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": {"set": [80, 443]}}},
                                {"accept": None},
                            ],
                        }
                    },
                ]
            }
        )
        snap = _parse_nft_json_ruleset(sample)
        self.assertIsNotNone(snap)
        self.assertTrue(snap.any_enabled)
        self.assertEqual(snap.profiles[0].default_inbound, "drop")
        self.assertEqual(snap.profiles[0].default_outbound, "accept")
        self.assertEqual(len(snap.inbound_rules), 2)
        self.assertEqual(snap.inbound_rules[0].name, "allow ssh")
        self.assertEqual(snap.inbound_rules[0].local_port, "22")
        self.assertEqual(snap.inbound_rules[0].remote_address, "10.0.0.0/8")
        self.assertEqual(snap.inbound_rules[1].local_port, "80,443")

    def test_nft_text_fallback_scoped_to_input_chain(self) -> None:
        text = """
table inet filter {
    chain input {
        type filter hook input priority filter; policy accept;
        tcp dport 22 ip saddr 192.168.1.0/24 accept
        tcp dport 3306 drop
    }
    chain output {
        type filter hook output priority filter; policy drop;
    }
}
"""
        snap = _parse_nft_text_ruleset(text)
        self.assertEqual(snap.profiles[0].default_inbound, "accept")
        self.assertEqual(snap.profiles[0].default_outbound, "drop")
        self.assertEqual(len(snap.inbound_rules), 2)
        self.assertEqual(snap.inbound_rules[0].action, "allow")
        self.assertEqual(snap.inbound_rules[0].local_port, "22")
        self.assertEqual(snap.inbound_rules[1].action, "block")
        self.assertEqual(snap.inbound_rules[1].local_port, "3306")


if __name__ == "__main__":
    unittest.main()
