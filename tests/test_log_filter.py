"""Unit tests for fail-safe allowlist-first log filtering (log_watchers.filters.normal_filter)."""

from __future__ import annotations

import unittest

from log_watchers.filters.normal_filter import evaluate_log
from log_watchers.models import LogEntry


def _entry(line: str, kind: str = "nginx") -> LogEntry:
    return LogEntry(source_name="test", source_kind=kind, source_path="/var/log/test.log", line=line)


class TestLogFilter(unittest.TestCase):
    def test_benign_static_asset_dropped(self) -> None:
        line = '10.0.0.5 - - [21/Dec/2026:12:00:00 +0000] "GET /assets/app.css?v=42 HTTP/1.1" 200 1024 "-" "Mozilla/5.0"'
        dec = evaluate_log(_entry(line))
        self.assertFalse(dec.keep)
        self.assertGreaterEqual(dec.benign_confidence, 0.90)

    def test_attacks_always_kept(self) -> None:
        attacks = [
            '185.220.101.4 - - [21/Dec/2026:12:00:00 +0000] "GET /login?id=1%20OR%201=1-- HTTP/1.1" 200 500 "-" "Mozilla/5.0"',
            '185.220.101.4 - - [21/Dec/2026:12:00:00 +0000] "GET /assets/%252e%252e%252f%252e%252e%252fetc/passwd HTTP/1.1" 200 50 "-" "Mozilla/5.0"',
            '185.220.101.4 - - [21/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 153 "-" "Mozilla/5.0"',
            '185.220.101.4 - - [21/Dec/2026:12:00:00 +0000] "POST /api/login HTTP/1.1" 200 12 "-" "Mozilla/5.0"',
            '185.220.101.4 - - [21/Dec/2026:12:00:00 +0000] "GET /assets/app.js HTTP/1.1" 200 12 "-" "sqlmap/1.8"',
            '185.220.101.4 - - [21/Dec/2026:12:00:00 +0000] "GET /assets/app.js HTTP/1.1" 500 12 "-" "Mozilla/5.0"',
            "completely malformed unknown log line",
        ]
        for line in attacks:
            with self.subTest(line=line[:60]):
                self.assertTrue(evaluate_log(_entry(line)).keep)

    def test_ssh_failed_password_kept(self) -> None:
        line = "Dec 21 12:00:00 web1 sshd[4812]: Failed password for invalid user root from 45.155.205.9 port 51234 ssh2"
        self.assertTrue(evaluate_log(_entry(line, kind="ssh")).keep)


if __name__ == "__main__":
    unittest.main()
