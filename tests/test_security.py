"""Unit tests for HTTP security headers, CSRF Origin checks, HTTPS cookie detection, and login rate limiting."""

from __future__ import annotations

import os
import unittest
from unittest.mock import patch

from backend.auth.security import generate_session_token, hash_password, hash_token, verify_password
from backend.security import (
    SECURITY_HEADERS,
    LoginRateLimiter,
    apply_security_headers,
    is_https_request,
    is_same_origin_post,
)


class _DummyHandler:
    def __init__(self, headers: dict[str, str] | None = None) -> None:
        self.headers = headers or {}
        self.sent: dict[str, str] = {}

    def send_header(self, name: str, value: str) -> None:
        self.sent[name] = value


class TestBackendSecurity(unittest.TestCase):
    def test_security_headers_applied(self) -> None:
        h = _DummyHandler()
        apply_security_headers(h)
        for name, val in SECURITY_HEADERS:
            self.assertEqual(h.sent.get(name), val)
        self.assertIn("script-src 'self'", h.sent["Content-Security-Policy"])
        self.assertEqual(h.sent["X-Frame-Options"], "DENY")
        self.assertEqual(h.sent["X-Content-Type-Options"], "nosniff")

    def test_rate_limiter_locks_and_resets(self) -> None:
        rl = LoginRateLimiter(max_attempts=3, window_seconds=60, lockout_seconds=120)
        for i in range(2):
            ok, wait = rl.check("ip:1.2.3.4", "user:admin", now=10.0 + i)
            self.assertTrue(ok)
            self.assertEqual(wait, 0)
            self.assertEqual(rl.record_failure("ip:1.2.3.4", "user:admin", now=10.0 + i), 0)

        lockout = rl.record_failure("ip:1.2.3.4", "user:admin", now=12.0)
        self.assertEqual(lockout, 120)

        ok, wait = rl.check("ip:1.2.3.4", now=50.0)
        self.assertFalse(ok)
        self.assertGreater(wait, 0)

        # After lockout expires, allowed again
        ok, _ = rl.check("ip:1.2.3.4", now=133.0)
        self.assertTrue(ok)

        # Reset clears lockout immediately
        rl.record_failure("ip:9.9.9.9", now=200.0)
        rl.record_failure("ip:9.9.9.9", now=201.0)
        rl.record_failure("ip:9.9.9.9", now=202.0)
        self.assertFalse(rl.check("ip:9.9.9.9", now=203.0)[0])
        rl.record_success("ip:9.9.9.9")
        self.assertTrue(rl.check("ip:9.9.9.9", now=203.0)[0])

    def test_same_origin_post_check(self) -> None:
        self.assertTrue(is_same_origin_post(_DummyHandler({"Host": "127.0.0.1:8090"})))
        self.assertTrue(is_same_origin_post(_DummyHandler({"Host": "127.0.0.1:8090", "Origin": "http://127.0.0.1:8090"})))
        self.assertFalse(is_same_origin_post(_DummyHandler({"Host": "127.0.0.1:8090", "Origin": "https://evil.example"})))
        self.assertFalse(is_same_origin_post(_DummyHandler({"Host": "127.0.0.1:8090", "Origin": "null"})))

    def test_https_cookie_detection(self) -> None:
        with patch.dict(os.environ, {"HOSTGUARD_SECURE_COOKIES": ""}, clear=False):
            self.assertFalse(is_https_request(_DummyHandler({})))
            self.assertTrue(is_https_request(_DummyHandler({"X-Forwarded-Proto": "https"})))
        with patch.dict(os.environ, {"HOSTGUARD_SECURE_COOKIES": "true"}, clear=False):
            self.assertTrue(is_https_request(_DummyHandler({})))

    def test_password_and_token_hashing(self) -> None:
        stored = hash_password("s3cret-pass!")
        self.assertTrue(verify_password("s3cret-pass!", stored))
        self.assertFalse(verify_password("wrong-pass", stored))
        self.assertFalse(verify_password("s3cret-pass!", "tampered$hash"))
        tok = generate_session_token()
        self.assertNotEqual(tok, hash_token(tok))
        self.assertEqual(len(hash_token(tok)), 64)


if __name__ == "__main__":
    unittest.main()
