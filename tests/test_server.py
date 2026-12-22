"""End-to-end tests of the web server's sign-in rules over real HTTP."""

from __future__ import annotations

import http.client
import json
import os
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from ai_chat import ChatDatabase
from backend.auth.database import AuthDatabase
from backend.security import client_address_key
from backend.server import _make_handler

NEW_PASSWORD = "StrongPassword!123"


class TestServer(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db_path = Path(tmp.name) / "hostguard.db"
        self.auth = AuthDatabase(db_path)
        with patch.dict(os.environ, {"HOSTGUARD_ADMIN_PASSWORD": ""}):
            self.auth.ensure_default_admin()
        self.initial = self.auth.initial_password_path.read_text(encoding="utf-8").strip()

        handler = _make_handler(self.auth, ChatDatabase(db_path), Path("frontend"))
        handler.log_message = lambda *_args: None
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def _call(self, method: str, path: str, body: dict | None = None, cookie: str = "", visitor: str = ""):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=10)
        headers = {"Cookie": cookie}
        if visitor:
            headers["X-Forwarded-For"] = visitor
        conn.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers)
        resp = conn.getresponse()
        data = json.loads(resp.read())
        conn.close()
        return resp.status, data, (resp.getheader("Set-Cookie") or "").split(";")[0]

    def _login(self, password: str, visitor: str = "", user: str = "admin"):
        return self._call("POST", "/api/auth/login", {"identifier": user, "password": password}, visitor=visitor)

    def test_initial_password_only_allows_changing_it(self) -> None:
        self.assertEqual(self._call("GET", "/api/health")[0], 200)
        self.assertEqual(self._call("GET", "/api/chat/conversations")[0], 401)

        status, _data, cookie = self._login(self.initial)
        self.assertEqual(status, 200)
        status, data, _ = self._call("GET", "/api/chat/conversations", cookie=cookie)
        self.assertEqual((status, data["must_change_password"]), (403, True))

        body = {"current_password": self.initial, "new_password": NEW_PASSWORD}
        status, _data, new_cookie = self._call("POST", "/api/auth/update-credentials", body, cookie=cookie)
        self.assertEqual(status, 200)
        self.assertEqual(self._call("GET", "/api/chat/conversations", cookie=new_cookie)[0], 200)
        self.assertEqual(self._call("GET", "/api/chat/conversations", cookie=cookie)[0], 401)

    def test_attacker_behind_proxy_cannot_lock_out_the_owner(self) -> None:
        statuses = [self._login("wrong", visitor="203.0.113.9")[0] for _ in range(6)]
        self.assertEqual(statuses, [401] * 4 + [429] * 2)
        # A spoofed first entry does not help: only the entry added by the proxy counts
        self.assertEqual(self._login(self.initial, visitor="198.51.100.7, 203.0.113.9")[0], 429)
        self.assertEqual(self._login(self.initial, visitor="198.51.100.7")[0], 200)


class TestClientAddress(unittest.TestCase):
    def test_forwarded_header_is_trusted_only_from_this_machine(self) -> None:
        class _Handler:
            def __init__(self, peer: str, forwarded: str = "") -> None:
                self.client_address = (peer, 1)
                self.headers = {"X-Forwarded-For": forwarded} if forwarded else {}

        for peer, forwarded, expected in (
            ("127.0.0.1", "203.0.113.9", "203.0.113.9"),
            ("198.51.100.7", "203.0.113.9", "198.51.100.7"),
            ("127.0.0.1", "", "127.0.0.1"),
            ("127.0.0.1", "garbage", "127.0.0.1"),
            ("2001:db8:1:2::5", "", "2001:db8:1:2::/64"),
        ):
            with self.subTest(peer=peer, forwarded=forwarded):
                self.assertEqual(client_address_key(_Handler(peer, forwarded)), expected)


if __name__ == "__main__":
    unittest.main()
