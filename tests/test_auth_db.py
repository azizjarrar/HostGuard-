"""Unit tests for AuthDatabase (first admin, forced password change, sessions)."""

from __future__ import annotations

import os
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from backend.auth.database import AuthDatabase, hash_password

NEW_PASSWORD = "StrongPassword!123"


class TestAuthDatabase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        env = patch.dict(os.environ, {"HOSTGUARD_ADMIN_PASSWORD": ""})
        env.start()
        self.addCleanup(env.stop)
        self.db = AuthDatabase(Path(tmp.name) / "auth.db")

    def _initial_password(self) -> str:
        return self.db.initial_password_path.read_text(encoding="utf-8").strip()

    def test_first_admin_gets_random_password(self) -> None:
        self.assertTrue(self.db.ensure_default_admin())
        self.assertFalse(self.db.ensure_default_admin())
        self.assertIsNone(self.db.authenticate("admin", "admin"))
        user = self.db.authenticate("admin", self._initial_password())
        self.assertTrue(user.is_default_account)

    def test_simultaneous_startup_creates_one_admin(self) -> None:
        with ThreadPoolExecutor(4) as pool:
            created = list(pool.map(lambda _i: self.db.ensure_default_admin(), range(4)))
        self.assertEqual(created.count(True), 1)
        self.assertEqual(self.db.user_count(), 1)
        self.assertIsNotNone(self.db.authenticate("admin", self._initial_password()))

    def test_password_change_is_required_and_ends_all_sessions(self) -> None:
        self.db.ensure_default_admin()
        initial = self._initial_password()
        user = self.db.authenticate("admin", initial)
        tokens = [self.db.create_session(user.id)[0] for _ in range(2)]

        for bad in (None, "short", initial):
            with self.subTest(new_password=bad), self.assertRaises(ValueError):
                self.db.update_credentials(user.id, current_password=initial, new_password=bad)
        self.assertIsNotNone(self.db.get_user_by_session(tokens[0]))

        updated = self.db.update_credentials(
            user.id,
            current_password=initial,
            new_email="ops@example.com",
            new_username="secops",
            new_password=NEW_PASSWORD,
        )
        self.assertFalse(updated.is_default_account)
        self.assertFalse(self.db.initial_password_path.exists())
        self.assertIsNone(self.db.authenticate("secops", initial))
        self.assertIsNotNone(self.db.authenticate("ops@example.com", NEW_PASSWORD))
        for token in tokens:
            self.assertIsNone(self.db.get_user_by_session(token))

    def test_old_install_still_on_admin_admin_must_change_it(self) -> None:
        self.db.ensure_default_admin()
        with self.db._connect() as conn:
            conn.execute("UPDATE users SET password_hash = ?, is_default_account = 0", (hash_password("admin"),))
        self.assertTrue(self.db.authenticate("admin", "admin").is_default_account)


if __name__ == "__main__":
    unittest.main()
