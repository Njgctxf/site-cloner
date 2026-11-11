#!/usr/bin/env python3
"""Tests for the admin forced password reset and the authentication self-audit."""

import os
import sys
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
os.environ.setdefault("SENTINEL_DATA_DIR", str(ROOT / "data"))

import app as sc_app  # noqa: E402
from accounts import admin_reset_password, get_user_by_identifier, init_account_tables  # noqa: E402
from security.database import get_connection  # noqa: E402
from werkzeug.security import check_password_hash, generate_password_hash  # noqa: E402

OLD_PASSWORD = "OldPassw0rd!"


class ForcedResetTests(unittest.TestCase):
    def setUp(self):
        init_account_tables()
        self.uid = "u_reset_" + uuid.uuid4().hex[:10]
        self.email = self.uid + "@example.test"
        conn = get_connection()
        try:
            conn.execute(
                "INSERT INTO users (user_id, email, username, display_name, password_hash, role, created_at)"
                " VALUES (?, ?, ?, ?, ?, 'user', '2026-01-01T00:00:00+00:00')",
                (self.uid, self.email, self.uid, "Test Reset", generate_password_hash(OLD_PASSWORD)),
            )
            conn.commit()
        finally:
            conn.close()
        self.client = sc_app.app.test_client()

    def tearDown(self):
        conn = get_connection()
        try:
            conn.execute("DELETE FROM users WHERE user_id = ?", (self.uid,))
            conn.commit()
        finally:
            conn.close()

    def test_reset_replaces_password_and_flags_account(self):
        temp = admin_reset_password(self.uid)
        self.assertTrue(temp)
        row = get_user_by_identifier(self.email)
        self.assertEqual(row["must_change_password"], 1)
        # the old password no longer opens the account: this is a replacement, not a recovery
        self.assertFalse(check_password_hash(row["password_hash"], OLD_PASSWORD))
        self.assertTrue(check_password_hash(row["password_hash"], temp))

    def test_unknown_user_returns_none(self):
        self.assertIsNone(admin_reset_password("does-not-exist"))

    def test_login_with_temporary_password_blocks_everything_else(self):
        temp = admin_reset_password(self.uid)
        resp = self.client.post("/account/api/login", json={"identifier": self.email, "password": temp})
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.get_json()["must_change_password"])

        blocked = self.client.post("/account/api/profile", json={"display_name": "Pirate"})
        self.assertEqual(blocked.status_code, 403)
        self.assertEqual(blocked.get_json()["error_code"], "PASSWORD_CHANGE_REQUIRED")

    def test_changing_the_password_lifts_the_block(self):
        temp = admin_reset_password(self.uid)
        self.client.post("/account/api/login", json={"identifier": self.email, "password": temp})
        changed = self.client.post("/account/api/password", json={
            "current_password": temp,
            "new_password": "N3wPassw0rd!",
            "confirm_password": "N3wPassw0rd!",
        })
        self.assertEqual(changed.status_code, 200)

        allowed = self.client.post("/account/api/profile", json={"display_name": "Après reset"})
        self.assertEqual(allowed.status_code, 200)
        self.assertEqual(get_user_by_identifier(self.email)["must_change_password"], 0)


class SelfAuditTests(unittest.TestCase):
    def test_self_audit_reports_configuration_checks(self):
        client = sc_app.app.test_client()
        resp = client.get("/__sc/security/api/sentinel/self-audit/auth")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        ids = {check["id"] for check in data["checks"]}
        for expected in ("hashing", "lockout", "policy", "cookies", "csrf", "admin_secret", "temp_password"):
            self.assertIn(expected, ids)
        self.assertGreaterEqual(data["summary"]["total"], 7)
        self.assertIn("aucun essai de connexion", data["note"])


if __name__ == "__main__":
    unittest.main()
