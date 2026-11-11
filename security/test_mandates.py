#!/usr/bin/env python3
"""Tests for written mandates, their enforcement, and the tamper-evident decision journal."""

import os
import sys
import time
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
os.environ.setdefault("SENTINEL_DATA_DIR", str(ROOT / "data"))

from security.database import get_connection  # noqa: E402
from security.sentinel import mandates  # noqa: E402
from security.sentinel.guardian import guardian  # noqa: E402


def _unique_domain() -> str:
    return f"client-{uuid.uuid4().hex[:10]}.example"


class MandateScopeTests(unittest.TestCase):
    def setUp(self):
        self.domain = _unique_domain()
        self.mandate = mandates.create_mandate(
            client_name="Client Test",
            scope=[self.domain],
            classification=mandates.CLASS_PENTEST,
            starts_at=time.time() - 60,
            expires_at=time.time() + 3600,
            approved_by="owner@example.test",
        )

    def tearDown(self):
        mandates.revoke_mandate(self.mandate["id"], "test-teardown")

    def test_domain_covers_itself_and_subdomains(self):
        found, reason = mandates.active_mandate_for(f"https://{self.domain}/login", "pentest")
        self.assertIsNotNone(found, reason)
        sub, reason = mandates.active_mandate_for(f"https://api.{self.domain}/v1", "pentest")
        self.assertIsNotNone(sub, reason)

    def test_unrelated_domain_is_not_covered(self):
        found, reason = mandates.active_mandate_for("https://someone-else.example", "pentest")
        self.assertIsNone(found)
        self.assertIn("Aucun mandat actif", reason)

    def test_audit_mandate_does_not_authorise_exploitation(self):
        domain = _unique_domain()
        audit = mandates.create_mandate(
            client_name="Client Audit", scope=[domain], classification=mandates.CLASS_AUDIT,
            starts_at=time.time() - 60, expires_at=time.time() + 3600, approved_by="owner")
        try:
            found, _ = mandates.active_mandate_for(f"https://{domain}", "pentest")
            self.assertIsNone(found, "un mandat d'audit ne doit pas autoriser une exploitation")
            found_audit, _ = mandates.active_mandate_for(f"https://{domain}", "audit")
            self.assertIsNotNone(found_audit)
        finally:
            mandates.revoke_mandate(audit["id"], "test-teardown")

    def test_cidr_scope(self):
        cidr = mandates.create_mandate(
            client_name="Client Réseau", scope=[{"type": "cidr", "value": "10.77.0.0/24"}],
            classification=mandates.CLASS_PENTEST,
            starts_at=time.time() - 60, expires_at=time.time() + 3600, approved_by="owner")
        try:
            inside, _ = mandates.active_mandate_for("http://10.77.0.15:8080/api", "pentest")
            self.assertIsNotNone(inside)
            outside, _ = mandates.active_mandate_for("http://10.77.1.15/api", "pentest")
            self.assertIsNone(outside)
        finally:
            mandates.revoke_mandate(cidr["id"], "test-teardown")

    def test_invalid_scope_is_rejected(self):
        with self.assertRaises(ValueError):
            mandates.create_mandate("C", [], mandates.CLASS_AUDIT, time.time(),
                                    time.time() + 60, "owner")

    def test_end_before_start_is_rejected(self):
        with self.assertRaises(ValueError):
            mandates.create_mandate("C", [self.domain], mandates.CLASS_AUDIT,
                                    time.time() + 3600, time.time(), "owner")


class MandateWindowTests(unittest.TestCase):
    def test_expired_mandate_does_not_authorise(self):
        domain = _unique_domain()
        mandate = mandates.create_mandate(
            client_name="Client Expiré", scope=[domain], classification=mandates.CLASS_PENTEST,
            starts_at=time.time() - 7200, expires_at=time.time() - 3600, approved_by="owner")
        try:
            found, reason = mandates.active_mandate_for(f"https://{domain}", "pentest")
            self.assertIsNone(found)
            self.assertIn("expiré", reason)
        finally:
            mandates.revoke_mandate(mandate["id"], "test-teardown")

    def test_future_mandate_does_not_authorise_yet(self):
        domain = _unique_domain()
        mandate = mandates.create_mandate(
            client_name="Client Futur", scope=[domain], classification=mandates.CLASS_PENTEST,
            starts_at=time.time() + 3600, expires_at=time.time() + 7200, approved_by="owner")
        try:
            found, reason = mandates.active_mandate_for(f"https://{domain}", "pentest")
            self.assertIsNone(found)
            self.assertIn("entre en vigueur", reason)
        finally:
            mandates.revoke_mandate(mandate["id"], "test-teardown")

    def test_revocation_stops_authorisation_immediately(self):
        domain = _unique_domain()
        mandate = mandates.create_mandate(
            client_name="Client Révoqué", scope=[domain], classification=mandates.CLASS_PENTEST,
            starts_at=time.time() - 60, expires_at=time.time() + 3600, approved_by="owner")
        before, _ = mandates.active_mandate_for(f"https://{domain}", "pentest")
        self.assertIsNotNone(before)
        self.assertTrue(mandates.revoke_mandate(mandate["id"], "owner"))
        after, reason = mandates.active_mandate_for(f"https://{domain}", "pentest")
        self.assertIsNone(after, reason)


class JournalTests(unittest.TestCase):
    def test_allowed_and_refused_decisions_are_both_journaled(self):
        domain = _unique_domain()
        mandate = mandates.create_mandate(
            client_name="Client Journal", scope=[domain], classification=mandates.CLASS_PENTEST,
            starts_at=time.time() - 60, expires_at=time.time() + 3600, approved_by="owner")
        try:
            ok, _, _ = mandates.require_mandate(f"https://{domain}", "pentest", tool="unit-test")
            self.assertTrue(ok)
            denied, reason, _ = mandates.require_mandate("https://never-authorized.example", "pentest")
            self.assertFalse(denied)
            self.assertIn("Aucun mandat actif", reason)

            entries = mandates.journal(50)
            self.assertTrue(any(e["allowed"] == 1 and e["tool"] == "unit-test" for e in entries))
            self.assertTrue(any(e["allowed"] == 0 for e in entries))
        finally:
            mandates.revoke_mandate(mandate["id"], "test-teardown")

    def test_journal_chain_verifies(self):
        mandates.record_decision(action="test.verify", target="inline", allowed=True, reason="test")
        state = mandates.verify_journal()
        self.assertTrue(state["ok"], state)
        self.assertGreater(state["entries"], 0)

    def test_tampering_breaks_the_chain(self):
        mandates.record_decision(action="test.tamper", target="inline", allowed=False, reason="origine")
        conn = get_connection()
        try:
            row = conn.execute("SELECT id FROM sentinel_guard_audit ORDER BY id DESC LIMIT 1").fetchone()
            conn.execute("UPDATE sentinel_guard_audit SET reason = 'falsifié' WHERE id = ?", (row["id"],))
            conn.commit()
        finally:
            conn.close()
        state = mandates.verify_journal()
        self.assertFalse(state["ok"])
        self.assertEqual(state["broken_at"], row["id"])
        # restore the row so later runs start from a coherent chain
        conn = get_connection()
        try:
            conn.execute("UPDATE sentinel_guard_audit SET reason = 'origine' WHERE id = ?", (row["id"],))
            conn.commit()
        finally:
            conn.close()


class GuardianEnforcementTests(unittest.TestCase):
    def setUp(self):
        guardian.reset_kill_switch()

    def test_offensive_action_refused_without_mandate(self):
        ok, reason = guardian.validate_offensive_action("https://innotech-lab.local", "pentest", tool="unit")
        self.assertFalse(ok)
        self.assertIn("Action offensive refusée", reason)

    def test_offensive_action_allowed_with_mandate_on_authorised_scope(self):
        mandate = mandates.create_mandate(
            client_name="Lab", scope=["innotech-lab.local"], classification=mandates.CLASS_PENTEST,
            starts_at=time.time() - 60, expires_at=time.time() + 3600, approved_by="owner")
        try:
            ok, reason = guardian.validate_offensive_action("https://innotech-lab.local", "pentest", tool="unit")
            self.assertTrue(ok, reason)
        finally:
            mandates.revoke_mandate(mandate["id"], "test-teardown")

    def test_mandate_alone_is_not_enough_outside_authorised_scope(self):
        """A mandate does not turn an unrelated host into an authorised target."""
        mandate = mandates.create_mandate(
            client_name="Hors périmètre", scope=["outside-scope.example"],
            classification=mandates.CLASS_PENTEST,
            starts_at=time.time() - 60, expires_at=time.time() + 3600, approved_by="owner")
        try:
            ok, reason = guardian.validate_offensive_action("https://outside-scope.example", "pentest")
            self.assertFalse(ok)
            self.assertIn("Action offensive refusée", reason)
        finally:
            mandates.revoke_mandate(mandate["id"], "test-teardown")

    def test_kill_switch_overrides_a_valid_mandate(self):
        mandate = mandates.create_mandate(
            client_name="Lab", scope=["innotech-lab.local"], classification=mandates.CLASS_PENTEST,
            starts_at=time.time() - 60, expires_at=time.time() + 3600, approved_by="owner")
        try:
            guardian.trigger_kill_switch()
            ok, _ = guardian.validate_offensive_action("https://innotech-lab.local", "pentest")
            self.assertFalse(ok)
        finally:
            guardian.reset_kill_switch()
            mandates.revoke_mandate(mandate["id"], "test-teardown")

    def test_no_environment_variable_disables_the_mandate_check(self):
        """Regression guard: there must be no bypass switch to find and flip."""
        bypass_names = ("SENTINEL_DISABLE_MANDATES", "DISABLE_GUARDIAN", "SENTINEL_STRICT_MANDATES",
                        "BYPASS_MANDATE", "GUARDIAN_DISABLED")
        for name in bypass_names:
            os.environ[name] = "1"
        try:
            ok, _ = guardian.validate_offensive_action("https://still-not-authorized.example", "pentest")
            self.assertFalse(ok)
        finally:
            for name in bypass_names:
                os.environ.pop(name, None)


class ArsenalGatingTests(unittest.TestCase):
    """Exploitation flags stay locked until an active pentest mandate covers the target."""

    TARGET = "https://innotech-lab.local"

    def setUp(self):
        guardian.reset_kill_switch()

    def _call(self, tool, extra_args):
        return guardian.validate_tool_call("execute_kali_security_tool", {
            "tool_name": tool,
            "target": self.TARGET,
            "custom_args": list(extra_args),
        })

    def _mandate(self, classification):
        return mandates.create_mandate(
            client_name="Lab", scope=["innotech-lab.local"], classification=classification,
            starts_at=time.time() - 60, expires_at=time.time() + 3600, approved_by="owner")

    def test_assessment_flags_still_work_without_mandate(self):
        ok, reason = self._call("nmap", ["-sV", "--version-light"])
        self.assertTrue(ok, reason)

    def test_exploit_script_refused_without_mandate(self):
        ok, reason = self._call("nmap", ["--script=exploit"])
        self.assertFalse(ok)
        self.assertIn("mandat pentest", reason)

    def test_exploit_script_allowed_with_pentest_mandate(self):
        mandate = self._mandate(mandates.CLASS_PENTEST)
        try:
            ok, reason = self._call("nmap", ["--script=exploit"])
            self.assertTrue(ok, reason)
        finally:
            mandates.revoke_mandate(mandate["id"], "test-teardown")

    def test_audit_mandate_never_unlocks_exploitation(self):
        mandate = self._mandate(mandates.CLASS_AUDIT)
        try:
            ok, reason = self._call("nmap", ["--script=exploit"])
            self.assertFalse(ok)
            self.assertIn("mandat pentest", reason)
        finally:
            mandates.revoke_mandate(mandate["id"], "test-teardown")

    def test_sqlmap_dump_requires_mandate(self):
        ok, reason = self._call("sqlmap", ["--dump"])
        self.assertFalse(ok)
        self.assertIn("mandat pentest", reason)

        mandate = self._mandate(mandates.CLASS_PENTEST)
        try:
            ok, reason = self._call("sqlmap", ["--dump"])
            self.assertTrue(ok, reason)
        finally:
            mandates.revoke_mandate(mandate["id"], "test-teardown")

    def test_forever_forbidden_flag_stays_forbidden_even_with_mandate(self):
        mandate = self._mandate(mandates.CLASS_PENTEST)
        try:
            ok, reason = self._call("sqlmap", ["--os-pwn"])
            self.assertFalse(ok)
            self.assertIn("interdite", reason)
        finally:
            mandates.revoke_mandate(mandate["id"], "test-teardown")

    def test_exploit_category_tool_requires_mandate(self):
        ok, reason = self._call("searchsploit", ["wordpress"])
        self.assertFalse(ok)
        self.assertIn("Action offensive refusée", reason)

        mandate = self._mandate(mandates.CLASS_PENTEST)
        try:
            ok, reason = self._call("searchsploit", ["wordpress"])
            self.assertTrue(ok, reason)
        finally:
            mandates.revoke_mandate(mandate["id"], "test-teardown")

    def test_validate_target_can_require_a_mandate(self):
        ok, reason = guardian.validate_target(self.TARGET, require_mandate=True)
        self.assertFalse(ok)
        self.assertIn("Action offensive refusée", reason)

        mandate = self._mandate(mandates.CLASS_PENTEST)
        try:
            ok, reason = guardian.validate_target(self.TARGET, require_mandate=True)
            self.assertTrue(ok, reason)
        finally:
            mandates.revoke_mandate(mandate["id"], "test-teardown")


if __name__ == "__main__":
    unittest.main()
