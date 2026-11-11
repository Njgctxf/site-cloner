#!/usr/bin/env python3
"""Tests for the incident-response pipeline: detection, containment, evidence, recovery."""

import os
import shutil
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
os.environ.setdefault("SENTINEL_DATA_DIR", str(ROOT / "data"))

import app as sc_app  # noqa: E402
from security.database import get_connection  # noqa: E402
from security.sentinel import incident_response as ir  # noqa: E402


def _clean_incident(incident_id: str) -> None:
    conn = get_connection()
    try:
        conn.execute("DELETE FROM ir_timeline WHERE incident_id = ?", (incident_id,))
        conn.execute("DELETE FROM ir_incidents WHERE id = ?", (incident_id,))
        conn.commit()
    finally:
        conn.close()


class FileIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="ir-fi-")
        self.watched = Path(self.tmp) / "appconfig.py"
        self.watched.write_text("version = 1\n", encoding="utf-8")
        self._orig_watched = ir._watched_files
        ir._watched_files = lambda: [self.watched]
        self._clean_baseline()

    def tearDown(self):
        ir._watched_files = self._orig_watched
        self._clean_baseline()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _clean_baseline(self):
        conn = get_connection()
        try:
            conn.execute("DELETE FROM ir_file_baseline WHERE path = ?", (str(self.watched),))
            conn.commit()
        finally:
            conn.close()

    def test_first_scan_seeds_the_baseline_without_a_signal(self):
        self.assertEqual(ir._detect_file_integrity(), [])

    def test_modified_file_raises_a_high_signal(self):
        ir._detect_file_integrity()  # seeds
        self.watched.write_text("version = 2  # backdoor\n", encoding="utf-8")
        signals = ir._detect_file_integrity()
        self.assertTrue(signals)
        self.assertEqual(signals[0]["detector"], "file_integrity")
        self.assertEqual(signals[0]["severity"], "HIGH")
        self.assertIn("appconfig.py", signals[0]["detail"])

    def test_baseline_follows_reality_so_the_signal_does_not_repeat(self):
        ir._detect_file_integrity()
        self.watched.write_text("version = 3\n", encoding="utf-8")
        self.assertTrue(ir._detect_file_integrity())
        self.assertEqual(ir._detect_file_integrity(), [])


class DetectorTests(unittest.TestCase):
    def test_payment_spike_is_detected_from_the_shop_database(self):
        import shop
        if not shop.DB_FILE.is_file():
            self.skipTest("base boutique absente")
        conn = sqlite3.connect(str(shop.DB_FILE))
        try:
            now = int(time.time())
            conn.executemany(
                "INSERT INTO orders (product_id, email, amount_cents, currency, status, stripe_session,"
                " created_at) VALUES (?,?,?,?,?,?,?)",
                [(1, f"ir-test-{i}@example.test", 1000, "eur", "paid", f"ir-test-{i}-{uuid_()}", now)
                 for i in range(ir.ORDERS_PER_HOUR + 5)])
            conn.commit()
        finally:
            conn.close()
        try:
            signals = ir._detect_payment_anomaly(60)
            self.assertTrue(signals, "un pic de commandes doit lever un signal")
            self.assertEqual(signals[0]["detector"], "payment_anomaly")
        finally:
            conn = sqlite3.connect(str(shop.DB_FILE))
            try:
                conn.execute("DELETE FROM orders WHERE email LIKE 'ir-test-%'")
                conn.commit()
            finally:
                conn.close()

    def test_scan_aggregates_detectors_without_raising(self):
        result = ir.scan(60)
        self.assertIn("signals", result)
        self.assertIsInstance(result["signals"], list)
        self.assertIn("scanned_at", result)


def uuid_() -> str:
    import uuid
    return uuid.uuid4().hex


class IncidentLifecycleTests(unittest.TestCase):
    def setUp(self):
        ir.release("test-setup")
        self.signals = [{"detector": "unit", "severity": "HIGH", "title": "Incident de test",
                         "detail": "signal synthétique", "target": "application"}]
        self.incident = ir.open_incident(self.signals, actor="tester")
        self.incident_id = self.incident["id"]

    def tearDown(self):
        ir.release("test-teardown")
        _clean_incident(self.incident_id)
        shutil.rmtree(ir.INCIDENTS_DIR / self.incident_id, ignore_errors=True)

    def test_open_writes_a_verifiable_timeline(self):
        self.assertEqual(self.incident["status"], "open")
        state = ir.verify_timeline(self.incident_id)
        self.assertTrue(state["ok"], state)

    def test_tampering_with_the_timeline_is_detected(self):
        conn = get_connection()
        try:
            row = conn.execute("SELECT id, detail FROM ir_timeline WHERE incident_id = ?"
                               " ORDER BY id DESC LIMIT 1", (self.incident_id,)).fetchone()
            original = row["detail"]
            conn.execute("UPDATE ir_timeline SET detail = 'falsifié' WHERE id = ?", (row["id"],))
            conn.commit()
        finally:
            conn.close()
        self.assertFalse(ir.verify_timeline(self.incident_id)["ok"])
        conn = get_connection()
        try:
            conn.execute("UPDATE ir_timeline SET detail = ? WHERE id = ?", (original, row["id"]))
            conn.commit()
        finally:
            conn.close()
        self.assertTrue(ir.verify_timeline(self.incident_id)["ok"])

    def test_lockdown_blocks_visitors_but_not_the_admin(self):
        ir.contain(self.incident_id, ["lockdown"], actor="tester")
        self.assertTrue(ir.is_locked_down())

        client = sc_app.app.test_client()
        visitor = client.get("/__sc/home")
        self.assertEqual(visitor.status_code, 503)
        self.assertIn("maintenance", visitor.get_data(as_text=True))

        with client.session_transaction() as session:
            session["admin"] = True
        admin = client.get("/__sc/home")
        self.assertNotEqual(admin.status_code, 503)

    def test_release_restores_public_access(self):
        ir.contain(self.incident_id, ["lockdown"], actor="tester")
        self.assertTrue(ir.is_locked_down())
        ir.release("tester")
        self.assertFalse(ir.is_locked_down())
        self.assertNotEqual(sc_app.app.test_client().get("/__sc/home").status_code, 503)

    def test_evidence_bundle_is_hashed_and_verifiable(self):
        bundle = ir.collect_evidence(self.incident_id, actor="tester")
        self.assertTrue(Path(bundle["bundle"]).is_dir())
        state = ir.verify_evidence(self.incident_id)
        self.assertTrue(state["ok"], state)
        self.assertGreaterEqual(state["files"], 3)

    def test_modified_evidence_is_detected(self):
        bundle = ir.collect_evidence(self.incident_id, actor="tester")
        target = Path(bundle["bundle"]) / "audit_logs.json"
        target.write_text("[]", encoding="utf-8")
        state = ir.verify_evidence(self.incident_id)
        self.assertFalse(state["ok"])
        self.assertEqual(state["broken_at"], "audit_logs.json")

    def test_unknown_containment_action_is_refused(self):
        with self.assertRaises(ValueError):
            ir.contain(self.incident_id, ["rm -rf"])

    def test_resolve_closes_the_incident(self):
        ir.resolve(self.incident_id, "faux positif", actor="tester")
        self.assertEqual(ir.get_incident(self.incident_id)["status"], "resolved")


class IncidentApiTests(unittest.TestCase):
    def setUp(self):
        ir.release("test-setup")
        self.client = sc_app.app.test_client()
        with self.client.session_transaction() as session:
            session["admin"] = True
        self.created = []

    def tearDown(self):
        ir.release("test-teardown")
        for incident_id in self.created:
            _clean_incident(incident_id)
            shutil.rmtree(ir.INCIDENTS_DIR / incident_id, ignore_errors=True)

    def test_status_endpoint_requires_admin(self):
        anonymous = sc_app.app.test_client()
        self.assertEqual(anonymous.get("/__sc/security/api/sentinel/ir/status").status_code, 401)

    def test_lockdown_endpoint_toggles_the_site(self):
        resp = self.client.post("/__sc/security/api/sentinel/ir/lockdown", json={"active": True})
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.get_json()["lockdown"])
        self.assertEqual(sc_app.app.test_client().get("/__sc/home").status_code, 503)

        resp = self.client.post("/__sc/security/api/sentinel/ir/lockdown", json={"active": False})
        self.assertFalse(resp.get_json()["lockdown"])

    def test_scan_endpoint_opens_an_incident_when_signals_exist(self):
        resp = self.client.post("/__sc/security/api/sentinel/ir/scan", json={"window_minutes": 60})
        self.assertEqual(resp.status_code, 200)
        body = resp.get_json()
        self.assertIn("signals", body)
        if body.get("incident"):
            self.created.append(body["incident"]["id"])
            self.assertEqual(body["incident"]["status"], "open")


if __name__ == "__main__":
    unittest.main()
