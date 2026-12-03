"""
test_phases_3_4_5.py - Unit & Integration Tests for Phases 3, 4, and 5
Tests:
- Phase 3: Independent Fail-Closed PentAGI Adapter (config, availability, default-off
  offensive gating, mandate + scope + env enforcement, honest unavailable reporting,
  live task submission & report normalization)
- Phase 4: Isolated Purple Team MITRE ATT&CK Replay (isolation enforcement, live WAF/
  anomaly/JWT sensor correlation, coverage calculation, gap reporting)
- Phase 5: Cryptographic Audit Evidence Registry extending existing `mandates.py`
  hash-chained journal (`sentinel_guard_audit`) and tamper detection
"""

import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from flask import Flask

import security.database as sec_db
from security import init_security
from security.sentinel.audit_evidence import (
    list_operation_evidences,
    verify_audit_and_evidence_chains,
)
from security.sentinel.mandates import CLASS_PENTEST, create_mandate, verify_journal
from security.sentinel.pentagi_adapter import PentAGIAdapter, normalize_pentagi_report
from security.sentinel.purple_team import list_purple_exercises, list_purple_scenarios, run_purple_exercise


class _MockHTTPResp:
    def __init__(self, status_code, payload):
        self.status_code = status_code
        self._payload = payload
        self.text = str(payload)

    def json(self):
        return self._payload


class Phases345Tests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig_db_path = sec_db.DB_PATH
        sec_db.DB_PATH = Path(self._tmp.name) / "test_phases_345.db"
        sec_db.init_db()

        base_dir = Path(__file__).resolve().parent.parent
        self.app = Flask(
            __name__,
            template_folder=str(base_dir / "templates"),
            static_folder=str(base_dir / "static"),
        )
        self.app.config["TESTING"] = True
        self.app.config["SECRET_KEY"] = "test-phases-345-secret"
        init_security(self.app)
        self.client = self.app.test_client()
        self.adapter = PentAGIAdapter(server_url="http://127.0.0.1:59999", api_token="test-tok")

    def tearDown(self):
        sec_db.DB_PATH = self._orig_db_path
        self._tmp.cleanup()

    # ---------------- PHASE 3: PENTAGI ADAPTER ----------------

    def test_01_pentagi_offensive_disabled_by_default_and_gated_by_mandate(self):
        cfg = self.adapter.get_config()
        self.assertFalse(cfg["offensive_operations_enabled"])

        # 1. Refused when offensive is disabled by default
        res1 = self.adapter.create_task(
            target="https://innotech-lab.local",
            goal="Exploit check",
            capability_id="controlled_exploitation",
            actor="tester",
        )
        self.assertFalse(res1["success"])
        self.assertEqual(res1["status"], "denied")
        self.assertIn("offensive_operations_enabled=false", res1["error"])

        # 2. Enable offensive opt-in, still refused without written pentest mandate
        self.adapter.update_config(offensive_operations_enabled=True, actor="admin_sec")
        res2 = self.adapter.create_task(
            target="https://innotech-lab.local",
            goal="Exploit check",
            capability_id="controlled_exploitation",
            actor="tester",
        )
        self.assertFalse(res2["success"])
        self.assertEqual(res2["status"], "denied")
        self.assertIn("Mandat", res2["error"])

        # 3. Create valid pentest mandate on lab; offline server must report UNAVAILABLE (never fake findings)
        now = time.time()
        mandate = create_mandate(
            client_name="Lab Interne",
            scope=["innotech-lab.local"],
            classification=CLASS_PENTEST,
            starts_at=now - 60,
            expires_at=now + 3600,
            approved_by="CISO",
            reference="MDT-P3-001",
        )
        res3 = self.adapter.create_task(
            target="https://innotech-lab.local",
            goal="Exploit check with mandate",
            capability_id="controlled_exploitation",
            actor="tester",
            mandate_id=mandate["id"],
        )
        self.assertFalse(res3["success"])
        self.assertEqual(res3["status"], "unavailable")
        self.assertIn("indisponible", res3["error"])
        self.assertNotIn("report", res3)

    def test_02_pentagi_live_submission_and_report_normalization(self):
        mock_task_resp = {
            "id": "remote_42",
            "status": "completed",
            "findings": [
                {
                    "title": "Exposed Spring Boot Actuator",
                    "severity": "high",
                    "category": "misconfiguration",
                    "description": "Actuator endpoints accessible without auth (CVE-2022-22965).",
                    "cvss_score": 8.6,
                    "remediation": "Restrict /actuator endpoints.",
                }
            ],
        }
        with patch("security.sentinel.pentagi_adapter.requests.get", return_value=_MockHTTPResp(200, {"version": "v1.4"})), \
             patch("security.sentinel.pentagi_adapter.requests.post", return_value=_MockHTTPResp(201, mock_task_resp)):
            avail = self.adapter.check_availability()
            self.assertTrue(avail["online"])
            self.assertEqual(avail["status"], "available")

            res = self.adapter.create_task(
                target="https://innotech-lab.local",
                goal="Audit surface applicative",
                capability_id="surface_audit",
                actor="analyst_1",
            )
            self.assertTrue(res["success"])
            self.assertEqual(res["report"]["schema_version"], "sentinel.report.v1")
            self.assertEqual(res["report"]["findings_count"], 1)
            self.assertIn("CVE-2022-22965", res["report"]["findings"][0]["cve_ids"])

            # Verify standalone report normalization function
            norm = normalize_pentagi_report(mock_task_resp, "t1", "https://innotech-lab.local")
            self.assertEqual(norm["severity_counts"]["HIGH"], 1)

    # ---------------- PHASE 4: PURPLE TEAM ----------------

    def test_03_purple_team_isolation_and_real_telemetry_replay(self):
        scenarios = list_purple_scenarios()
        self.assertTrue(len(scenarios) >= 6)

        # Must block non-isolated external target
        denied = run_purple_exercise(target="https://example.com", actor="purple_op")
        self.assertFalse(denied["success"])
        self.assertEqual(denied["status"], "denied_not_isolated_lab")

        # Execute full suite in isolated lab against real Sentinel sensors
        ex = run_purple_exercise(target="innotech-lab.local", actor="purple_op")
        self.assertTrue(ex["success"])
        self.assertTrue(ex["isolated_lab"])
        self.assertGreaterEqual(ex["summary"]["events_total"], 6)
        self.assertGreaterEqual(ex["summary"]["coverage_percent"], 50.0)
        self.assertTrue(len(ex["mitre_coverage"]) >= 5)
        self.assertTrue(len(ex["recommendations"]) >= 1)

        # Core OWASP/JWT scenarios must genuinely be detected by Sentinel's real sensors
        by_id = {r["scenario_id"]: r for r in ex["results"]}
        self.assertTrue(by_id["PT-T1190-SQLI"]["observed_result"]["detected"])
        self.assertTrue(by_id["PT-T1059-XSS"]["observed_result"]["detected"])
        self.assertTrue(by_id["PT-T1083-TRAVERSAL"]["observed_result"]["detected"])
        self.assertTrue(by_id["PT-T1550-JWT-NONE"]["observed_result"]["detected"])

        history = list_purple_exercises()
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["id"], ex["exercise_id"])

    # ---------------- PHASE 5: AUDIT & EVIDENCE CHAIN ----------------

    def test_04_phase5_evidence_links_existing_guard_chain_and_detects_tampering(self):
        run_purple_exercise(scenario_ids=["PT-T1190-SQLI"], target="innotech-lab.local", actor="auditor_1")
        self.adapter.create_task(target="https://innotech-lab.local", goal="Readiness probe", capability_id="surface_audit", actor="auditor_1")

        evidences = list_operation_evidences(limit=50)
        self.assertGreaterEqual(len(evidences), 2)
        for ev in evidences:
            self.assertEqual(len(ev["evidence_sha256"]), 64)
            self.assertEqual(len(ev["chain_entry_hash"]), 64)
            self.assertTrue(ev["actor"])
            self.assertTrue(ev["occurred_at"])

        # Both existing mandates guard journal AND new evidence chain must verify cleanly
        existing_journal_ok = verify_journal()
        self.assertTrue(existing_journal_ok["ok"])
        integrity = verify_audit_and_evidence_chains()
        self.assertTrue(integrity["overall_integrity_ok"])
        self.assertTrue(integrity["existing_guard_journal"]["ok"])
        self.assertTrue(integrity["evidence_chain"]["ok"])

        # Tamper with an evidence hash -> must be detected!
        conn = sec_db.get_connection()
        conn.execute("UPDATE sentinel_operation_evidences SET evidence_sha256 = 'deadbeef' WHERE id = ?", (evidences[0]["id"],))
        conn.commit()
        conn.close()

        tampered = verify_audit_and_evidence_chains()
        self.assertFalse(tampered["overall_integrity_ok"])
        self.assertFalse(tampered["evidence_chain"]["ok"])
        self.assertEqual(tampered["evidence_chain"]["broken_at"], evidences[0]["id"])

    def test_05_phases_345_rest_api_endpoints(self):
        unauth = self.client.get("/__sc/security/api/sentinel/audit/verify")
        self.assertIn(unauth.status_code, (401, 403))

        with self.client.session_transaction() as sess:
            sess["admin"] = True
            sess["admin_username"] = "sec_admin"

        r_avail = self.client.get("/__sc/security/api/sentinel/pentagi/adapter/availability")
        self.assertEqual(r_avail.status_code, 200)
        self.assertFalse(r_avail.get_json()["config"]["offensive_operations_enabled"])

        r_purple = self.client.post(
            "/__sc/security/api/sentinel/purple-team/exercises",
            json={"scenario_ids": ["PT-T1190-SQLI", "PT-T1550-JWT-NONE"], "target": "innotech-lab.local"},
        )
        self.assertEqual(r_purple.status_code, 200)
        self.assertEqual(r_purple.get_json()["summary"]["coverage_percent"], 100.0)

        r_audit = self.client.get("/__sc/security/api/sentinel/audit/evidence")
        self.assertEqual(r_audit.status_code, 200)
        self.assertTrue(r_audit.get_json()["integrity"]["overall_integrity_ok"])


if __name__ == "__main__":
    unittest.main()
