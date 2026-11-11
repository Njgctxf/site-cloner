"""
test_attack_graph.py - Phase 2 Unit & Integration Tests
Tests theoretical attack graph construction on both predefined enterprise scenarios
and live SQLite inventory + Phase 1 vulnerabilities, dependency blast radius,
chokepoint hardening recommendations, and REST APIs.
"""

import tempfile
import unittest
from pathlib import Path

from flask import Flask

import security.database as sec_db
from security import init_security
from security.sentinel.asset_registry import create_project, register_asset
from security.sentinel.attack_graph import (
    build_theoretical_attack_graph,
    list_predefined_scenarios,
    register_asset_relation,
)
from security.sentinel.prioritization import (
    import_cves_from_payload,
    run_prioritization_correlation,
)
from security.test_prioritization import SAMPLE_NVD_PAYLOAD


class Phase2AttackGraphTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig_db_path = sec_db.DB_PATH
        sec_db.DB_PATH = Path(self._tmp.name) / "test_phase2.db"
        sec_db.init_db()

        base_dir = Path(__file__).resolve().parent.parent
        self.app = Flask(
            __name__,
            template_folder=str(base_dir / "templates"),
            static_folder=str(base_dir / "static"),
        )
        self.app.config["TESTING"] = True
        self.app.config["SECRET_KEY"] = "test-phase2-secret"
        init_security(self.app)
        self.client = self.app.test_client()

    def tearDown(self):
        sec_db.DB_PATH = self._orig_db_path
        self._tmp.cleanup()

    def test_01_predefined_scenario_paths_and_chokepoints(self):
        scenarios = list_predefined_scenarios()
        self.assertTrue(any(s["id"] == "saas_dmz_to_crown_db" for s in scenarios))

        graph = build_theoretical_attack_graph(scenario_id="saas_dmz_to_crown_db")
        self.assertEqual(graph["execution_policy"], "theoretical_only_no_active_attack")
        self.assertEqual(graph["summary"]["assets_count"], 4)
        self.assertEqual(graph["summary"]["relations_count"], 4)
        self.assertEqual(graph["summary"]["attack_paths_count"], 2)
        self.assertGreaterEqual(graph["summary"]["max_path_risk_score"], 80.0)

        # Dependencies / Blast Radius check
        web_deps = graph["dependencies"]["scn_edge_web"]
        self.assertEqual(web_deps["blast_radius_count"], 3)
        self.assertTrue(len(graph["recommendations"]) >= 2)
        self.assertEqual(graph["recommendations"][0]["kind"], "patch_vulnerability")

    def test_02_inventory_graph_with_phase1_cves_and_explicit_relations(self):
        import_cves_from_payload(SAMPLE_NVD_PAYLOAD)
        proj = create_project("Banque Core", "FinCorp")
        web = register_asset(
            name="Frontal Web Client",
            asset_type="web_app",
            target="https://bank.fincorp.fr",
            project_id=proj["id"],
            environment="production",
            metadata={"technologies": ["nginx"], "criticality": "high"},
        )
        api = register_asset(
            name="API Transactions Java",
            asset_type="api",
            target="https://api.fincorp.internal",
            project_id=proj["id"],
            environment="dmz",
            metadata={"technologies": ["log4j"], "criticality": "high"},
        )
        db = register_asset(
            name="Base Comptes Clients",
            asset_type="database",
            target="10.50.1.10",
            project_id=proj["id"],
            environment="internal",
            metadata={"criticality": "critical", "crown_jewel": True},
        )
        run_prioritization_correlation(project_id=proj["id"])
        register_asset_relation(web["id"], api["id"], "routes_to", protocol_port="HTTPS/443")
        register_asset_relation(api["id"], db["id"], "queries_db", protocol_port="PostgreSQL/5432")

        graph = build_theoretical_attack_graph(project_id=proj["id"])
        self.assertEqual(graph["summary"]["assets_count"], 3)
        self.assertGreaterEqual(graph["summary"]["attack_paths_count"], 1)
        top_path = graph["attack_paths"][0]
        self.assertIn("Frontal Web Client", top_path["summary"])
        self.assertIn("Base Comptes Clients", top_path["summary"])
        # API node carries CVE-2021-44228 from Phase 1 correlation
        self.assertEqual(top_path["nodes"][1]["top_cve"], "CVE-2021-44228")

    def test_03_attack_graph_rest_apis(self):
        unauth = self.client.get("/__sc/security/api/sentinel/attack-graph")
        self.assertIn(unauth.status_code, (401, 403))

        with self.client.session_transaction() as sess:
            sess["admin"] = True
            sess["admin_username"] = "sec_admin"

        r_scn = self.client.get("/__sc/security/api/sentinel/attack-graph?scenario_id=hybrid_admin_bastion_drift")
        self.assertEqual(r_scn.status_code, 200)
        body = r_scn.get_json()
        self.assertEqual(body["summary"]["attack_paths_count"], 1)

        a1 = register_asset("Web A", "web_app", "https://a.example.com")
        a2 = register_asset("DB B", "database", "10.0.0.5")
        r_rel = self.client.post(
            "/__sc/security/api/sentinel/attack-graph/relations",
            json={"source_asset_id": a1["id"], "target_asset_id": a2["id"], "relation_type": "queries_db"},
        )
        self.assertEqual(r_rel.status_code, 201)

        r_inv = self.client.get("/__sc/security/api/sentinel/attack-graph")
        self.assertEqual(r_inv.status_code, 200)
        self.assertGreaterEqual(r_inv.get_json()["summary"]["relations_count"], 1)


if __name__ == "__main__":
    unittest.main()
