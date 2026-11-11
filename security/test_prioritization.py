"""
test_prioritization.py - Phase 1 Unit & Integration Tests
Tests NVD CVE import, CVSS parsing, EPSS & CISA KEV synchronization,
documentary exploit reference extraction, asset exposure classification,
correlation, explainable priority scoring, and Flask Risk Dashboard APIs.
"""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from flask import Flask

import security.database as sec_db
from security import bp, init_security
from security.sentinel.asset_registry import register_asset
from security.sentinel.prioritization import (
    calculate_explainable_priority,
    classify_asset_exposure,
    fetch_and_import_nvd_cves,
    get_cve_record,
    get_risk_dashboard,
    import_cves_from_payload,
    list_kev_entries,
    run_prioritization_correlation,
    sync_cisa_kev_catalog,
    sync_epss_scores,
)


class _FakeResp:
    def __init__(self, status_code, payload):
        self.status_code = status_code
        self._payload = payload

    def json(self):
        return self._payload


SAMPLE_NVD_PAYLOAD = {
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2021-44228",
                "published": "2021-12-10T10:15:09.143",
                "descriptions": [
                    {"lang": "en", "value": "Apache Log4j2 JNDI remote code execution vulnerability."}
                ],
                "metrics": {
                    "cvssMetricV31": [
                        {
                            "cvssData": {
                                "version": "3.1",
                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                                "baseScore": 10.0,
                                "baseSeverity": "CRITICAL",
                            }
                        }
                    ]
                },
                "weaknesses": [
                    {"description": [{"lang": "en", "value": "CWE-502"}]}
                ],
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {"criteria": "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"}
                                ]
                            }
                        ]
                    }
                ],
                "references": [
                    {
                        "url": "https://logging.apache.org/log4j/2.x/security.html",
                        "source": "apache",
                        "tags": ["Vendor Advisory"],
                    },
                    {
                        "url": "https://www.exploit-db.com/exploits/50592",
                        "source": "exploit-db",
                        "tags": ["Exploit", "Third Party Advisory"],
                    },
                ],
            }
        },
        {
            "cve": {
                "id": "CVE-2023-99999",
                "published": "2023-05-01T00:00:00",
                "descriptions": [
                    {"lang": "en", "value": "Minor informational issue in nginx debug endpoint."}
                ],
                "metrics": {
                    "cvssMetricV31": [
                        {
                            "cvssData": {
                                "version": "3.1",
                                "vectorString": "CVSS:3.1/AV:L/AC:H/PR:H/UI:N/S:U/C:L/I:N/A:N",
                                "baseScore": 2.9,
                                "baseSeverity": "LOW",
                            }
                        }
                    ]
                },
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {"criteria": "cpe:2.3:a:f5:nginx:1.20.0:*:*:*:*:*:*:*"}
                                ]
                            }
                        ]
                    }
                ],
                "references": [],
            }
        },
    ]
}

SAMPLE_EPSS_PAYLOAD = {
    "status": "OK",
    "status-code": 200,
    "data": [
        {"cve": "CVE-2021-44228", "epss": "0.97565", "percentile": "0.99998", "date": "2026-11-11"},
        {"cve": "CVE-2023-99999", "epss": "0.00210", "percentile": "0.04500", "date": "2026-11-11"},
    ],
}

SAMPLE_KEV_PAYLOAD = {
    "catalogVersion": "2026.11.11",
    "vulnerabilities": [
        {
            "cveID": "CVE-2021-44228",
            "vendorProject": "Apache",
            "product": "Log4j2",
            "vulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability",
            "dateAdded": "2021-12-10",
            "shortDescription": "Apache Log4j2 contains a remote code execution vulnerability.",
            "requiredAction": "Apply updates per vendor instructions.",
            "dueDate": "2021-12-24",
            "knownRansomwareCampaignUse": "Known",
            "cwes": ["CWE-502"],
        }
    ],
}


class Phase1PrioritizationTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig_db_path = sec_db.DB_PATH
        sec_db.DB_PATH = Path(self._tmp.name) / "test_cyberlab.db"
        sec_db.init_db()

        base_dir = Path(__file__).resolve().parent.parent
        self.app = Flask(
            __name__,
            template_folder=str(base_dir / "templates"),
            static_folder=str(base_dir / "static"),
        )
        self.app.config["TESTING"] = True
        self.app.config["SECRET_KEY"] = "test-phase1-secret"
        init_security(self.app)
        self.client = self.app.test_client()

    def tearDown(self):
        sec_db.DB_PATH = self._orig_db_path
        self._tmp.cleanup()

    def test_01_nvd_import_cvss_and_documentary_exploit_extraction(self):
        res = import_cves_from_payload(SAMPLE_NVD_PAYLOAD, source_name="nvd_snapshot")
        self.assertTrue(res["success"])
        self.assertEqual(res["imported_count"], 2)

        log4j = get_cve_record("CVE-2021-44228")
        self.assertIsNotNone(log4j)
        self.assertEqual(log4j["cvss_score"], 10.0)
        self.assertEqual(log4j["cvss_severity"], "CRITICAL")
        self.assertTrue(log4j["has_public_exploit_ref"])
        self.assertIn("CWE-502", log4j["cwes"])
        self.assertTrue(any("Exploit" in (r.get("tags") or []) for r in log4j["exploit_references"]))

        low_cve = get_cve_record("CVE-2023-99999")
        self.assertEqual(low_cve["cvss_score"], 2.9)
        self.assertFalse(low_cve["has_public_exploit_ref"])

    def test_02_live_nvd_epss_kev_sync_and_correlation_ranking(self):
        with patch("security.sentinel.prioritization.requests.get", return_value=_FakeResp(200, SAMPLE_NVD_PAYLOAD)):
            nvd_res = fetch_and_import_nvd_cves(cve_ids=["CVE-2021-44228"])
        self.assertEqual(nvd_res["imported_count"], 2)

        epss_res = sync_epss_scores(epss_payload=SAMPLE_EPSS_PAYLOAD)
        self.assertEqual(epss_res["updated_count"], 2)

        kev_res = sync_cisa_kev_catalog(kev_payload=SAMPLE_KEV_PAYLOAD)
        self.assertEqual(kev_res["synced_count"], 1)
        self.assertEqual(kev_res["matched_catalog_cves"], 1)
        self.assertEqual(len(list_kev_entries()), 1)

        # Register internet-facing production asset running log4j and internal dev asset running nginx
        prod_asset = register_asset(
            name="Portail Client Java",
            asset_type="web_app",
            target="https://app.exemple-entreprise.fr",
            environment="production",
            metadata={"technologies": ["log4j", "spring"], "criticality": "critical"},
        )
        lab_asset = register_asset(
            name="Sandbox Nginx",
            asset_type="web_app",
            target="https://innotech-lab.local",
            environment="lab",
            metadata={"technologies": ["nginx"], "criticality": "low"},
        )

        self.assertEqual(classify_asset_exposure(prod_asset)["exposure_level"], "internet_facing")
        self.assertEqual(classify_asset_exposure(lab_asset)["exposure_level"], "isolated_lab")

        corr = run_prioritization_correlation()
        self.assertTrue(corr["success"])
        self.assertEqual(corr["matched_cves_count"], 2)

        dashboard = get_risk_dashboard()
        risks = dashboard["risks"]
        self.assertEqual(len(risks), 2)
        # Highest priority must be CVE-2021-44228 on internet-facing critical production asset
        top = risks[0]
        self.assertEqual(top["cve_id"], "CVE-2021-44228")
        self.assertEqual(top["priority_tier"], "P1_IMMEDIATE")
        self.assertEqual(top["sla_days"], 2)
        self.assertGreaterEqual(top["priority_score"], 95.0)
        self.assertTrue(top["is_kev"])
        self.assertEqual(len(top["breakdown"]["components"]), 7)

        second = risks[1]
        self.assertEqual(second["cve_id"], "CVE-2023-99999")
        self.assertEqual(second["priority_tier"], "P4_LOW")
        self.assertLess(second["priority_score"], 20.0)

    def test_03_csv_epss_ingestion_and_scoring_determinism(self):
        import_cves_from_payload(SAMPLE_NVD_PAYLOAD)
        csv_data = "#model_version:v2025.03.14,score_date:2026-11-11T00:00:00+0000\ncve,epss,percentile\nCVE-2023-99999,0.45,0.88\n"
        res = sync_epss_scores(csv_text=csv_data)
        self.assertEqual(res["updated_count"], 1)
        rec = get_cve_record("CVE-2023-99999")
        self.assertAlmostEqual(rec["epss_score"], 0.45, places=4)
        score = calculate_explainable_priority(rec, exposure_level="dmz", asset_criticality="high")
        self.assertIn("Score", score["explanation"])
        self.assertEqual(len(score["components"]), 7)

    def test_04_flask_dashboard_endpoints_require_admin_and_work(self):
        # Unauthenticated must be rejected
        unauth = self.client.get("/__sc/security/api/sentinel/prioritization/dashboard")
        self.assertIn(unauth.status_code, (401, 403))

        with self.client.session_transaction() as sess:
            sess["admin"] = True
            sess["admin_username"] = "sec_admin"

        r_imp = self.client.post(
            "/__sc/security/api/sentinel/prioritization/cves/import",
            json={"payload": SAMPLE_NVD_PAYLOAD},
        )
        self.assertEqual(r_imp.status_code, 200)
        self.assertEqual(r_imp.get_json()["imported_count"], 2)

        r_epss = self.client.post(
            "/__sc/security/api/sentinel/prioritization/epss/sync",
            json={"epss_payload": SAMPLE_EPSS_PAYLOAD},
        )
        self.assertEqual(r_epss.status_code, 200)

        r_kev = self.client.post(
            "/__sc/security/api/sentinel/prioritization/kev/sync",
            json={"kev_payload": SAMPLE_KEV_PAYLOAD},
        )
        self.assertEqual(r_kev.status_code, 200)

        r_corr = self.client.post(
            "/__sc/security/api/sentinel/prioritization/correlate",
            json={},
        )
        self.assertEqual(r_corr.status_code, 200)

        r_dash = self.client.get("/__sc/security/api/sentinel/prioritization/dashboard")
        self.assertEqual(r_dash.status_code, 200)
        body = r_dash.get_json()
        self.assertEqual(body["summary"]["cves_in_catalog"], 2)
        self.assertEqual(body["summary"]["kev_open_risks"], 1)

        risk_id = body["risks"][0]["id"]
        r_status = self.client.post(
            f"/__sc/security/api/sentinel/prioritization/risks/{risk_id}/status",
            json={"status": "mitigated"},
        )
        self.assertEqual(r_status.status_code, 200)


if __name__ == "__main__":
    unittest.main()
