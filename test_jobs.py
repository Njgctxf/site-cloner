#!/usr/bin/env python3
"""Tests for the persistent clone-job store (jobstore.py) and its use by the Flask app."""

import os
import shutil
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
os.environ.setdefault("SENTINEL_DATA_DIR", str(ROOT / "data"))

from jobstore import JobStore  # noqa: E402


class JobStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sc-jobs-")
        self.path = Path(self.tmp) / "jobs.sqlite"
        self.store = JobStore(self.path)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_create_and_read(self):
        self.store.create("j1", site_id="example_com_1", url="https://example.com",
                          payload={"max_pages": 5})
        job = self.store.get("j1")
        self.assertIsNotNone(job)
        self.assertEqual(job["status"], "running")
        self.assertEqual(job["site_id"], "example_com_1")
        self.assertEqual(job["payload"]["max_pages"], 5)
        self.assertIn("j1", self.store)
        self.assertEqual(len(self.store), 1)

    def test_update_status_and_progress(self):
        self.store.create("j1", "s", "u")
        self.assertTrue(self.store.update("j1", progress={"current": 3, "total": 10, "message": "Page 3"}))
        self.assertTrue(self.store.update("j1", status="completed", result={"success": True}))
        job = self.store.get("j1")
        self.assertEqual(job["status"], "completed")
        self.assertEqual(job["progress"]["current"], 3)
        self.assertTrue(job["result"]["success"])
        self.assertEqual(self.store.counts().get("completed"), 1)

    def test_survives_process_restart(self):
        """The point of the change: a new process must see the jobs of the previous one."""
        self.store.create("j1", "s", "u")
        self.store.update("j1", status="completed", result={"ok": True})
        reopened = JobStore(self.path)
        self.assertEqual(reopened.get("j1")["status"], "completed")

    def test_values_is_oldest_first_so_admin_can_reverse(self):
        for i in range(3):
            self.store.create(f"j{i}", "s", "u")
            time.sleep(0.01)
        self.assertEqual([j["job_id"] for j in self.store.values()], ["j0", "j1", "j2"])

    def test_delete_and_missing_key(self):
        self.store.create("j1", "s", "u")
        del self.store["j1"]
        self.assertNotIn("j1", self.store)
        with self.assertRaises(KeyError):
            del self.store["j1"]

    def test_reconcile_marks_abandoned_running_job_as_interrupted(self):
        self.store.create("j1", "s", "u")
        with sqlite3.connect(str(self.path)) as conn:
            conn.execute("UPDATE clone_jobs SET updated_at = ?", (time.time() - 3600,))
        self.assertEqual(self.store.reconcile_stale(), 1)
        job = self.store.get("j1")
        self.assertEqual(job["status"], "interrupted")
        self.assertTrue(job["error"])

    def test_reconcile_leaves_fresh_running_job_alone(self):
        """A second worker starting up must never steal a job a live worker is running."""
        self.store.create("j1", "s", "u")
        self.assertEqual(self.store.reconcile_stale(), 0)
        self.assertEqual(self.store.get("j1")["status"], "running")


class FlaskJobApiTests(unittest.TestCase):
    """The HTTP API must read the persisted store, not a per-process dict."""

    def setUp(self):
        import app as sc_app
        self.flask_app = sc_app.app
        self.tmp = tempfile.mkdtemp(prefix="sc-api-jobs-")
        self._old_store = sc_app.jobs
        sc_app.jobs = JobStore(Path(self.tmp) / "jobs.sqlite")
        sc_app.jobs.create("abc12345", "example_com_abc", "https://example.com")
        self.client = self.flask_app.test_client()

    def tearDown(self):
        import app as sc_app
        sc_app.jobs = self._old_store
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_status_endpoint_reads_persisted_job(self):
        resp = self.client.get("/__sc/api/status/abc12345")
        self.assertEqual(resp.status_code, 200)
        body = resp.get_json()
        self.assertEqual(body["site_id"], "example_com_abc")
        self.assertEqual(body["status"], "running")

    def test_unknown_job_is_404(self):
        self.assertEqual(self.client.get("/__sc/api/status/unknown1").status_code, 404)

    def test_app_uses_the_persistent_store(self):
        import app as sc_app
        self.assertIsInstance(sc_app.jobs, JobStore)


if __name__ == "__main__":
    unittest.main()
