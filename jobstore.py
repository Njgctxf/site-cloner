#!/usr/bin/env python3
"""
jobstore.py - Persistent, process-safe storage for clone jobs.

Clone jobs used to live in a plain dict (`jobs = {}`): a restart lost every job, and behind
gunicorn with more than one worker `/__sc/api/status/<id>` answered 404 whenever the request
landed on a worker that had not started the clone. Jobs now live in SQLite, next to the rest of
the application state, so every process reads the same view and a crash leaves a trace instead
of an empty dict.

The store deliberately exposes the small part of the mapping interface the existing call sites
use (`values()`, `get()`, `in`, `len()`, `del`), so the read paths did not have to change.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

SCHEMA = """
CREATE TABLE IF NOT EXISTS clone_jobs (
    id          TEXT PRIMARY KEY,
    site_id     TEXT NOT NULL,
    url         TEXT NOT NULL,
    status      TEXT NOT NULL,
    payload     TEXT NOT NULL DEFAULT '{}',
    progress    TEXT NOT NULL DEFAULT '{}',
    result      TEXT,
    error       TEXT,
    created_at  REAL NOT NULL,
    updated_at  REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS clone_jobs_status  ON clone_jobs(status);
CREATE INDEX IF NOT EXISTS clone_jobs_created ON clone_jobs(created_at);
"""

# A job whose row has not moved for this long is considered abandoned by a dead process.
STALE_AFTER_SECONDS = 120


def _dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, default=str)


def _loads(raw: Optional[str], default: Any = None) -> Any:
    if raw is None or raw == "":
        return default
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return default


class JobStore:
    """SQLite-backed clone job store. Safe to share between threads and processes."""

    def __init__(self, path: Path | str, stale_after: float = STALE_AFTER_SECONDS):
        self.path = Path(path)
        self.stale_after = stale_after
        self._lock = threading.Lock()
        self._last_reconcile = 0.0
        self._init_db()

    # ---------- plumbing ----------
    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 30000")
        return conn

    def _init_db(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock, self._connect() as conn:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript(SCHEMA)

    @staticmethod
    def _row_to_job(row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "job_id": row["id"],
            "site_id": row["site_id"],
            "url": row["url"],
            "status": row["status"],
            "payload": _loads(row["payload"], {}),
            "progress": _loads(row["progress"], {"current": 0, "total": 1, "message": ""}),
            "result": _loads(row["result"]),
            "error": row["error"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    # ---------- writes ----------
    def create(self, job_id: str, site_id: str, url: str, payload: Optional[Dict[str, Any]] = None,
               status: str = "running", progress: Optional[Dict[str, Any]] = None) -> None:
        now = time.time()
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO clone_jobs"
                " (id, site_id, url, status, payload, progress, result, error, created_at, updated_at)"
                " VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?)",
                (job_id, site_id, url, status, _dumps(payload or {}),
                 _dumps(progress or {"current": 0, "total": 10, "message": ""}), now, now),
            )

    def update(self, job_id: str, **fields: Any) -> bool:
        """Update status/progress/result/error for one job. Unknown keys are ignored."""
        allowed = {"status", "progress", "result", "error", "payload"}
        sets, values = [], []
        for key, value in fields.items():
            if key not in allowed:
                continue
            column = "id" if key == "job_id" else key
            if key in ("progress", "result", "payload"):
                values.append(_dumps(value))
            else:
                values.append(value)
            sets.append(f"{column} = ?")
        if not sets:
            return False
        values.extend([time.time(), job_id])
        with self._lock, self._connect() as conn:
            cur = conn.execute(f"UPDATE clone_jobs SET {', '.join(sets)}, updated_at = ? WHERE id = ?", values)
            return cur.rowcount > 0

    def delete(self, job_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM clone_jobs WHERE id = ?", (job_id,))
            return cur.rowcount > 0

    def prune(self, keep: int = 500) -> int:
        """Keep the newest `keep` jobs (finished ones only); protects the table from growing forever."""
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM clone_jobs WHERE status != 'running' AND id NOT IN"
                " (SELECT id FROM clone_jobs ORDER BY created_at DESC LIMIT ?)", (keep,))
            return cur.rowcount

    # ---------- reads ----------
    def get(self, job_id: str) -> Optional[Dict[str, Any]]:
        self._maybe_reconcile()
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM clone_jobs WHERE id = ?", (job_id,)).fetchone()
        return self._row_to_job(row) if row else None

    def values(self, limit: int = 500) -> List[Dict[str, Any]]:
        """Jobs oldest first, so the admin view can reverse the list to show the newest on top."""
        self._maybe_reconcile()
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM clone_jobs ORDER BY created_at ASC LIMIT ?", (limit,)).fetchall()
        return [self._row_to_job(r) for r in rows]

    def running_site_ids(self) -> set:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT DISTINCT site_id FROM clone_jobs WHERE status = 'running'").fetchall()
        return {r["site_id"] for r in rows}

    def counts(self) -> Dict[str, int]:
        with self._connect() as conn:
            rows = conn.execute("SELECT status, COUNT(*) AS n FROM clone_jobs GROUP BY status").fetchall()
        return {r["status"]: r["n"] for r in rows}

    # ---------- mapping compatibility (existing read paths use these) ----------
    def __contains__(self, job_id: object) -> bool:
        return self.get(str(job_id)) is not None

    def __len__(self) -> int:
        with self._connect() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM clone_jobs").fetchone()[0])

    def __delitem__(self, job_id: str) -> None:
        if not self.delete(job_id):
            raise KeyError(job_id)

    # ---------- crash recovery ----------
    def reconcile_stale(self, stale_after: Optional[float] = None) -> int:
        """Mark jobs abandoned by a dead process as 'interrupted' instead of letting them look alive.

        Rows are only touched after `stale_after` seconds without an update, so a second gunicorn
        worker starting up never steals the jobs a live worker is running (the clone updates its
        row at least every few seconds from the progress heartbeat).
        """
        cutoff = time.time() - (self.stale_after if stale_after is None else stale_after)
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "UPDATE clone_jobs SET status = 'interrupted',"
                " error = COALESCE(error, 'Le processus a redémarré pendant ce job.'), updated_at = ?"
                " WHERE status IN ('queued', 'running') AND updated_at < ?",
                (time.time(), cutoff))
            self._last_reconcile = time.time()
            return cur.rowcount

    def _maybe_reconcile(self) -> None:
        if time.time() - self._last_reconcile < 30:
            return
        try:
            self.reconcile_stale()
        except Exception:
            pass
