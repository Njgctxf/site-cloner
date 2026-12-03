#!/usr/bin/env python3
"""
clone_worker.py - Exécute un job de clonage dans un processus isolé.
Évite toute contention du GIL Python et libère 100% de la RAM Chromium en fin de job,
gardant le serveur web Gunicorn parfaitement fluide pendant les clonages.
"""

import json
import os
import sys
import urllib.parse
from datetime import datetime
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

if not os.environ.get("CLONER_MAX_RUN_SECONDS") and (os.environ.get("IS_CONTAINERIZED") or os.environ.get("RAILWAY_ENVIRONMENT") or os.environ.get("RENDER")):
    os.environ["CLONER_MAX_RUN_SECONDS"] = "420"

from cloner import clone_site
from jobstore import JobStore

BASE_DIR = Path(__file__).resolve().parent
CLONED_DIR = Path(os.environ.get("CLONED_DIR") or (BASE_DIR / "cloned_sites"))
MANIFEST_FILE = CLONED_DIR / "manifest.json"
JOBS_DB = Path(os.environ.get("JOBS_DB") or (BASE_DIR / "data" / "jobs.sqlite"))


def _save_manifest_entry(site_id: str, entry: dict) -> None:
    CLONED_DIR.mkdir(parents=True, exist_ok=True)
    manifest = {}
    if MANIFEST_FILE.is_file():
        try:
            manifest = json.loads(MANIFEST_FILE.read_text(encoding="utf-8"))
        except Exception:
            manifest = {}
    manifest[site_id] = entry
    tmp = MANIFEST_FILE.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, MANIFEST_FILE)


def main() -> int:
    if len(sys.argv) < 2:
        return 2
    job_id = sys.argv[1].strip()
    jobs = JobStore(JOBS_DB, stale_after=float(os.environ.get("JOBS_STALE_SECONDS", "120")))
    job = jobs.get(job_id)
    if not job:
        return 1

    url = job["url"]
    site_id = job["site_id"]
    payload = job.get("payload") or {}
    crawl_all_pages = bool(payload.get("crawl_all_pages", True))
    max_pages = int(payload.get("max_pages", 5))
    rea_mode = bool(payload.get("rea_mode", False))
    owner_uid = payload.get("user_id") or ""
    dest_dir = CLONED_DIR / site_id
    domain = urllib.parse.urlparse(url).netloc.replace(":", "_").replace(".", "_")

    jobs.update(
        job_id,
        status="running",
        progress={"current": 0, "total": 1000, "message": "Initialisation du pipeline de clonage..."},
    )

    def update_progress(current, total, message):
        jobs.update(job_id, progress={"current": current, "total": total, "message": message})

    try:
        res = clone_site(
            url,
            dest_dir,
            crawl_all_pages=crawl_all_pages,
            max_pages=max_pages,
            progress_callback=update_progress,
            rea_mode=rea_mode,
        )
        if res.get("success"):
            if int(res.get("total_files", 0) or 0) == 0 and int(res.get("total_size", 0) or 0) == 0:
                jobs.update(
                    job_id,
                    status="failed",
                    error="Aucun fichier récupéré (site protégé ou mémoire serveur insuffisante).",
                )
                return 0
            _save_manifest_entry(
                site_id,
                {
                    "id": site_id,
                    "title": res.get("title") or domain,
                    "url": url,
                    "date": datetime.now().strftime("%Y-%m-%d %H:%M"),
                    "total_pages": res.get("total_pages", 1),
                    "total_files": res.get("total_files", 0),
                    "total_size": res.get("total_size", 0),
                    "has_rea": bool(res.get("has_rea")),
                    "user_id": owner_uid,
                    "folder": str(dest_dir),
                },
            )
            try:
                from flask import Flask
                from store import init_store, sync_all_cloned_sites_to_store

                mini = Flask(__name__)
                init_store(
                    mini,
                    get_sites=lambda: json.loads(MANIFEST_FILE.read_text(encoding="utf-8"))
                    if MANIFEST_FILE.is_file()
                    else {},
                    cloned_dir=CLONED_DIR,
                )
                with mini.app_context():
                    sync_all_cloned_sites_to_store()
            except Exception:
                pass
            jobs.update(job_id, status="completed", result=res)
        else:
            jobs.update(job_id, status="failed", error=res.get("error", "Unknown error"))
    except Exception as exc:
        jobs.update(job_id, status="failed", error=str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
