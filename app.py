#!/usr/bin/env python3
"""
app.py - Flask Web Backend for SiteCloner SaaS
Handles REST API endpoints, background worker jobs, local live preview servers, and site management.
"""

import sys
import os
import re
import json
import uuid
import shutil
import socket
import threading
import urllib.parse
from datetime import datetime
from pathlib import Path
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
import hmac
from concurrent.futures import ThreadPoolExecutor
from flask import Flask, request, jsonify, render_template, send_file, Response, redirect

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

from cloner import clone_site, free_memory_mb
from jobstore import JobStore
from site_server import resolve, resolve_post, make_server
from studio import init_studio
from store import init_store
from accounts import init_accounts

app = Flask(__name__, template_folder="templates", static_folder="static", static_url_path="/__sc/static")
app.config["TEMPLATES_AUTO_RELOAD"] = True

def _load_secret_key(base_dir: Path) -> str:
    env_key = (os.environ.get("SECRET_KEY") or os.environ.get("FLASK_SECRET_KEY") or "").strip()
    if env_key:
        return env_key
    secret_file = base_dir / "data" / ".flask_secret"
    secret_file.parent.mkdir(parents=True, exist_ok=True)
    import secrets as _secrets
    import time as _time
    for _ in range(20):
        if secret_file.is_file():
            txt = secret_file.read_text(encoding="utf-8").strip()
            if txt:
                return txt
        try:
            fd = os.open(str(secret_file), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try:
                key = _secrets.token_hex(32)
                os.write(fd, key.encode("utf-8"))
                return key
            finally:
                os.close(fd)
        except FileExistsError:
            _time.sleep(0.05)
    return _secrets.token_hex(32)

BASE_DIR = Path(__file__).resolve().parent
app.secret_key = _load_secret_key(BASE_DIR)
CLONED_DIR = Path(os.environ.get("CLONED_DIR") or (BASE_DIR / "cloned_sites"))
MANIFEST_FILE = CLONED_DIR / "manifest.json"

CLONED_DIR.mkdir(parents=True, exist_ok=True)

# Online mode (Render / Hugging Face Spaces / Docker): previews served by Flask itself
ONLINE = bool(
    os.environ.get("RENDER")
    or os.environ.get("SPACE_ID")
    or os.environ.get("IS_CONTAINERIZED")
    or os.environ.get("APP_PASSWORD")
)
APP_USER = os.environ.get("APP_USER", "admin")
APP_PASSWORD = os.environ.get("APP_PASSWORD", "")

_PUBLIC_PREFIXES = (
    "/shop/p/",
    "/shop/success",
    "/shop/webhook",
    "/shop/download/",
    "/shop/media/",
    "/__sc/static/",
    "/preview/",
    "/account/",
)


@app.before_request
def require_auth():
    if not ONLINE:
        return None
    if not APP_PASSWORD:
        return None  # No password configured -> open access
    path = request.path or "/"
    # Public storefront, Stripe webhooks, downloads, static assets and live demos stay accessible
    # while /shop/admin enforces its own Basic Auth (STORE_ADMIN_PASSWORD or APP_PASSWORD).
    if path in ("/shop", "/shop/", "/healthz") or path.startswith(_PUBLIC_PREFIXES):
        return None
    auth = request.authorization
    ok = bool(
        auth and auth.password
        and hmac.compare_digest(auth.username or "", APP_USER)
        and hmac.compare_digest(auth.password, APP_PASSWORD)
    )
    if not ok:
        return Response("Authentification requise", 401, {"WWW-Authenticate": 'Basic realm="SiteCloner"'})
    return None


# In-memory tracking. Jobs live in SQLite (see jobstore.py) so a restart does not lose them and

# every worker of a multi-process deployment reads the same view. Preview servers stay in-process:
# a listening socket cannot be shared between processes, so active_servers is local to the worker
# that started it (see docs: run one web process while previews rely on KEEP-alive local servers).
JOBS_DB = Path(os.environ.get("JOBS_DB") or (BASE_DIR / "data" / "jobs.sqlite"))
jobs = JobStore(JOBS_DB, stale_after=float(os.environ.get("JOBS_STALE_SECONDS", "120")))
jobs.reconcile_stale()
active_servers = {}  # site_id -> {"port": port, "httpd": server_instance, "thread": thread}
_active_procs = {}  # job_id -> subprocess.Popen
_manifest_lock = threading.RLock()
_free_mb = free_memory_mb() or 4096
_is_cloud = bool(os.environ.get("IS_CONTAINERIZED") or os.environ.get("RAILWAY_ENVIRONMENT") or os.environ.get("RENDER"))
_default_workers = 1 if (_is_cloud or _free_mb <= 1024) else min(6, max(2, _free_mb // 1200))
MAX_CONCURRENT_CLONES = max(1, min(6, int(os.environ.get("CLONER_MAX_CONCURRENT_JOBS") or _default_workers)))
_clone_pool = ThreadPoolExecutor(max_workers=MAX_CONCURRENT_CLONES, thread_name_prefix="clone")
app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 86400 if ONLINE else 3600


@app.route("/healthz")
def healthz():
    return Response("ok", status=200, mimetype="text/plain")

def load_manifest():
    with _manifest_lock:
        return _load_manifest_unlocked()


def _load_manifest_unlocked():
    manifest = {}
    if MANIFEST_FILE.exists():
        try:
            with open(MANIFEST_FILE, "r", encoding="utf-8") as f:
                manifest = json.load(f)
        except Exception:
            manifest = {}

    changed = False
    cleaned = {k: v for k, v in manifest.items() if (CLONED_DIR / k).is_dir()}
    if len(cleaned) != len(manifest):
        changed = True
        manifest = cleaned

    for d in CLONED_DIR.iterdir():
        if not d.is_dir():
            continue
        sid = d.name
        if sid not in manifest:
            rep_file = d / "_clone-report.txt"
            url = ""
            pages = 1
            files = 0
            if rep_file.exists():
                txt = rep_file.read_text("utf-8", errors="ignore")
                m_src = re.search(r"Source\s*:\s*(.+)", txt)
                if m_src:
                    url = m_src.group(1).strip()
                m_p = re.search(r"Pages\s*:\s*(\d+)", txt)
                if m_p:
                    pages = int(m_p.group(1))
                m_f = re.search(r"Fichiers\s*:\s*(\d+)", txt)
                if m_f:
                    files = int(m_f.group(1))
            all_files = [f for f in d.rglob("*") if f.is_file()]
            size = sum(f.stat().st_size for f in all_files)
            if not files:
                files = len(all_files)
            title = sid.replace("_", " ").title()
            manifest[sid] = {
                "id": sid,
                "title": title,
                "url": url or ("https://" + sid.split("_")[0]),
                "date": datetime.fromtimestamp(d.stat().st_mtime).strftime("%Y-%m-%d %H:%M"),
                "total_pages": pages,
                "total_files": files,
                "total_size": size,
                "folder": str(d)
            }
            changed = True

    if changed:
        save_manifest(manifest)

    return manifest

def save_manifest(data):
    with _manifest_lock:
        try:
            tmp = MANIFEST_FILE.with_suffix(".tmp")
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
            os.replace(tmp, MANIFEST_FILE)
        except Exception as e:
            print(f"Error saving manifest: {e}")

def find_free_port(start_port=4000, end_port=4999):
    for port in range(start_port, end_port):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex(('127.0.0.1', port)) != 0:
                return port
    return 4050

SITE_COOKIE = "sc_site"


@app.before_request
def serve_active_clone():
    """While a clone is open (cookie), the whole origin belongs to it: root-absolute paths
    and client-side routers (Next.js, Framer, Astro...) then work exactly as on the real site."""
    path = request.path
    if path in ("/__sc/home", "/__sc/", "/shop", "/healthz"):
        return None
    if path.startswith(("/__sc/", "/preview/", "/shop/", "/account/")):
        return None
    sid = request.cookies.get(SITE_COOKIE)
    if not sid or not (CLONED_DIR / sid).is_dir():
        return Response(render_template("home.html"), mimetype="text/html") if request.path == "/" else None
    if request.method not in ("GET", "HEAD"):
        res = resolve_post(CLONED_DIR / sid, request.full_path.rstrip("?"), request.get_data())
        if res:  # recorded data request (GraphQL, JSON API)
            return send_file(str(res[1]), mimetype=res[2])
        return Response(status=204)  # analytics beacons, forms: no backend offline
    out = _send_resolved(CLONED_DIR / sid, request.full_path.rstrip("?"))
    return out if out is not None else (jsonify({"error": "Not found"}), 404)


@app.route("/__sc/home")
def home_page():
    resp = Response(render_template("home.html"), mimetype="text/html")
    resp.delete_cookie(SITE_COOKIE, path="/")
    return resp


@app.route("/__sc/")
def index():
    from store import get_settings
    dl_ok = get_settings().get("downloads_enabled") == "1"
    resp = Response(render_template("index.html", downloads_enabled=dl_ok), mimetype="text/html")
    resp.delete_cookie(SITE_COOKIE, path="/")
    return resp

@app.route("/__sc/api/clone", methods=["POST"])
def start_clone():
    from flask import session as _flask_session
    if not app.config.get("TESTING") and not _flask_session.get("user_id"):
        return jsonify({
            "error": "Crée un compte ou connecte-toi pour cloner un site.",
            "error_code": "AUTH_REQUIRED",
            "login_url": "/account/register?next=/__sc/",
        }), 401
    data = request.get_json() or {}
    url = data.get("url", "").strip()
    if not url:
        return jsonify({"error": "URL is required"}), 400

    crawl_all_pages = bool(data.get("crawl_all_pages", True))
    max_pages = int(data.get("max_pages", 5))
    rea_mode = bool(data.get("rea_mode", False))

    if not url.startswith("http://") and not url.startswith("https://"):
        url = "https://" + url

    job_id = str(uuid.uuid4())[:8]
    domain = urllib.parse.urlparse(url).netloc.replace(":", "_").replace(".", "_")
    site_id = f"{domain}_{job_id}"
    dest_dir = CLONED_DIR / site_id

    owner_uid = _flask_session.get("user_id") or ""
    jobs.create(
        job_id,
        site_id=site_id,
        url=url,
        status="queued",
        payload={"crawl_all_pages": crawl_all_pages, "max_pages": max_pages,
                 "rea_mode": rea_mode, "user_id": owner_uid},
        progress={"current": 0, "total": 1000, "message": "En file d'attente..."},
    )

    def worker():
        import subprocess
        jobs.update(job_id, status="running", progress={"current": 0, "total": 1000, "message": "Démarrage du moteur isolé..."})
        proc = None
        try:
            proc = subprocess.Popen(
                [sys.executable, str(BASE_DIR / "clone_worker.py"), job_id],
                cwd=str(BASE_DIR),
            )
            _active_procs[job_id] = proc
            proc_timeout = 14 * 60 if ONLINE else 28 * 60
            rc = proc.wait(timeout=proc_timeout)
            cur = jobs.get(job_id) or {}
            if cur.get("status") in ("queued", "running"):
                msg = f"Processus interrompu (code {rc}, mémoire serveur probablement insuffisante)."
                jobs.update(job_id, status="failed", error=msg)
        except subprocess.TimeoutExpired:
            if proc:
                try:
                    proc.kill()
                except Exception:
                    pass
            jobs.update(job_id, status="failed", error="Délai maximum de clonage dépassé.")
        except Exception as e:
            jobs.update(job_id, status="failed", error=str(e))
        finally:
            _active_procs.pop(job_id, None)

    _clone_pool.submit(worker)

    return jsonify({"job_id": job_id, "status": "started", "site_id": site_id})

@app.route("/__sc/api/status/<job_id>", methods=["GET"])
def get_status(job_id):
    from flask import session as _flask_session
    job = jobs.get(job_id)
    if not job:
        return jsonify({"error": "Job not found"}), 404
    job_uid = (job.get("payload") or {}).get("user_id") or ""
    cur_uid = _flask_session.get("user_id") or ""
    if not app.config.get("TESTING") and job_uid and job_uid != cur_uid:
        return jsonify({"error": "Accès refusé"}), 403
    return jsonify(job)


@app.route("/__sc/api/jobs", methods=["GET"])
def list_active_jobs():
    from flask import session as _flask_session
    cur_uid = _flask_session.get("user_id") or ""
    if not cur_uid:
        return jsonify({"jobs": []})
    active = [
        j for j in jobs.values(limit=30)
        if j.get("status") in ("queued", "running")
        and (j.get("payload") or {}).get("user_id") == cur_uid
    ]
    return jsonify({"jobs": active})


@app.route("/__sc/api/jobs/<job_id>/cancel", methods=["POST"])
def cancel_job(job_id):
    from flask import session as _flask_session
    job = jobs.get(job_id)
    if not job:
        return jsonify({"error": "Job not found"}), 404
    job_uid = (job.get("payload") or {}).get("user_id") or ""
    cur_uid = _flask_session.get("user_id") or ""
    if not app.config.get("TESTING") and job_uid and job_uid != cur_uid:
        return jsonify({"error": "Accès refusé"}), 403
    proc = _active_procs.pop(job_id, None)
    if proc:
        try:
            proc.kill()
        except Exception:
            pass
    jobs.update(job_id, status="failed", error="Clonage annulé par l'utilisateur.")
    return jsonify({"status": "cancelled"})

@app.route("/__sc/api/sites", methods=["GET"])
def list_sites():
    from flask import session as _flask_session
    cur_uid = _flask_session.get("user_id") or ""
    mine_only = request.args.get("mine") == "1"
    manifest = load_manifest()
    sites = [m for m in manifest.values() if (CLONED_DIR / m.get("id", "")).is_dir()]
    if mine_only and cur_uid:
        sites = [m for m in sites if (m.get("user_id") or "") == cur_uid]
    elif mine_only and ONLINE:
        sites = []
    running = jobs.running_site_ids()
    # Add active server port if running
    for s in sites:
        sid = s.get("id")
        # the cloner writes _map.json last: a clone without it was interrupted (server stopped, crash...)
        s["incomplete"] = sid not in running and not (CLONED_DIR / sid / "_map.json").exists()
        thumbs_dir = CLONED_DIR / sid / "_studio" / "thumbs"
        s["has_cover"] = thumbs_dir.is_dir() and any(thumbs_dir.glob("*.jpg"))
        s["has_rea"] = (CLONED_DIR / sid / "_rea" / "rea-report.json").is_file()
        if sid in active_servers:
            s["active_port"] = active_servers[sid]["port"]
        else:
            s["active_port"] = None
    return jsonify({"sites": sites})

def _send_resolved(dest_dir, raw_path):
    res = resolve(dest_dir, raw_path)
    if res is None:
        return None
    if res[0] == "redirect":
        return Response(status=302, headers={"Location": res[1]})
    _, f, ctype = res
    if "text/html" in ctype and ONLINE:
        try:
            content = f.read_text(encoding="utf-8", errors="ignore")
            if "</body>" in content and "/__sc/" not in content:
                badge = (
                    '<div style="position:fixed;bottom:16px;left:16px;z-index:999999;'
                    'background:rgba(9,10,15,0.88);backdrop-filter:blur(10px);border:1px solid rgba(99,102,241,0.5);'
                    'padding:8px 16px;border-radius:24px;font-family:sans-serif;font-size:12px;box-shadow:0 6px 20px rgba(0,0,0,0.6);">'
                    '<a href="/__sc/" style="color:#818cf8;text-decoration:none;font-weight:700;display:flex;align-items:center;gap:6px;">'
                    '⚡ SiteCloner &bull; <span style="color:#f8fafc;font-weight:500;">&larr; Cloneur</span></a></div>'
                )
                content = content.replace("</body>", f"{badge}</body>", 1)
                resp = Response(content, mimetype="text/html")
                resp.headers["Cross-Origin-Resource-Policy"] = "cross-origin"
                resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
                resp.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
                return resp
        except Exception:
            pass
    max_age = 0 if "text/html" in ctype else 31536000
    resp = send_file(str(f), mimetype=ctype.split(";")[0], conditional=True, max_age=max_age)
    resp.headers["Cross-Origin-Resource-Policy"] = "cross-origin"
    if "text/html" in ctype or "javascript" in ctype:
        resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        resp.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
    return resp

@app.route("/preview/<site_id>/", defaults={"filename": ""})
@app.route("/preview/<site_id>/<path:filename>")
def preview_site(site_id, filename):
    if not (CLONED_DIR / site_id).is_dir():
        return jsonify({"error": "Site not found"}), 404
    target = "/" + filename
    if request.query_string:
        target += "?" + request.query_string.decode("utf-8", "ignore")
    resp = redirect(target)
    is_https = request.is_secure or request.headers.get("X-Forwarded-Proto") == "https"
    resp.set_cookie(SITE_COOKIE, site_id, path="/", samesite="Lax", secure=is_https)
    return resp

@app.route("/__sc/api/sites/<site_id>/serve", methods=["POST"])
def serve_site(site_id):
    dest_dir = CLONED_DIR / site_id
    if not dest_dir.exists():
        return jsonify({"error": "Site directory not found"}), 404

    if ONLINE:
        return jsonify({"url": f"/preview/{site_id}/"})

    # Already running?
    if site_id in active_servers:
        port = active_servers[site_id]["port"]
        return jsonify({"port": port, "url": f"http://localhost:{port}"})

    port = find_free_port()

    try:
        httpd = make_server(dest_dir, port)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()

        active_servers[site_id] = {
            "port": port,
            "httpd": httpd,
            "thread": thread
        }
        return jsonify({"port": port, "url": f"http://localhost:{port}"})
    except Exception as e:
        return jsonify({"error": f"Failed to start server: {str(e)}"}), 500

@app.route("/__sc/api/sites/<site_id>/stop", methods=["POST"])
def stop_serve(site_id):
    if site_id in active_servers:
        srv = active_servers.pop(site_id)
        try:
            srv["httpd"].shutdown()
        except Exception:
            pass
        return jsonify({"status": "stopped"})
    return jsonify({"status": "not_running"})

@app.route("/__sc/api/sites/<site_id>/download", methods=["GET"])
def download_zip(site_id):
    from store import get_settings
    if get_settings().get("downloads_enabled") != "1":
        return jsonify({"error": "Le téléchargement du code est désactivé pour le moment."}), 403
    dest_dir = CLONED_DIR / site_id
    if not dest_dir.exists():
        return jsonify({"error": "Site not found"}), 404

    final_zip = CLONED_DIR / f"{site_id}.zip"
    if not final_zip.exists() or final_zip.stat().st_mtime < dest_dir.stat().st_mtime:
        zip_path = CLONED_DIR / f"{site_id}"
        shutil.make_archive(str(zip_path), "zip", str(dest_dir))
    return send_file(final_zip, as_attachment=True, download_name=f"{site_id}.zip")

@app.route("/__sc/api/sites/<site_id>", methods=["DELETE"])
def delete_site(site_id):
    # Stop if running
    if site_id in active_servers:
        stop_serve(site_id)

    dest_dir = CLONED_DIR / site_id
    if dest_dir.exists():
        try:
            # long-path prefix: cloned assets can have paths longer than Windows' 260-char limit
            shutil.rmtree("\\\\?\\" + str(dest_dir.resolve()) if os.name == "nt" else dest_dir)
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    zip_file = CLONED_DIR / f"{site_id}.zip"
    if zip_file.exists():
        zip_file.unlink(missing_ok=True)

    manifest = load_manifest()
    if site_id in manifest:
        del manifest[site_id]
        save_manifest(manifest)

    return jsonify({"status": "deleted"})

@app.route("/__sc/api/sites/<site_id>/publish", methods=["POST"])
def publish_github(site_id):
    from store import get_settings
    if get_settings().get("downloads_enabled") != "1":
        return jsonify({"error": "L'export du code est désactivé pour le moment."}), 403
    dest_dir = CLONED_DIR / site_id
    if not dest_dir.exists():
        return jsonify({"error": "Site directory not found"}), 404

    data = request.get_json() or {}
    repo_name = data.get("repo_name", site_id).replace("_", "-")

    try:
        import subprocess
        # Initialize git if needed
        subprocess.run(["git", "init"], cwd=str(dest_dir), check=False)
        subprocess.run(["git", "branch", "-M", "main"], cwd=str(dest_dir), check=False)
        subprocess.run(["git", "add", "."], cwd=str(dest_dir), check=False)
        subprocess.run(["git", "commit", "-m", f"Publish {repo_name}"], cwd=str(dest_dir), check=False)

        # Create repo and push via gh cli
        gh = shutil.which("gh") or "C:\\Program Files\\GitHub CLI\\gh.exe"
        if not shutil.which("gh") and not os.path.exists(gh):
            return jsonify({"error": "GitHub CLI indisponible sur ce serveur : utilise le bouton ZIP."}), 501
        cmd = [gh, "repo", "create", repo_name, "--public", "--source=.", "--remote=origin", "--push", "--confirm"]
        res = subprocess.run(cmd, cwd=str(dest_dir), capture_output=True, text=True)
        if res.returncode != 0 and "already exists" not in res.stderr:
            return jsonify({"error": res.stderr or res.stdout or "Erreur lors de la création GitHub"}), 500

        # Retrieve repo URL
        view_cmd = [gh, "repo", "view", repo_name, "--json", "url", "-q", ".url"]
        view_res = subprocess.run(view_cmd, cwd=str(dest_dir), capture_output=True, text=True)
        repo_url = view_res.stdout.strip() or f"https://github.com/{repo_name}"
        return jsonify({"success": True, "repo_url": repo_url})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

init_studio(app, CLONED_DIR=CLONED_DIR, find_free_port=find_free_port)
init_accounts(app)
init_store(
    app,
    get_sites=load_manifest,
    get_jobs=lambda: jobs.values(limit=50),
    get_active_servers=lambda: active_servers,
    cloned_dir=CLONED_DIR,
)
app.config.setdefault("SESSION_COOKIE_HTTPONLY", True)
app.config.setdefault("SESSION_COOKIE_SAMESITE", "Lax")
if ONLINE or os.environ.get("PUBLIC_URL", "").startswith("https://"):
    app.config["SESSION_COOKIE_SECURE"] = True

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 0))
    if not port:
        for p in (5050, 5000, 5500, 8080):
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.bind(("0.0.0.0", p))
                    port = p
                    break
            except Exception:
                continue
        if not port:
            port = find_free_port(5000, 6000)

    print(f"[SiteCloner] starting on http://localhost:{port} ...")
    app.run(host="0.0.0.0", port=port, debug=False, threaded=True)
