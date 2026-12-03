"""
security - CyberLab, the SOC & security-audit module of SiteCloner (from the CyberLab-SOC-Platform project).
SOC dashboard, defensive scanner (security headers, cookies, exposed files) restricted to authorized hosts,
OWASP attack simulations with their remediation in a sandboxed lab, learning modules and printable audit reports.
Mounted by app.py (init_security) under /__sc/security.
"""

import json
import urllib.parse
from datetime import datetime
from functools import wraps
from typing import Optional

from flask import Blueprint, jsonify, render_template, request, session, redirect

from .database import (
    get_connection, init_db, log_event, seed_lab_data,
    add_pending_domain, list_domains, get_domain_record,
    mark_domain_as_verified, delete_domain_record,
    add_scheduled_audit, list_scheduled_audits, toggle_scheduled_audit, delete_scheduled_audit,
    create_security_api_key, list_security_api_keys, validate_security_api_key, revoke_security_api_key,
    add_admin_private_domain, list_admin_private_domains, get_admin_private_domain,
    verify_admin_private_domain, update_admin_private_domain_config, delete_admin_private_domain,
    is_admin_private_domain_authorized, compare_scans, save_scan
)
from .domain_verifier import generate_challenge_token, normalize_domain, verify_domain_ownership
from .scanner import scan_target
from .simulations import LAB_STATE, SCENARIOS, execute_simulation
from .ci_cd import generate_github_actions_workflow, generate_gitlab_ci_yaml
from .dast_engine import audit_sqli_advanced_differential, deep_crawl_surface

BASE = "/__sc/security"
bp = Blueprint("security", __name__, url_prefix=BASE)


def self_protect_check(req) -> dict:
    """Ultron protects its own host app the exact same way it protects any
    external site/app/tool that installs its agent - same detection, same
    learning, same blocklist. Called from app.py's before_request, in-process
    (no API key hop needed: it's the same process protecting itself)."""
    from .sentinel.realtime import ingest_request_event
    body = ""
    try:
        if req.method in ("POST", "PUT", "PATCH") and (req.content_length or 0) < 50000:
            body = req.get_data(as_text=True, parse_form_data=False) or ""
    except Exception:
        body = ""
    return ingest_request_event(
        domain=req.host or "ultron_self",
        source_ip=req.remote_addr or "unknown",
        method=req.method,
        path=req.path,
        query_string=(req.query_string or b"").decode("utf-8", errors="replace"),
        body=body[:4000],
        headers=dict(req.headers)
    )


def lab_url():
    """The sandboxed practice target ("InnoTech" intranet) served by this module."""
    return request.host_url.rstrip("/") + BASE + "/lab"


@bp.app_context_processor
def _ctx():
    return {"SEC_BASE": BASE}


# --- web pages ---

@bp.route("/")
def index():
    return render_template("security/index.html", lab_url=lab_url(), target=request.args.get("target", ""))


@bp.route("/lab")
def lab_home():
    return render_template("security/lab.html", mode=LAB_STATE["mode"])


# --- verified domains management ---

@bp.route("/api/domains", methods=["GET"])
def get_domains():
    return jsonify({"domains": list_domains()})


@bp.route("/api/domains", methods=["POST"])
def register_domain():
    data = request.get_json(silent=True) or {}
    raw_domain = data.get("domain", "")
    method = data.get("verification_method", "dns_txt")
    clean = normalize_domain(raw_domain)

    if not clean or "." not in clean:
        return jsonify({"error": "Nom de domaine invalide (ex: entreprise.com ou app.entreprise.com)."}), 400

    token = generate_challenge_token()
    rec = add_pending_domain(clean, token, method)
    log_event("DOMAIN_ENROLLED", "INFO", "DOMAIN_MGR", f"Domaine '{clean}' enregistré en attente de validation.")

    return jsonify({
        "success": True,
        "domain": rec,
        "instructions": {
            "dns_txt": {
                "record_name": f"_sc-audit.{clean}",
                "record_type": "TXT",
                "value": token,
                "description": f"Créez un enregistrement DNS TXT nommé _sc-audit.{clean} avec la valeur exacte '{token}'."
            },
            "http_file": {
                "url": f"https://{clean}/.well-known/security-audit-challenge.txt",
                "content": token,
                "description": f"Créez un fichier texte public à l'adresse https://{clean}/.well-known/security-audit-challenge.txt contenant uniquement '{token}'."
            }
        }
    })


@bp.route("/api/domains/<int:domain_id>/verify", methods=["POST"])
def verify_domain_endpoint(domain_id):
    conn = get_connection()
    c = conn.cursor()
    c.execute("SELECT * FROM verified_domains WHERE id = ?", (domain_id,))
    row = c.fetchone()
    conn.close()

    if not row:
        return jsonify({"error": "Domaine introuvable"}), 404

    domain_data = dict(row)
    domain_name = domain_data["domain"]
    token = domain_data["verification_token"]
    method = (request.get_json(silent=True) or {}).get("method") or domain_data.get("verification_method") or "auto"

    log_event("DOMAIN_VERIFICATION_ATTEMPT", "INFO", "DOMAIN_MGR", f"Tentative de vérification ({method}) sur '{domain_name}'")
    result = verify_domain_ownership(domain_name, token, method=method)

    if result.get("success"):
        mark_domain_as_verified(domain_name, result.get("method", method))
        log_event("DOMAIN_VERIFIED", "INFO", "DOMAIN_MGR", f"Propriété de '{domain_name}' confirmée avec succès via {result.get('method')}.")
        return jsonify({
            "success": True,
            "message": result.get("message", "Domaine vérifié avec succès ! Les audits sont désormais autorisés."),
            "verified_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        })
    else:
        log_event("DOMAIN_VERIFICATION_FAILED", "WARN", "DOMAIN_MGR", f"Échec de validation sur '{domain_name}': {result.get('error')}")
        return jsonify({
            "success": False,
            "error": result.get("error", "Échec de vérification du domaine. Vérifiez la configuration DNS ou le fichier HTTP challenge.")
        }), 400


@bp.route("/api/domains/<int:domain_id>", methods=["DELETE"])
def remove_domain_endpoint(domain_id):
    conn = get_connection()
    c = conn.cursor()
    c.execute("SELECT domain FROM verified_domains WHERE id = ?", (domain_id,))
    row = c.fetchone()
    conn.close()

    if not row:
        return jsonify({"error": "Domaine introuvable"}), 404

    domain_name = row["domain"]
    delete_domain_record(domain_id)
    log_event("DOMAIN_REVOKED", "WARN", "DOMAIN_MGR", f"Autorisation d'audit révoquée pour le domaine '{domain_name}'.")
    return jsonify({"success": True, "message": f"Domaine {domain_name} supprimé avec succès."})


# --- scheduled audits ---

@bp.route("/api/schedules", methods=["GET"])
def get_schedules():
    return jsonify({"schedules": list_scheduled_audits()})


@bp.route("/api/schedules", methods=["POST"])
def create_schedule():
    data = request.get_json(silent=True) or {}
    domain = (data.get("domain") or "").strip().lower()
    target_url = (data.get("target_url") or "").strip()
    frequency = data.get("frequency", "weekly")

    if not target_url:
        return jsonify({"error": "L'URL cible est requise"}), 400

    # Ensure target domain is authorized
    parsed = urllib.parse.urlparse(target_url)
    hostname = (parsed.hostname or "").lower()
    from .database import is_domain_authorized
    if not is_domain_authorized(hostname):
        return jsonify({"error": f"Le domaine '{hostname}' n'a pas été préalablement vérifié."}), 400

    sched_id = add_scheduled_audit(hostname, target_url, frequency)
    log_event("SCHEDULE_CREATED", "INFO", "SCHEDULER", f"Surveillance planifiée créée pour {target_url} (fréquence: {frequency}).")
    return jsonify({"success": True, "schedule_id": sched_id, "message": f"Surveillance {frequency} activée pour {target_url}."})


@bp.route("/api/schedules/<int:audit_id>/toggle", methods=["POST"])
def toggle_schedule(audit_id):
    data = request.get_json(silent=True) or {}
    is_active = 1 if data.get("is_active", True) else 0
    toggle_scheduled_audit(audit_id, is_active)
    state_str = "activée" if is_active else "mise en pause"
    log_event("SCHEDULE_TOGGLED", "INFO", "SCHEDULER", f"Surveillance #{audit_id} {state_str}.")
    return jsonify({"success": True, "is_active": is_active})


@bp.route("/api/schedules/<int:audit_id>", methods=["DELETE"])
def remove_schedule(audit_id):
    delete_scheduled_audit(audit_id)
    log_event("SCHEDULE_DELETED", "INFO", "SCHEDULER", f"Surveillance #{audit_id} supprimée.")
    return jsonify({"success": True})


# --- SOC overview & metrics ---

@bp.route("/api/overview")
def get_overview():
    conn = get_connection()
    c = conn.cursor()
    c.execute("SELECT COUNT(*) as total_scans FROM scans")
    total_scans = c.fetchone()["total_scans"]
    c.execute("SELECT SUM(critical_count) as crit, SUM(high_count) as hi, SUM(medium_count) as med, SUM(low_count) as lo FROM scans")
    row = c.fetchone()
    vuln_stats = {"critical": row["crit"] or 0, "high": row["hi"] or 0, "medium": row["med"] or 0, "low": row["lo"] or 0}
    total_vulns = sum(vuln_stats.values())
    c.execute("SELECT COUNT(*) as total_sims FROM simulations_history")
    total_sims = c.fetchone()["total_sims"]
    c.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 10")
    recent_logs = [dict(r) for r in c.fetchall()]
    c.execute("SELECT * FROM simulations_history ORDER BY id DESC LIMIT 5")
    recent_sims = [dict(r) for r in c.fetchall()]
    conn.close()

    if total_vulns == 0:
        overall_risk, risk_color, posture_score = "FAIBLE", "#10b981", 95
    elif vuln_stats["critical"] > 0:
        overall_risk, risk_color, posture_score = "CRITIQUE", "#ef4444", 35
    elif vuln_stats["high"] > 0:
        overall_risk, risk_color, posture_score = "ÉLEVÉ", "#f97316", 55
    else:
        overall_risk, risk_color, posture_score = "MODÉRÉ", "#eab308", 75

    return jsonify({
        "metrics": {"total_scans": total_scans, "total_vulnerabilities": total_vulns, "total_simulations": total_sims,
                    "overall_risk": overall_risk, "risk_color": risk_color, "posture_score": posture_score},
        "vuln_distribution": vuln_stats,
        "lab_status": {"mode": LAB_STATE["mode"], "waf_enabled": LAB_STATE["waf_enabled"], "target": lab_url(),
                       "is_authorized": True, "last_reset": LAB_STATE["last_reset"]},
        "recent_logs": recent_logs,
        "recent_simulations": recent_sims,
    })


# --- security scanner ---

@bp.route("/api/scan", methods=["POST"])
def run_scan():
    from .plans import (
        check_and_authorize_scan,
        get_user_plan_status,
        record_scan_usage,
    )

    req_json = request.get_json(silent=True) or {}
    target_url = (req_json.get("target_url") or "").strip()
    user_b_headers = req_json.get("user_b_headers")
    categories = req_json.get("categories")  # optional list of category keys; None = clamp to plan

    if not target_url:
        return jsonify({"error": "L'URL cible est requise"}), 400

    user_id = get_current_user_id()
    is_admin = bool(session.get("admin"))
    gate = check_and_authorize_scan(
        user_id=user_id,
        target_url=target_url,
        requested_categories=categories,
        is_admin=is_admin,
    )
    if not gate["allowed"]:
        log_event("SCAN_QUOTA_BLOCKED", "WARN", "PLAN_MGR", f"Audit refuse sur {target_url}: {gate['error']}")
        return jsonify({
            "success": False,
            "error": gate["error"],
            "error_code": gate.get("error_code"),
            "required_plan": gate.get("required_plan"),
            "plan_status": get_user_plan_status(user_id, is_admin=is_admin, is_local=_is_loopback_request()),
        }), gate.get("status_code", 403)

    log_event("SCAN_INITIATED", "INFO", "SCANNER_MODULE", f"Démarrage de l'analyse défensive sur {target_url}")
    res = scan_target(target_url, auth_headers_user_b=user_b_headers, categories=gate["effective_categories"])
    if not res.get("success"):
        log_event("SCAN_REJECTED", "WARN", "POLICY_MGR", f"Analyse refusée sur {target_url}: {res.get('error')}")
        return jsonify(res), 400
    record_scan_usage(user_id, res["target_url"])
    conn = get_connection()
    c = conn.cursor()
    c.execute("""INSERT INTO scans (target_url, timestamp, risk_score, grade, critical_count, high_count, medium_count,
                 low_count, findings_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
              (res["target_url"], res["timestamp"], res["risk_score"], res["grade"], res["counts"]["critical"],
               res["counts"]["high"], res["counts"]["medium"], res["counts"]["low"], json.dumps(res["findings"])))
    scan_id = c.lastrowid
    conn.commit()
    conn.close()
    log_event("SCAN_COMPLETED", "INFO", "SCANNER_MODULE",
              f"Analyse #{scan_id} terminée. Score: {res['risk_score']}/100 (Grade {res['grade']})")
    plan_status = get_user_plan_status(user_id, is_admin=is_admin, is_local=_is_loopback_request())

    from accounts import account_gate_url, has_registered_account
    if not has_registered_account():
        next_url = f"/__sc/security/?scan_id={scan_id}"
        return jsonify({
            "success": True,
            "id": scan_id,
            "target_url": res["target_url"],
            "timestamp": res["timestamp"],
            "requires_account": True,
            "findings_count": len(res.get("findings") or []),
            "register_url": account_gate_url("ultron", next_url, mode="register"),
            "login_url": account_gate_url("ultron", next_url, mode="login"),
            "plan_status": plan_status,
        })

    res["id"] = scan_id
    res["plan_status"] = plan_status
    return jsonify(res)


@bp.route("/api/scans")
def list_scans():
    conn = get_connection()
    c = conn.cursor()
    c.execute("SELECT id, target_url, timestamp, risk_score, grade, critical_count, high_count, medium_count, low_count FROM scans ORDER BY id DESC")
    scans = [dict(r) for r in c.fetchall()]
    conn.close()
    return jsonify({"scans": scans})


def _scan(scan_id):
    conn = get_connection()
    c = conn.cursor()
    c.execute("SELECT * FROM scans WHERE id = ?", (scan_id,))
    row = c.fetchone()
    conn.close()
    if not row:
        return None
    d = dict(row)
    d["findings"] = json.loads(d["findings_json"])
    return d


@bp.route("/api/scans/<int:scan_id>")
def get_scan_details(scan_id):
    from accounts import account_gate_url, has_registered_account
    if not has_registered_account():
        return jsonify({
            "error_code": "ACCOUNT_REQUIRED",
            "redirect": account_gate_url("ultron", f"/__sc/security/?scan_id={scan_id}"),
            "error": "Créez votre compte gratuit pour consulter le rapport d'audit.",
        }), 401
    d = _scan(scan_id)
    return jsonify(d) if d else (jsonify({"error": "Rapport d'analyse introuvable"}), 404)


@bp.route("/api/scans/<int:scan_id>/patch")
def get_scan_patch(scan_id):
    from accounts import account_gate_url, has_registered_account
    if not has_registered_account():
        return jsonify({
            "error_code": "ACCOUNT_REQUIRED",
            "redirect": account_gate_url("ultron", f"/__sc/security/?scan_id={scan_id}"),
            "error": "Créez votre compte gratuit pour consulter les correctifs.",
        }), 401
    gate = check_plan_requirement(get_current_user_id(), "pro", is_admin=bool(session.get("admin")))
    if not gate["allowed"]:
        return jsonify(gate), 403
    d = _scan(scan_id)
    if not d:
        return jsonify({"error": "Rapport introuvable"}), 404
    from .patch_generator import generate_nginx_security_conf, generate_apache_htaccess, generate_code_remediation_bundle
    nginx_conf = generate_nginx_security_conf(d["target_url"], d["findings"])
    apache_conf = generate_apache_htaccess(d["findings"])
    code_patches = generate_code_remediation_bundle(d["findings"])
    return jsonify({
        "scan_id": scan_id,
        "target_url": d["target_url"],
        "nginx_conf": nginx_conf,
        "apache_htaccess": apache_conf,
        "code_patches": code_patches["patches"]
    })


@bp.route("/api/scans/<int:scan_id>/report")
def view_report_html(scan_id):
    from accounts import account_gate_url, has_registered_account
    if not has_registered_account():
        return redirect(account_gate_url("ultron", f"/__sc/security/?scan_id={scan_id}"))
    gate = check_plan_requirement(get_current_user_id(), "pro", is_admin=bool(session.get("admin")))
    if not gate["allowed"]:
        return ("Rapport complet réservé à l'offre Pro ou Entreprise.", 403)
    d = _scan(scan_id)
    if not d:
        return ("Rapport introuvable", 404)
    from .patch_generator import generate_nginx_security_conf, generate_code_remediation_bundle
    nginx_conf = generate_nginx_security_conf(d["target_url"], d["findings"])
    code_patches = generate_code_remediation_bundle(d["findings"])
    return render_template("security/report.html", scan=d, nginx_patch=nginx_conf, code_patches=code_patches["patches"])


# --- attack simulations & lab ---

@bp.route("/api/simulations/scenarios")
def get_scenarios():
    return jsonify({"scenarios": SCENARIOS, "current_mode": LAB_STATE["mode"]})


@bp.route("/api/simulations/run", methods=["POST"])
def run_simulation():
    data = request.get_json(silent=True) or {}
    vuln_type, payload = data.get("vuln_type"), (data.get("payload") or "").strip()
    if not vuln_type or not payload:
        return jsonify({"error": "Paramètres vuln_type et payload obligatoires."}), 400
    return jsonify(execute_simulation(vuln_type, payload, user_mode=data.get("mode")))


@bp.route("/api/lab/toggle-mode", methods=["POST"])
def toggle_lab_mode():
    target_mode = (request.get_json(silent=True) or {}).get("mode")
    if target_mode in ("VULNERABLE", "SECURED"):
        LAB_STATE["mode"] = target_mode
    else:
        LAB_STATE["mode"] = "SECURED" if LAB_STATE["mode"] == "VULNERABLE" else "VULNERABLE"
    log_event("LAB_MODE_CHANGED", "WARN", "LAB_CONTROL", f"Niveau de protection du laboratoire basculé vers {LAB_STATE['mode']}")
    return jsonify({"mode": LAB_STATE["mode"]})


@bp.route("/api/lab/reset", methods=["POST"])
def reset_lab():
    seed_lab_data()
    LAB_STATE["last_reset"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    log_event("LAB_RESET", "INFO", "LAB_CONTROL", "Base de données du laboratoire réinitialisée avec les fixtures de test.")
    return jsonify({"success": True, "message": "Laboratoire réinitialisé avec succès.", "timestamp": LAB_STATE["last_reset"]})


# --- CI/CD Pipeline Security Gate & API Keys ---

@bp.route("/api/ci/scan", methods=["POST"])
def ci_scan_gate():
    # Authenticate via X-API-Key or Bearer token
    api_key = request.headers.get("X-API-Key") or ""
    if not api_key:
        auth = request.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            api_key = auth[7:].strip()

    if not validate_security_api_key(api_key):
        return jsonify({
            "status": "FAILED",
            "exit_code": 2,
            "error": "Authentification requise. Clé d'API CyberLab invalide ou manquante dans l'en-tête X-API-Key."
        }), 401

    data = request.get_json(silent=True) or {}
    target_url = (data.get("target_url") or "").strip()
    min_score = int(data.get("min_score", 75))
    fail_on_critical = bool(data.get("fail_on_critical", True))

    if not target_url:
        return jsonify({"status": "FAILED", "exit_code": 2, "error": "target_url est requis"}), 400

    log_event("CI_SCAN_TRIGGERED", "INFO", "CI_CD_GATE", f"Pipeline CI/CD a déclenché un scan sur {target_url}")
    res = scan_target(target_url)

    if not res.get("success"):
        return jsonify({
            "status": "FAILED",
            "exit_code": 2,
            "error": res.get("error", "Scan échoué")
        }), 400

    # Save to scans database
    conn = get_connection()
    c = conn.cursor()
    c.execute("""
        INSERT INTO scans (target_url, timestamp, risk_score, grade, critical_count, high_count, medium_count, low_count, findings_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        res["target_url"], res["timestamp"], res["risk_score"], res["grade"],
        res["counts"]["critical"], res["counts"]["high"], res["counts"]["medium"],
        res["counts"]["low"], json.dumps(res["findings"])
    ))
    scan_id = c.lastrowid
    conn.commit()
    conn.close()

    score = res["risk_score"]
    criticals = res["counts"]["critical"]
    report_url = request.host_url.rstrip("/") + BASE + f"/api/scans/{scan_id}/report"

    # Evaluate Security Gate Pass/Fail
    failed_reasons = []
    if fail_on_critical and criticals > 0:
        failed_reasons.append(f"{criticals} vulnérabilité(s) CRITIQUE(S) détectée(s)")
    if score < min_score:
        failed_reasons.append(f"Score de posture {score}/100 inférieur au seuil exigé ({min_score}/100)")

    if failed_reasons:
        msg = f"❌ Security Gate Failed: {', '.join(failed_reasons)}. Déploiement bloqué."
        log_event("CI_GATE_BLOCKED", "WARN", "CI_CD_GATE", f"Pipeline CI/CD bloqué pour {target_url} : {msg}")
        return jsonify({
            "status": "FAILED",
            "exit_code": 1,
            "message": msg,
            "score": score,
            "grade": res["grade"],
            "counts": res["counts"],
            "scan_id": scan_id,
            "report_url": report_url
        }), 422
    else:
        msg = f"✅ Security Gate Passed: Score {score}/100 >= {min_score} (0 critique). Déploiement autorisé."
        log_event("CI_GATE_PASSED", "INFO", "CI_CD_GATE", f"Pipeline CI/CD validé pour {target_url}")
        return jsonify({
            "status": "PASSED",
            "exit_code": 0,
            "message": msg,
            "score": score,
            "grade": res["grade"],
            "counts": res["counts"],
            "scan_id": scan_id,
            "report_url": report_url
        }), 200


@bp.route("/api/ci/keys", methods=["GET"])
def get_ci_keys():
    return jsonify({"keys": list_security_api_keys()})


@bp.route("/api/ci/keys", methods=["POST"])
def generate_ci_key():
    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "CI/CD Token").strip()
    key_data = create_security_api_key(name)
    log_event("API_KEY_CREATED", "INFO", "CI_CD_GATE", f"Nouvelle clé d'API créée pour : {name}")
    return jsonify({"success": True, "key": key_data})


@bp.route("/api/ci/keys/<int:key_id>", methods=["DELETE"])
def revoke_ci_key(key_id):
    revoke_security_api_key(key_id)
    log_event("API_KEY_REVOKED", "WARN", "CI_CD_GATE", f"Clé d'API #{key_id} révoquée.")
    return jsonify({"success": True})


@bp.route("/api/ci/snippets")
def get_ci_snippets():
    target = request.args.get("target") or "https://app.monentreprise.com"
    base_url = request.host_url.rstrip("/") + BASE
    return jsonify({
        "github_actions": generate_github_actions_workflow(target, base_url),
        "gitlab_ci": generate_gitlab_ci_yaml(target, base_url)
    })


# --- audit log stream ---

@bp.route("/api/logs")
def get_logs():
    conn = get_connection()
    c = conn.cursor()
    c.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 50")
    logs = [dict(r) for r in c.fetchall()]
    conn.close()
    return jsonify({"logs": logs})


# --- learning center ---

@bp.route("/api/learning/modules")
def get_learning_modules():
    from .learning import MODULES
    return jsonify({"modules": MODULES})


# =========================================================================
# --- ESPACE ADMINISTRATEUR PRIVÉ — AUDITS AVANCÉS DU PROPRIÉTAIRE ---
# =========================================================================

def admin_owner_required(view):
    """
    Strict security gate: restricts access strictly to the SaaS owner/administrator.
    Validates the active session established via admin.py (session['admin']).
    """
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("admin"):
            if request.path.startswith(f"{BASE}/api/"):
                return jsonify({
                    "error": "Accès refusé. Authentification administrateur SaaS requise.",
                    "login_required": True,
                    "auth_url": "/admin/login"
                }), 401
            return redirect(f"/admin/login?next={request.path}")
        return view(*args, **kwargs)
    return wrapped


@bp.route("/admin-space")
@admin_owner_required
def admin_space_page():
    """Renders the SaaS owner's dedicated private security console."""
    admin_user = session.get("admin")
    return render_template("security/admin_space.html", admin_user=admin_user, lab_url=lab_url())


@bp.route("/api/admin/domains", methods=["GET"])
@admin_owner_required
def get_admin_domains():
    """Lists private domains registered by the SaaS owner."""
    return jsonify({"domains": list_admin_private_domains()})


@bp.route("/api/admin/domains", methods=["POST"])
@admin_owner_required
def add_admin_domain():
    """Registers a new private domain for the SaaS owner with ownership challenge token."""
    data = request.get_json(silent=True) or {}
    raw_domain = data.get("domain", "")
    method = data.get("verification_method", "dns_txt")
    notes = data.get("notes", "")
    clean = normalize_domain(raw_domain)

    if not clean or "." not in clean:
        return jsonify({"error": "Nom de domaine invalide (ex: mon-app-perso.com)."}), 400

    token = generate_challenge_token()
    rec = add_admin_private_domain(clean, token, method=method, notes=notes)
    log_event("ADMIN_DOMAIN_ADDED", "INFO", "ADMIN_SPACE", f"Domaine privé ajouté par l'administrateur : {clean}")
    return jsonify({"success": True, "domain": rec})


@bp.route("/api/admin/domains/<int:domain_id>/verify", methods=["POST"])
@admin_owner_required
def verify_admin_domain(domain_id):
    """Verifies DNS TXT or HTTP well-known challenge for an admin private domain."""
    rec = get_admin_private_domain(domain_id)
    if not rec:
        return jsonify({"error": "Domaine privé introuvable."}), 404

    is_verified, msg = verify_domain_ownership(
        rec["domain"],
        rec["verification_token"],
        rec["verification_method"]
    )

    if is_verified:
        verify_admin_private_domain(domain_id)
        log_event("ADMIN_DOMAIN_VERIFIED", "INFO", "ADMIN_SPACE", f"Domaine privé vérifié avec succès : {rec['domain']}")
        return jsonify({"success": True, "message": msg, "verified": True})
    else:
        return jsonify({"success": False, "message": msg, "verified": False}), 400


@bp.route("/api/admin/domains/<int:domain_id>/config", methods=["POST"])
@admin_owner_required
def update_admin_domain_config(domain_id):
    """Updates custom headers and notes for authenticated scans on a private domain."""
    rec = get_admin_private_domain(domain_id)
    if not rec:
        return jsonify({"error": "Domaine privé introuvable."}), 404

    data = request.get_json(silent=True) or {}
    custom_headers = data.get("custom_headers", {})
    notes = data.get("notes", "")

    headers_json = json.dumps(custom_headers) if isinstance(custom_headers, dict) else "{}"
    update_admin_private_domain_config(domain_id, headers_json, str(notes))
    log_event("ADMIN_DOMAIN_CONFIG_UPDATED", "INFO", "ADMIN_SPACE", f"Configuration mise à jour pour le domaine privé : {rec['domain']}")
    return jsonify({"success": True})


@bp.route("/api/admin/domains/<int:domain_id>", methods=["DELETE"])
@admin_owner_required
def delete_admin_domain(domain_id):
    """Deletes an admin private domain."""
    delete_admin_private_domain(domain_id)
    log_event("ADMIN_DOMAIN_DELETED", "WARN", "ADMIN_SPACE", f"Domaine privé #{domain_id} supprimé.")
    return jsonify({"success": True})


@bp.route("/api/admin/scan", methods=["POST"])
@admin_owner_required
def run_admin_private_scan():
    """
    Executes an in-depth security audit on an admin private domain.
    Includes:
    - Custom authentication headers/cookies support.
    - Deep crawl surface.
    - Full DAST/SAST/SCA/CVE checks.
    - Advanced Non-Destructive Differential SQLi audit.
    - Guaranteed zero exfiltration and zero data destruction.
    """
    data = request.get_json(silent=True) or {}
    target_url = (data.get("target_url") or "").strip()
    custom_headers = data.get("custom_headers", {})
    auth_cookie = (data.get("auth_cookie") or "").strip()
    include_advanced_sqli = bool(data.get("include_advanced_sqli", True))

    if not target_url:
        return jsonify({"error": "L'URL cible est requise."}), 400

    parsed = urllib.parse.urlparse(target_url)
    domain = parsed.netloc.split(":")[0].lower()

    # Scope authorization: must be an admin verified private domain or educational lab host
    if not is_admin_private_domain_authorized(domain):
        return jsonify({
            "error": f"Le domaine '{domain}' n'est pas encore vérifié dans votre espace administrateur privé. Veuillez d'abord valider son enregistrement DNS TXT."
        }), 403

    log_event("ADMIN_SCAN_STARTED", "INFO", "ADMIN_SPACE", f"Audit approfondi lancé par l'administrateur sur {target_url}")

    # Prepare custom session with admin headers/cookies
    import requests
    admin_session = requests.Session()
    admin_session.headers.update({
        "User-Agent": "CyberLab-Admin-DeepAuditor/2.4 (Security Research Engine)"
    })
    if isinstance(custom_headers, dict):
        for h_k, h_v in custom_headers.items():
            if h_k and h_v:
                admin_session.headers[str(h_k)] = str(h_v)

    if auth_cookie:
        admin_session.headers["Cookie"] = auth_cookie

    # 1. Run baseline target scan
    scan_result = scan_target(target_url)
    if not scan_result.get("success"):
        return jsonify(scan_result), 400

    # 2. If advanced SQLi check requested: run differential non-destructive tests
    if include_advanced_sqli:
        try:
            # Crawl surface to gather forms & parameters
            r = admin_session.get(target_url, timeout=5)
            crawl_data = deep_crawl_surface(admin_session, target_url, r.text, max_pages=6)
            adv_sqli_findings = audit_sqli_advanced_differential(
                admin_session,
                crawl_data.get("forms", []),
                crawl_data.get("query_targets", [])
            )
            if adv_sqli_findings:
                # Merge findings and recalculate score
                existing_ids = {f["id"] for f in scan_result["findings"]}
                for f in adv_sqli_findings:
                    if f["id"] not in existing_ids:
                        scan_result["findings"].append(f)

                # Re-compute counts and score
                crit = sum(1 for f in scan_result["findings"] if f["severity"] == "CRITICAL")
                hi = sum(1 for f in scan_result["findings"] if f["severity"] == "HIGH")
                med = sum(1 for f in scan_result["findings"] if f["severity"] == "MEDIUM")
                lo = sum(1 for f in scan_result["findings"] if f["severity"] == "LOW")

                penalty = (crit * 25) + (hi * 15) + (med * 8) + (lo * 3)
                score = max(5, 100 - penalty)
                scan_result["risk_score"] = score
                scan_result["grade"] = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
                scan_result["counts"] = {"critical": crit, "high": hi, "medium": med, "low": lo}

                # Save updated scan in database
                save_scan(scan_result)

        except Exception as e:
            log_event("ADMIN_SCAN_WARN", "WARN", "ADMIN_SPACE", f"Erreur lors du module SQLi approfondi : {str(e)}")

    log_event("ADMIN_SCAN_COMPLETED", "INFO", "ADMIN_SPACE", f"Audit terminé pour {target_url}. Score : {scan_result.get('risk_score')}/100")
    return jsonify(scan_result)


@bp.route("/api/admin/scans/compare", methods=["GET"])
@admin_owner_required
def compare_admin_scans():
    """Compares two historical scans to calculate posture improvements and regressions."""
    try:
        scan_a = int(request.args.get("scan_a", 0))
        scan_b = int(request.args.get("scan_b", 0))
    except (ValueError, TypeError):
        return jsonify({"error": "Paramètres scan_a et scan_b numériques requis."}), 400

    if not scan_a or not scan_b:
        return jsonify({"error": "Veuillez spécifier deux identifiants de scans valides."}), 400

    diff = compare_scans(scan_a, scan_b)
    if not diff:
        return jsonify({"error": "Impossible de comparer les deux scans spécifiés (introuvables)."}), 404

    return jsonify(diff)


@bp.route("/api/admin/scans/history", methods=["GET"])
@admin_owner_required
def get_admin_scans_history():
    """Lists recent scans available for comparison."""
    conn = get_connection()
    c = conn.cursor()
    c.execute("""
        SELECT id, target_url, timestamp, risk_score, grade, critical_count, high_count, medium_count, low_count
        FROM scans
        ORDER BY id DESC
        LIMIT 40
    """)
    rows = [dict(r) for r in c.fetchall()]
    conn.close()
    return jsonify({"scans": rows})


# ==============================================================================
# PROJET SENTINEL AI — AGENT INTELLIGENT DE CYBERSÉCURITÉ
# ==============================================================================

from .sentinel import (
    SentinelAgent, AgentMessage, get_provider, guardian,
    init_sentinel_tables, get_sentinel_config, save_sentinel_config,
    list_conversations, create_conversation, get_conversation_messages,
    save_message, delete_conversation, skills_registry,
    init_asset_tables, create_project, list_projects, register_asset,
    list_assets, get_asset, grant_authorization, revoke_authorization,
    is_target_in_universal_scope, VALID_ASSET_TYPES, VALID_TEST_TYPES,
    emergency_shield, ShieldTier, init_shield_tables,
    audit_linux_server_config, audit_windows_server_config, audit_database_config,
    init_remediation_tables, create_remediation_plan, list_remediations,
    get_remediation, approve_remediation, reject_remediation,
    apply_remediation, rollback_remediation, verify_remediation_post_fix,
    init_memory_tables, save_audit_memory, list_audit_memory,
    compare_audit_snapshots, record_architecture_knowledge,
    get_project_knowledge_context, generate_consolidated_soc_report,
    generate_executive_html_report
)
from .sentinel.kali_connector import (
    init_kali_tables, kali_connector, PERMITTED_KALI_TOOLS
)
from .sentinel.user_llm_manager import (
    init_user_llm_tables, user_llm_manager, get_current_user_id
)
from .plans import (
    init_plan_tables, get_user_plan_status, create_plan_checkout,
    confirm_stripe_checkout_session, set_user_plan, list_all_subscriptions,
    check_plan_requirement
)
from .sentinel.pentagi_engine import (
    init_pentagi_tables, pentagi_engine, PENTAGI_CAPABILITIES
)
from .sentinel.prioritization import (
    init_prioritization_tables,
    fetch_and_import_nvd_cves,
    import_cves_from_payload,
    sync_epss_scores,
    sync_cisa_kev_catalog,
    list_cve_catalog,
    list_kev_entries,
    run_prioritization_correlation,
    get_risk_dashboard,
    update_risk_status,
)
from .sentinel.attack_graph import (
    init_attack_graph_tables,
    register_asset_relation,
    list_asset_relations,
    list_predefined_scenarios,
    build_theoretical_attack_graph,
)
from .sentinel.audit_evidence import (
    init_audit_evidence_tables,
    record_operation_evidence,
    list_operation_evidences,
    verify_audit_and_evidence_chains,
)
from .sentinel.pentagi_adapter import (
    init_pentagi_adapter_tables,
    pentagi_adapter,
)
from .sentinel.purple_team import (
    init_purple_team_tables,
    list_purple_scenarios,
    run_purple_exercise,
    list_purple_exercises,
)
from .sentinel.realtime import (
    init_realtime_tables, provision_agent_key, revoke_agent_key,
    resolve_agent_key, list_agent_keys, ingest_request_event,
    get_active_blocklist, list_incidents
)

@bp.route("/sentinel")
@bp.route("/ulton")
def sentinel_workspace():
    """Renders the Ulton AI dedicated interactive cyber workspace (Enterprise / Admin)."""
    config = get_sentinel_config()
    is_admin = bool(session.get("admin"))
    user_id = get_current_user_id()
    plan_status = get_user_plan_status(user_id, is_admin=is_admin, is_local=_is_loopback_request())
    return render_template(
        "security/sentinel.html",
        lab_url=lab_url(),
        active_provider=config.get("active_provider", "mock"),
        kill_switch=guardian.is_kill_switch_active(),
        is_admin=is_admin,
        sentinel_locked=(not plan_status["sentinel_full_access"]),
        plan_status=plan_status,
    )


@bp.route("/api/sentinel/config", methods=["GET", "POST"])
def sentinel_config_api():
    """Gets or updates the Multi-LLM provider configuration (BYOK)."""
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        active_provider = data.get("active_provider", "mock")
        provider_id = data.get("provider_id", active_provider)
        api_key = data.get("api_key")
        model = data.get("model")
        base_url = data.get("base_url")

        save_sentinel_config(
            active_provider=active_provider,
            provider_id=provider_id,
            api_key=api_key,
            model=model,
            base_url=base_url
        )
        return jsonify({"success": True, "message": "Configuration Sentinel mise à jour."})

    cfg = get_sentinel_config()
    # Mask API keys for safe UI presentation
    masked_providers = {}
    for p_id, p_data in cfg.get("providers", {}).items():
        masked_p = dict(p_data)
        if masked_p.get("api_key"):
            key = masked_p["api_key"]
            masked_p["api_key_masked"] = key[:4] + "..." + key[-4:] if len(key) > 8 else "********"
            masked_p["has_key"] = True
            del masked_p["api_key"]
        else:
            masked_p["has_key"] = False
        masked_providers[p_id] = masked_p

    return jsonify({
        "active_provider": cfg.get("active_provider", "mock"),
        "providers": masked_providers,
        "kill_switch": guardian.is_kill_switch_active()
    })


@bp.route("/api/sentinel/conversations", methods=["GET", "POST"])
def sentinel_conversations_api():
    """Lists recent conversations or creates a new one."""
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        title = data.get("title", "Nouvel audit Sentinel")
        conv_id = create_conversation(title=title)
        return jsonify({"success": True, "conversation_id": conv_id})

    return jsonify({"conversations": list_conversations()})


@bp.route("/api/sentinel/conversations/<conv_id>", methods=["GET", "DELETE"])
def sentinel_conversation_item_api(conv_id):
    """Retrieves message history or deletes a conversation."""
    if request.method == "DELETE":
        delete_conversation(conv_id)
        return jsonify({"success": True})

    messages = get_conversation_messages(conv_id)
    return jsonify({"conversation_id": conv_id, "messages": messages})


@bp.route("/api/sentinel/chat", methods=["POST"])
def sentinel_chat_api():
    """Processes a user message via the selected Multi-LLM provider & Guardian."""
    data = request.get_json(silent=True) or {}
    user_prompt = (data.get("message") or "").strip()
    conv_id = data.get("conversation_id")

    if not user_prompt:
        return jsonify({"error": "Message vide."}), 400

    user_id = get_current_user_id()
    if data.get("origin") == "copilot":
        gate = check_plan_requirement(user_id, "pro", is_admin=bool(session.get("admin")))
        if not gate["allowed"]:
            return jsonify(gate), 403

    if not conv_id:
        conv_id = create_conversation(title=user_prompt[:35] + "...")

    requested_p_id = data.get("provider")
    requested_model = data.get("model")
    explicit_key = data.get("api_key")
    explicit_base_url = data.get("base_url")

    # If explicit key was directly passed in payload, use it directly (BYOK / test mode)
    if explicit_key:
        active_p_id = requested_p_id or "openai"
        provider = get_provider(provider_id=active_p_id, api_key=explicit_key, model=requested_model, base_url=explicit_base_url)
    else:
        # Strict isolated per-user model resolution
        provider, route_meta = user_llm_manager.resolve_user_llm_instance(
            user_id=user_id,
            override_provider_id=requested_p_id,
            override_model=requested_model
        )
        active_p_id = route_meta.get("provider_id", "mock")

        # Fallback notice if user asked for a paid/custom provider without connecting their account
        if route_meta.get("fallback_notice") and requested_p_id and requested_p_id != "mock":
            notice = f"⚠️ Compte personnel non connecté : Vous avez sélectionné '{requested_p_id}', mais aucun compte n'est actuellement configuré dans votre espace personnel ({user_id}). Rendez-vous dans 'Paramètres → Fournisseurs IA' pour connecter votre clé API ou compte personnel."
            save_message(conv_id, role="assistant", content=notice)
            return jsonify({
                "success": True,
                "conversation_id": conv_id,
                "reply": notice,
                "tools_executed": [],
                "provider": active_p_id,
                "requires_setup": True
            })

    # Save user message to persistent DB
    save_message(conv_id, role="user", content=user_prompt)

    # Reconstruct conversation history for LLM
    db_msgs = get_conversation_messages(conv_id)
    history: List[AgentMessage] = []
    for m in db_msgs:
        history.append(AgentMessage(
            role=m["role"],
            content=m["content"],
            tool_call_id=m.get("tool_call_id")
        ))

    agent = SentinelAgent(provider=provider)

    # Process step
    try:
        res = agent.process_message(conversation_history=history, max_steps=6)
        reply_text = res.get("reply", "")
        tools_executed = res.get("tools_executed", [])

        # Record per-user usage statistics
        user_llm_manager.record_usage(user_id=user_id, provider_id=active_p_id)

        # Save assistant message to persistent DB
        save_message(conv_id, role="assistant", content=reply_text, tool_results=tools_executed)

        return jsonify({
            "success": True,
            "conversation_id": conv_id,
            "reply": reply_text,
            "tools_executed": tools_executed,
            "provider": active_p_id,
            "user_id": user_id,
            "finish_reason": res.get("finish_reason")
        })
    except Exception as e:
        err_msg = f"Erreur d'exécution de Ulton AI: {str(e)}"
        save_message(conv_id, role="assistant", content=err_msg)
        return jsonify({"error": err_msg, "conversation_id": conv_id}), 500


@bp.route("/api/sentinel/guardian/killswitch", methods=["POST"])
def sentinel_killswitch_api():
    """Toggles or triggers the Sentinel emergency kill-switch."""
    data = request.get_json(silent=True) or {}
    activate = data.get("activate", True)
    if activate:
        guardian.trigger_kill_switch()
    else:
        guardian.reset_kill_switch()

    return jsonify({
        "success": True,
        "kill_switch_active": guardian.is_kill_switch_active()
    })


# ==============================================================================
# SENTINEL — PROTECTION TEMPS RÉEL (agents installés sur des sites autorisés)
# ==============================================================================

def _authenticate_agent() -> Optional[str]:
    """Resolves the calling agent's scoped domain from its API key, or None."""
    api_key = request.headers.get("X-Sentinel-Agent-Key") or (request.get_json(silent=True) or {}).get("api_key")
    return resolve_agent_key(api_key)


@bp.route("/api/sentinel/agent/provision", methods=["POST"])
@admin_owner_required
def sentinel_agent_provision_api():
    """Issues an agent key for a domain - requires proven ownership first."""
    data = request.get_json(silent=True) or {}
    domain = (data.get("domain") or "").strip()
    result = provision_agent_key(domain)
    return jsonify(result), (200 if result.get("success") else 400)


@bp.route("/api/sentinel/agent/keys", methods=["GET"])
@admin_owner_required
def sentinel_agent_list_keys_api():
    return jsonify({"keys": list_agent_keys()})


@bp.route("/api/sentinel/agent/revoke", methods=["POST"])
@admin_owner_required
def sentinel_agent_revoke_api():
    data = request.get_json(silent=True) or {}
    domain = (data.get("domain") or "").strip()
    ok = revoke_agent_key(domain)
    return jsonify({"success": ok})


@bp.route("/api/sentinel/agent/report", methods=["POST"])
def sentinel_agent_report_api():
    """Ingestion endpoint called by the installed middleware for every
    request it wants correlated centrally. Authenticated by the per-domain
    agent key - never by session cookie, since the caller is a server, not a browser."""
    domain = _authenticate_agent()
    if not domain:
        return jsonify({"error": "Clé d'agent invalide ou révoquée."}), 401

    data = request.get_json(silent=True) or {}
    directive = ingest_request_event(
        domain=domain,
        source_ip=(data.get("source_ip") or request.remote_addr or "unknown"),
        method=data.get("method", "GET"),
        path=data.get("path", ""),
        query_string=data.get("query_string", ""),
        body=data.get("body", ""),
        headers=data.get("headers", {})
    )
    return jsonify(directive)


@bp.route("/api/sentinel/agent/blocklist", methods=["GET"])
def sentinel_agent_blocklist_api():
    """Polled periodically by the installed agent to refresh its local block cache."""
    domain = _authenticate_agent()
    if not domain:
        return jsonify({"error": "Clé d'agent invalide ou révoquée."}), 401
    return jsonify({"domain": domain, "blocked_ips": get_active_blocklist(domain)})


@bp.route("/api/sentinel/signatures/learned", methods=["GET"])
@admin_owner_required
def sentinel_learned_signatures_api():
    """Lists every signature Ultron learned itself (auto_incident) or was taught (human_taught)."""
    from .sentinel.learned_signatures import list_learned_signatures
    rows = list_learned_signatures()
    for r in rows:
        r.pop("_compiled", None)
    return jsonify({"signatures": rows})


@bp.route("/api/sentinel/signatures/teach", methods=["POST"])
@admin_owner_required
def sentinel_teach_signature_api():
    """Owner-only: feed in a technique that defeated the shield (authorized pentest/
    red-team drill, or reported by a protected client). Activated immediately
    everywhere Ultron is deployed."""
    from .sentinel.learned_signatures import teach_signature
    data = request.get_json(silent=True) or {}
    result = teach_signature(
        category=(data.get("category") or "").strip(),
        severity=(data.get("severity") or "HIGH").strip().upper(),
        example_payload=data.get("example_payload") or "",
        taught_by=session.get("admin_username") or "admin",
        notes=data.get("notes") or "",
        user_id=get_current_user_id()
    )
    return jsonify(result), (200 if result.get("success") else 400)


@bp.route("/api/sentinel/signatures/<int:signature_id>/deactivate", methods=["POST"])
@admin_owner_required
def sentinel_deactivate_signature_api(signature_id):
    """Deactivating is also how a mistake becomes a permanent lesson: the reason
    given here is kept forever and fed into future AI generalizations so the
    same over-broad rule doesn't get re-learned later."""
    from .sentinel.learned_signatures import deactivate_signature
    data = request.get_json(silent=True) or {}
    reason = (data.get("reason") or "").strip()
    return jsonify({"success": deactivate_signature(signature_id, reason=reason)})


@bp.route("/api/sentinel/signatures/<int:signature_id>/reactivate", methods=["POST"])
@admin_owner_required
def sentinel_reactivate_signature_api(signature_id):
    from .sentinel.learned_signatures import reactivate_signature
    return jsonify({"success": reactivate_signature(signature_id)})


@bp.route("/api/sentinel/incidents", methods=["GET"])
@admin_owner_required
def sentinel_incidents_api():
    domain = request.args.get("domain")
    return jsonify({"incidents": list_incidents(domain=domain)})


# --- SENTINEL SKILLS LIBRARY API ---

@bp.route("/api/sentinel/skills", methods=["GET"])
def sentinel_skills_list_api():
    """Returns the skills registry statistics (total count, categories)."""
    return jsonify(skills_registry.get_stats())


@bp.route("/api/sentinel/skills/search", methods=["GET"])
def sentinel_skills_search_api():
    """Searches the 818 cybersecurity skills by keyword query."""
    query = request.args.get("q", "")
    limit = min(int(request.args.get("limit", 10)), 50)
    results = skills_registry.search_skills(query=query, limit=limit)
    return jsonify({"results": results, "count": len(results), "query": query, "total_available": skills_registry.count()})


@bp.route("/api/sentinel/skills/<path:skill_name>", methods=["GET"])
def sentinel_skill_detail_api(skill_name):
    """Returns the full SKILL.md content for a specific security skill."""
    skill = skills_registry.get_skill(skill_name)
    if not skill:
        return jsonify({"error": f"Compétence '{skill_name}' introuvable."}), 404
    return jsonify(skill.load_full_content())


# --- UNIVERSAL ASSET & SCOPE AUTHORIZATION API ---

@bp.route("/api/sentinel/projects", methods=["GET", "POST"])
def sentinel_projects_api():
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        name = data.get("name", "")
        company = data.get("company_name", "")
        desc = data.get("description", "")
        if not name or not company:
            return jsonify({"error": "Nom du projet et nom de l'entreprise obligatoires."}), 400
        proj = create_project(name=name, company_name=company, description=desc)
        return jsonify({"success": True, "project": proj})
    return jsonify({"projects": list_projects()})


@bp.route("/api/sentinel/assets", methods=["GET", "POST"])
def sentinel_assets_api():
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        name = data.get("name", "")
        asset_type = data.get("asset_type", "domain")
        target = data.get("target", "")
        proj_id = data.get("project_id")
        env = data.get("environment", "production")
        meta = data.get("metadata", {})
        try:
            asset = register_asset(name=name, asset_type=asset_type, target=target, project_id=proj_id, environment=env, metadata=meta)
            return jsonify({"success": True, "asset": asset})
        except ValueError as e:
            return jsonify({"error": str(e)}), 400

    proj_id = request.args.get("project_id")
    asset_type = request.args.get("asset_type")
    return jsonify({"assets": list_assets(project_id=proj_id, asset_type=asset_type)})


@bp.route("/api/sentinel/authorizations", methods=["POST"])
def sentinel_authorizations_api():
    data = request.get_json(silent=True) or {}
    asset_id = data.get("asset_id", "")
    auth_by = data.get("authorized_by", "")
    valid_from = data.get("valid_from", "")
    valid_until = data.get("valid_until", "")
    mandate_ref = data.get("mandate_ref", "")
    tests = data.get("allowed_test_types", ["dast"])
    rate_limit = int(data.get("max_rate_limit", 120))

    if not asset_id or not auth_by or not valid_from or not valid_until:
        return jsonify({"error": "asset_id, authorized_by, valid_from et valid_until sont obligatoires."}), 400

    try:
        mandate = grant_authorization(
            asset_id=asset_id,
            authorized_by=auth_by,
            valid_from=valid_from,
            valid_until=valid_until,
            mandate_ref=mandate_ref,
            allowed_test_types=tests,
            max_rate_limit=rate_limit
        )
        return jsonify({"success": True, "authorization": mandate})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@bp.route("/api/sentinel/authorizations/revoke", methods=["POST"])
def sentinel_authorizations_revoke_api():
    data = request.get_json(silent=True) or {}
    auth_id = data.get("authorization_id", "")
    reason = data.get("reason", "Révocation administrative immédiate")
    if not auth_id:
        return jsonify({"error": "authorization_id requis."}), 400
    revoked = revoke_authorization(auth_id, reason=reason)
    return jsonify({"success": revoked, "authorization_id": auth_id})


@bp.route("/api/sentinel/scope/verify", methods=["POST"])
def sentinel_scope_verify_api():
    data = request.get_json(silent=True) or {}
    target = data.get("target", "")
    test_type = data.get("test_type")
    is_auth, msg, ctx = is_target_in_universal_scope(target, test_type=test_type)
    return jsonify({"is_authorized": is_auth, "message": msg, "context": ctx})


# --- EMERGENCY SHIELD 4-TIER ACTIVE DEFENSE API ---

@bp.route("/api/sentinel/shield/status", methods=["GET"])
def sentinel_shield_status_api():
    """Returns the current Emergency Shield operational tier and active mitigations."""
    return jsonify(emergency_shield.get_status())


@bp.route("/api/sentinel/shield/tier", methods=["POST"])
def sentinel_shield_set_tier_api():
    """Sets the Emergency Shield operational tier (NORMAL, ALERT, DEFENSIVE, EMERGENCY)."""
    data = request.get_json(silent=True) or {}
    tier_str = (data.get("tier") or "NORMAL").upper()
    reason = data.get("reason", "Modification manuelle via l'API SOC")
    try:
        tier_enum = ShieldTier(tier_str)
        updated = emergency_shield.set_tier(tier_enum, reason, manual=True)
        return jsonify({"success": True, "shield": updated})
    except ValueError:
        return jsonify({"error": f"Palier invalide. Valeurs acceptées: {[t.value for t in ShieldTier]}"}), 400


@bp.route("/api/sentinel/shield/forensics", methods=["GET"])
def sentinel_shield_forensics_api():
    """Lists forensic evidence snapshots captured during attacks."""
    limit = min(int(request.args.get("limit", 50)), 200)
    return jsonify({"forensics": emergency_shield.list_forensic_evidence(limit=limit)})


@bp.route("/api/sentinel/shield/revoke_session", methods=["POST"])
def sentinel_shield_revoke_session_api():
    """Immediately revokes a compromised session token across all protected assets."""
    data = request.get_json(silent=True) or {}
    target = data.get("target", "all")
    source_ip = data.get("source_ip", "0.0.0.0")
    token = data.get("session_token", "")
    reason = data.get("reason", "Révocation d'urgence suite à détection d'attaque")
    if not token:
        return jsonify({"error": "session_token obligatoire."}), 400
    revoked = emergency_shield.revoke_session(target=target, source_ip=source_ip, session_token=token, reason=reason)
    return jsonify({"success": revoked, "revoked_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")})


# --- SYSTEM & DATABASE CONFIGURATION AUDIT API ---

@bp.route("/api/sentinel/audit/system", methods=["POST"])
def sentinel_audit_system_api():
    """Audits Linux or Windows server configuration for an authorized asset."""
    data = request.get_json(silent=True) or {}
    target = data.get("target", "")
    os_family = (data.get("os_family") or "linux").lower()
    config_text = data.get("config_text")

    if not target:
        return jsonify({"error": "target est obligatoire."}), 400

    # Scope validation via Guardian
    ok, reason = guardian.validate_target(target, test_type="config_audit")
    if not ok:
        return jsonify({"error": f"Cible rejetée par le Guardian: {reason}"}), 403

    if os_family == "windows":
        res = audit_windows_server_config(target=target, config_text=config_text)
    else:
        res = audit_linux_server_config(target=target, config_text=config_text)
    return jsonify({"success": True, "result": res})


@bp.route("/api/sentinel/audit/database", methods=["POST"])
def sentinel_audit_database_api():
    """Audits database posture (PostgreSQL, MySQL, Redis, MongoDB) for an authorized asset."""
    data = request.get_json(silent=True) or {}
    target = data.get("target", "")
    db_type = data.get("db_type", "postgres")
    config_text = data.get("config_text")

    if not target:
        return jsonify({"error": "target est obligatoire."}), 400

    ok, reason = guardian.validate_target(target, test_type="config_audit")
    if not ok:
        return jsonify({"error": f"Cible rejetée par le Guardian: {reason}"}), 403

    res = audit_database_config(db_type=db_type, target=target, config_text=config_text)
    return jsonify({"success": True, "result": res})


# --- REMEDIATION & POST-FIX COUNTER-VALIDATION API ---

@bp.route("/api/sentinel/remediations", methods=["GET"])
def sentinel_remediations_list_api():
    """Lists remediation plans filtered by target or status."""
    target = request.args.get("target")
    status = request.args.get("status")
    limit = min(int(request.args.get("limit", 50)), 200)
    return jsonify({"remediations": list_remediations(target=target, status=status, limit=limit)})


@bp.route("/api/sentinel/remediations/create", methods=["POST"])
def sentinel_remediations_create_api():
    """Creates a formal remediation proposal with unified diff patch."""
    data = request.get_json(silent=True) or {}
    v_type = data.get("vulnerability_type", "sqli")
    target = data.get("target", "")
    title = data.get("title")
    desc = data.get("description")
    root = data.get("root_cause")
    orig = data.get("original_code")
    fixed = data.get("fixed_code")
    diff = data.get("patch_diff")
    proj_id = data.get("project_id")
    asset_id = data.get("asset_id")

    if not target:
        return jsonify({"error": "target est obligatoire."}), 400

    plan = create_remediation_plan(
        vulnerability_type=v_type,
        target=target,
        title=title,
        description=desc,
        root_cause=root,
        patch_diff=diff,
        original_code=orig,
        fixed_code=fixed,
        project_id=proj_id,
        asset_id=asset_id
    )
    return jsonify({"success": True, "remediation": plan})


@bp.route("/api/sentinel/remediations/approve", methods=["POST"])
def sentinel_remediations_approve_api():
    """Formally approves a remediation plan (human in the loop required)."""
    data = request.get_json(silent=True) or {}
    rem_id = data.get("remediation_id", "")
    approved_by = data.get("approved_by", "Responsable Sécurité")
    if not rem_id:
        return jsonify({"error": "remediation_id est obligatoire."}), 400
    try:
        res = approve_remediation(remediation_id=rem_id, approved_by=approved_by)
        return jsonify({"success": True, "result": res})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@bp.route("/api/sentinel/remediations/reject", methods=["POST"])
def sentinel_remediations_reject_api():
    """Rejects a remediation plan."""
    data = request.get_json(silent=True) or {}
    rem_id = data.get("remediation_id", "")
    reason = data.get("reason", "Refusé par l'administrateur")
    if not rem_id:
        return jsonify({"error": "remediation_id est obligatoire."}), 400
    try:
        res = reject_remediation(remediation_id=rem_id, reason=reason)
        return jsonify({"success": True, "result": res})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@bp.route("/api/sentinel/remediations/apply", methods=["POST"])
def sentinel_remediations_apply_api():
    """Applies an approved remediation patch."""
    data = request.get_json(silent=True) or {}
    rem_id = data.get("remediation_id", "")
    if not rem_id:
        return jsonify({"error": "remediation_id est obligatoire."}), 400
    try:
        res = apply_remediation(remediation_id=rem_id)
        return jsonify({"success": True, "result": res})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@bp.route("/api/sentinel/remediations/rollback", methods=["POST"])
def sentinel_remediations_rollback_api():
    """Rolls back an applied patch using the pre-fix backup."""
    data = request.get_json(silent=True) or {}
    rem_id = data.get("remediation_id", "")
    reason = data.get("reason", "Rollback demandé suite à régression")
    if not rem_id:
        return jsonify({"error": "remediation_id est obligatoire."}), 400
    try:
        res = rollback_remediation(remediation_id=rem_id, reason=reason)
        return jsonify({"success": True, "result": res})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@bp.route("/api/sentinel/remediations/verify", methods=["POST"])
def sentinel_remediations_verify_api():
    """Executes counter-validation post-fix to prove remediation effectiveness."""
    data = request.get_json(silent=True) or {}
    rem_id = data.get("remediation_id", "")
    recheck_report = data.get("recheck_report")
    if not rem_id:
        return jsonify({"error": "remediation_id est obligatoire."}), 400
    try:
        res = verify_remediation_post_fix(remediation_id=rem_id, test_recheck_result=recheck_report)
        return jsonify({"success": True, "verification": res})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


# --- PROJECT MEMORY & ARCHITECTURE LEARNING API ---

@bp.route("/api/sentinel/memory/history", methods=["GET"])
def sentinel_memory_history_api():
    """Lists sanitized past audit snapshots for learning and comparison."""
    project_id = request.args.get("project_id")
    target = request.args.get("target")
    limit = min(int(request.args.get("limit", 50)), 100)
    return jsonify({"history": list_audit_memory(project_id=project_id, target=target, limit=limit)})


@bp.route("/api/sentinel/memory/compare", methods=["POST"])
def sentinel_memory_compare_api():
    """Compares two historical audit snapshots to measure security progress."""
    data = request.get_json(silent=True) or {}
    prev_id = data.get("previous_memory_id", "")
    curr_id = data.get("current_memory_id", "")
    if not prev_id or not curr_id:
        return jsonify({"error": "previous_memory_id et current_memory_id sont obligatoires."}), 400
    try:
        diff = compare_audit_snapshots(previous_memory_id=prev_id, current_memory_id=curr_id)
        return jsonify({"success": True, "comparison": diff})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


# --- CONSOLIDATED SOC DASHBOARD & REPORTING API ---

@bp.route("/api/sentinel/reports/soc_summary", methods=["GET"])
def sentinel_soc_summary_api():
    """Returns the consolidated SOC security posture JSON metrics."""
    project_id = request.args.get("project_id")
    report = generate_consolidated_soc_report(project_id=project_id)
    return jsonify(report)


@bp.route("/api/sentinel/reports/executive_html", methods=["GET"])
def sentinel_executive_html_report_api():
    """Renders a printable executive HTML security audit report."""
    project_id = request.args.get("project_id")
    html = generate_executive_html_report(project_id=project_id)
    return html, 200, {"Content-Type": "text/html; charset=utf-8"}


# --- OFFICIAL KALI LINUX MCP INTEGRATION API ---

@bp.route("/api/sentinel/kali/status", methods=["GET"])
def sentinel_kali_status_api():
    """Returns connectivity health and settings for the official Kali MCP Server."""
    cfg = kali_connector.get_config()
    health = kali_connector.health_check()
    return jsonify({
        "config": cfg,
        "health": health,
        "permitted_tools": list(PERMITTED_KALI_TOOLS.keys())
    })


@bp.route("/api/sentinel/kali/config", methods=["POST"])
def sentinel_kali_config_api():
    """Updates the Kali MCP Server connection settings."""
    data = request.get_json(silent=True) or {}
    server_url = data.get("server_url", "http://127.0.0.1:5000")
    api_token = data.get("api_token")
    is_enabled = bool(data.get("is_enabled", True))
    timeout = int(data.get("timeout_seconds", 60))
    verify_ssl = bool(data.get("verify_ssl", False))

    cfg = kali_connector.update_config(
        server_url=server_url,
        api_token=api_token,
        is_enabled=is_enabled,
        timeout_seconds=timeout,
        verify_ssl=verify_ssl
    )
    return jsonify({"success": True, "config": cfg})


@bp.route("/api/sentinel/kali/sync", methods=["POST"])
def sentinel_kali_sync_api():
    """Forces discovery and capability check on the Kali MCP Server."""
    discovery = kali_connector.discover_tools()
    return jsonify({"success": True, "discovery": discovery})


@bp.route("/api/sentinel/kali/execute", methods=["POST"])
def sentinel_kali_execute_api():
    """Executes an authorized Kali tool on an authorized asset through the Guardian."""
    data = request.get_json(silent=True) or {}
    tool_name = (data.get("tool_name") or data.get("tool") or "").strip().lower()
    target = (data.get("target") or "").strip()
    custom_args = data.get("custom_args") or data.get("arguments") or []

    if not tool_name or not target:
        return jsonify({"error": "tool_name et target sont obligatoires."}), 400

    result = kali_connector.execute_tool(
        tool_name=tool_name,
        target=target,
        custom_args=custom_args if isinstance(custom_args, list) else None,
        triggered_by="soc_dashboard"
    )
    return jsonify(result), (200 if result.get("success") else 400)


@bp.route("/api/sentinel/kali/history", methods=["GET"])
def sentinel_kali_history_api():
    """Lists past Kali tool executions."""
    limit = min(int(request.args.get("limit", 50)), 100)
    return jsonify({"history": kali_connector.list_history(limit=limit)})


@bp.route("/api/sentinel/kali/pending", methods=["GET"])
@admin_owner_required
def sentinel_kali_pending_api():
    """Lists Kali tool requests filed by the autonomous agent that are awaiting human approval."""
    return jsonify({"pending": kali_connector.list_pending()})


@bp.route("/api/sentinel/kali/approve/<approval_id>", methods=["POST"])
@admin_owner_required
def sentinel_kali_approve_api(approval_id):
    """Owner-only: approves a pending Kali request and runs it now."""
    decided_by = session.get("admin_username") or "admin"
    result = kali_connector.approve_pending(approval_id, decided_by=decided_by)
    return jsonify(result), (200 if result.get("success") else 400)


@bp.route("/api/sentinel/kali/deny/<approval_id>", methods=["POST"])
@admin_owner_required
def sentinel_kali_deny_api(approval_id):
    """Owner-only: denies a pending Kali request. Nothing ever executes."""
    data = request.get_json(silent=True) or {}
    decided_by = session.get("admin_username") or "admin"
    result = kali_connector.deny_pending(approval_id, decided_by=decided_by, reason=data.get("reason", ""))
    return jsonify(result), (200 if result.get("success") else 400)


# ==============================================================================
# EXTERNAL OPEN-SOURCE SCANNERS (Nuclei, OWASP ZAP, Semgrep, Trivy, Gitleaks)
# Same human-approval gate as Kali - see external_scanners.py
# ==============================================================================

@bp.route("/api/sentinel/scanners/tools", methods=["GET"])
def sentinel_scanners_tools_api():
    """Catalog of registered external scanners with live installation status."""
    from .sentinel.external_scanners import list_tools
    return jsonify({"tools": list_tools()})


@bp.route("/api/sentinel/scanners/history", methods=["GET"])
def sentinel_scanners_history_api():
    """Lists past external scanner executions."""
    from .sentinel.external_scanners import list_history
    limit = min(int(request.args.get("limit", 50)), 100)
    return jsonify({"history": list_history(limit=limit)})


@bp.route("/api/sentinel/scanners/execute", methods=["POST"])
@admin_owner_required
def sentinel_scanners_execute_api():
    """Owner-only: manually runs an external scanner immediately (the human IS the approval)."""
    from .sentinel.external_scanners import execute_tool, TOOL_REGISTRY, _resolve_local_path
    data = request.get_json(silent=True) or {}
    tool_id = (data.get("tool_id") or "").strip().lower()
    target = (data.get("target") or "").strip()

    if not tool_id or not target:
        return jsonify({"error": "tool_id et target sont obligatoires."}), 400
    if tool_id not in TOOL_REGISTRY:
        return jsonify({"error": f"Outil '{tool_id}' inconnu."}), 400

    if TOOL_REGISTRY[tool_id]["target_type"] == "local_path":
        resolved = _resolve_local_path(target)
        if not resolved:
            return jsonify({"error": f"Chemin local refusé : '{target}' sort du périmètre du projet."}), 400
        target = resolved

    decided_by = session.get("admin_username") or "admin"
    result = execute_tool(tool_id=tool_id, target=target, triggered_by=f"manual_dashboard:{decided_by}",
                          user_id=get_current_user_id())
    return jsonify(result), (200 if result.get("success") else 400)


@bp.route("/api/sentinel/scanners/signatures", methods=["GET"])
def sentinel_scanners_signatures_api():
    """Shows the last signature/database update status for each scanner that needs one."""
    from .sentinel.external_scanners import get_last_signature_update
    return jsonify({
        "signatures": {t: get_last_signature_update(t) for t in ("nuclei", "trivy", "semgrep")}
    })


@bp.route("/api/sentinel/scanners/signatures/update", methods=["POST"])
@admin_owner_required
def sentinel_scanners_signatures_update_api():
    """Owner-only: forces an immediate signature update instead of waiting for the daily scheduler check."""
    from .sentinel.external_scanners import update_signatures
    data = request.get_json(silent=True) or {}
    tool_id = (data.get("tool_id") or "nuclei").strip().lower()
    result = update_signatures(tool_id)
    return jsonify(result), (200 if result.get("success") else 400)


@bp.route("/api/sentinel/scanners/pending", methods=["GET"])
@admin_owner_required
def sentinel_scanners_pending_api():
    """Lists external scanner requests filed by the autonomous agent that are awaiting human approval."""
    from .sentinel.external_scanners import list_pending
    return jsonify({"pending": list_pending()})


@bp.route("/api/sentinel/scanners/approve/<approval_id>", methods=["POST"])
@admin_owner_required
def sentinel_scanners_approve_api(approval_id):
    """Owner-only: approves a pending external scanner request and runs it now."""
    from .sentinel.external_scanners import approve_pending
    decided_by = session.get("admin_username") or "admin"
    result = approve_pending(approval_id, decided_by=decided_by, user_id=get_current_user_id())
    return jsonify(result), (200 if result.get("success") else 400)


@bp.route("/api/sentinel/scanners/deny/<approval_id>", methods=["POST"])
@admin_owner_required
def sentinel_scanners_deny_api(approval_id):
    """Owner-only: denies a pending external scanner request. Nothing ever executes."""
    from .sentinel.external_scanners import deny_pending
    data = request.get_json(silent=True) or {}
    decided_by = session.get("admin_username") or "admin"
    result = deny_pending(approval_id, decided_by=decided_by, reason=data.get("reason", ""))
    return jsonify(result), (200 if result.get("success") else 400)


# ==============================================================================
# PENTAGI AUTONOMOUS PENTESTING ENGINE INTEGRATION API (ADMIN ONLY)
# ==============================================================================

@bp.route("/api/sentinel/pentagi/status", methods=["GET"])
@admin_owner_required
def sentinel_pentagi_status_api():
    """Returns connectivity health and capabilities for the PentAGI Multi-Agent engine."""
    cfg = pentagi_engine.get_config()
    health = pentagi_engine.health_check()
    return jsonify({
        "config": cfg,
        "health": health,
        "capabilities": PENTAGI_CAPABILITIES
    })


@bp.route("/api/sentinel/pentagi/config", methods=["POST"])
@admin_owner_required
def sentinel_pentagi_config_api():
    """Updates the PentAGI server connection settings."""
    data = request.get_json(silent=True) or {}
    server_url = data.get("server_url", "http://127.0.0.1:8443")
    api_token = data.get("api_token")
    is_enabled = bool(data.get("is_enabled", True))
    timeout = int(data.get("timeout_seconds", 120))
    verify_ssl = bool(data.get("verify_ssl", False))

    cfg = pentagi_engine.update_config(
        server_url=server_url,
        api_token=api_token,
        is_enabled=is_enabled,
        timeout_seconds=timeout,
        verify_ssl=verify_ssl
    )
    return jsonify({"success": True, "config": cfg})


@bp.route("/api/sentinel/pentagi/campaigns", methods=["GET", "POST"])
@admin_owner_required
def sentinel_pentagi_campaigns_api():
    """Launches or lists autonomous penetration testing campaigns via PentAGI."""
    if request.method == "POST":
        user_id = get_current_user_id()
        data = request.get_json(silent=True) or {}
        target = (data.get("target") or "").strip()
        goal = (data.get("goal") or "Audit de conformité et de sécurité").strip()
        depth = (data.get("depth") or "standard").strip().lower()
        options = data.get("options") or {}

        if not target:
            return jsonify({"error": "target est obligatoire."}), 400

        result = pentagi_engine.create_campaign(
            user_id=user_id,
            target=target,
            goal=goal,
            depth=depth,
            options=options,
            triggered_by="soc_dashboard"
        )
        status_code = 200 if result.get("success") else (403 if result.get("status") == "blocked_by_guardian" else 400)
        return jsonify(result), status_code

    user_id = request.args.get("user_id")
    limit = min(int(request.args.get("limit", 50)), 100)
    return jsonify({"campaigns": pentagi_engine.list_campaigns(limit=limit, user_id=user_id)})


@bp.route("/api/sentinel/pentagi/campaigns/<campaign_id>", methods=["GET"])
@admin_owner_required
def sentinel_pentagi_get_campaign_api(campaign_id):
    """Retrieves details and findings of a specific PentAGI campaign."""
    camp = pentagi_engine.get_campaign(campaign_id)
    if not camp:
        return jsonify({"error": "Campagne introuvable"}), 404
    return jsonify({"campaign": camp})


@bp.route("/api/sentinel/pentagi/campaigns/<campaign_id>/stop", methods=["POST"])
@admin_owner_required
def sentinel_pentagi_stop_campaign_api(campaign_id):
    """Terminates an active PentAGI campaign."""
    stopped_by = session.get("admin_username") or get_current_user_id()
    res = pentagi_engine.stop_campaign(campaign_id, stopped_by=stopped_by)
    return jsonify(res), (200 if res.get("success") else 400)


@bp.route("/api/sentinel/pentagi/campaigns/<campaign_id>/remediate", methods=["POST"])
@admin_owner_required
def sentinel_pentagi_remediate_campaign_api(campaign_id):
    """Bridges PentAGI findings into Sentinel's formal Remediation Engine."""
    res = pentagi_engine.bridge_to_remediation(campaign_id)
    return jsonify(res), (200 if res.get("success") else 400)


@bp.route("/api/sentinel/audit/native", methods=["POST"])
@admin_owner_required
def sentinel_audit_native_api():
    """Executes a 100% Python-native autonomous security audit (Ports, Headers, Sensitive Files, SQLi)."""
    from .sentinel.native_scanner import native_auditor
    data = request.get_json(silent=True) or {}
    target = (data.get("target") or "").strip()
    depth = (data.get("depth") or "standard").strip().lower()

    if not target:
        return jsonify({"error": "target est obligatoire."}), 400

    res = native_auditor.audit_target(target, depth=depth)
    status_code = 200 if res.get("success") else (403 if res.get("status") == "blocked_by_guardian" else 400)
    return jsonify(res), status_code


# ==============================================================================
# INDIVIDUAL USER LLM ACCOUNT ARCHITECTURE (MULTI-TENANT BYOK & OAUTH)
# ==============================================================================

@bp.route("/api/sentinel/user/llm/providers", methods=["GET"])
def sentinel_user_llm_providers_api():
    """Returns the LLM provider connections catalog strictly for the current user."""
    user_id = get_current_user_id()
    overview = user_llm_manager.get_user_overview(user_id=user_id)
    return jsonify(overview)


@bp.route("/api/sentinel/user/llm/connect", methods=["POST"])
def sentinel_user_llm_connect_api():
    """Connects or updates an individual LLM provider account with encryption at rest."""
    user_id = get_current_user_id()
    data = request.get_json(silent=True) or {}
    provider_id = (data.get("provider_id") or "").strip().lower()
    api_key = data.get("api_key")
    model = data.get("model")
    base_url = data.get("base_url")
    auth_method = data.get("auth_method", "api_key")
    oauth_token = data.get("oauth_token")

    if not provider_id:
        return jsonify({"error": "provider_id est obligatoire."}), 400

    try:
        res = user_llm_manager.connect_provider(
            user_id=user_id,
            provider_id=provider_id,
            api_key=api_key,
            model=model,
            base_url=base_url,
            auth_method=auth_method,
            oauth_token=oauth_token
        )
        return jsonify(res)
    except Exception as e:
        return jsonify({"error": str(e)}), 400


@bp.route("/api/sentinel/user/llm/disconnect/<provider_id>", methods=["DELETE"])
def sentinel_user_llm_disconnect_api(provider_id):
    """Disconnects and securely wipes stored credentials strictly for the current user."""
    user_id = get_current_user_id()
    ok = user_llm_manager.disconnect_provider(user_id=user_id, provider_id=provider_id.lower().strip())
    return jsonify({"success": ok, "provider_id": provider_id, "user_id": user_id})


@bp.route("/api/sentinel/user/llm/active", methods=["POST"])
def sentinel_user_llm_active_api():
    """Sets the active/preferred provider and model for the current user."""
    user_id = get_current_user_id()
    data = request.get_json(silent=True) or {}
    provider_id = (data.get("provider_id") or "").strip().lower()
    model = data.get("model")

    if not provider_id:
        return jsonify({"error": "provider_id est obligatoire."}), 400

    try:
        res = user_llm_manager.set_user_active_provider(user_id=user_id, provider_id=provider_id, model=model)
        return jsonify(res)
    except Exception as e:
        return jsonify({"error": str(e)}), 400


@bp.route("/api/sentinel/user/llm/test", methods=["POST"])
def sentinel_user_llm_test_api():
    """Validates connectivity to a provider using provided or saved user credentials."""
    user_id = get_current_user_id()
    data = request.get_json(silent=True) or {}
    provider_id = (data.get("provider_id") or "mock").strip().lower()
    api_key = data.get("api_key")
    model = data.get("model")
    base_url = data.get("base_url")

    # If api_key not provided, try to load from user's encrypted store
    if not api_key and provider_id != "mock":
        prov, meta = user_llm_manager.resolve_user_llm_instance(user_id, override_provider_id=provider_id, override_model=model)
        if not meta.get("is_user_custom"):
            return jsonify({"healthy": False, "message": "Aucun compte connecté pour ce fournisseur"}), 400
        health = prov.health_check()
        return jsonify(health)

    prov = get_provider(provider_id=provider_id, api_key=api_key or "", model=model or "", base_url=base_url or "")
    health = prov.health_check()
    return jsonify(health)


@bp.route("/api/sentinel/admin/llm-stats", methods=["GET"])
@admin_owner_required
def sentinel_admin_llm_stats_api():
    """Returns global multi-tenant LLM connection telemetry without leaking user secrets."""
    stats = user_llm_manager.get_admin_telemetry_stats()
    return jsonify(stats)


# ==============================================================================
# CLAUDE PRO/MAX VIA LOCAL MCP CONNECTOR (1-CLICK SETUP)
# ==============================================================================

def _is_loopback_request() -> bool:
    """True only when the HTTP client connects directly from localhost."""
    addr = (request.remote_addr or "").strip()
    return addr in ("127.0.0.1", "::1")


@bp.route("/api/mcp/config", methods=["GET"])
def mcp_setup_config_api():
    """Returns 1-click Claude Desktop / Claude Code MCP installation snippets."""
    from .mcp_setup import build_mcp_setup_payload

    base_url = request.host_url.rstrip("/")
    payload = build_mcp_setup_payload(base_url=base_url, is_local=_is_loopback_request())
    return jsonify(payload)


@bp.route("/api/mcp/install-local", methods=["POST"])
def mcp_install_local_api():
    """Installs SiteCloner MCP entry into local Claude Desktop config (localhost only)."""
    if not _is_loopback_request():
        return jsonify({
            "success": False,
            "error": "Installation locale directe reservee a une instance localhost. Copiez la config ou la commande CLI."
        }), 403

    from .mcp_setup import install_in_claude_desktop

    base_url = request.host_url.rstrip("/")
    result = install_in_claude_desktop(base_url=base_url)
    return jsonify(result), (200 if result.get("success") else 400)


@bp.route("/api/mcp/test", methods=["POST"])
def mcp_test_server_api():
    """Validates that mcp_server.py loads cleanly and lists available MCP tools."""
    from .mcp_setup import test_mcp_server_health

    health = test_mcp_server_health()
    return jsonify(health), (200 if health.get("healthy") else 500)


# ==============================================================================
# SAAS PLANS & QUOTAS API (FREE / PRO / ENTERPRISE)
# ==============================================================================

@bp.route("/api/plans", methods=["GET"])
def security_plans_status_api():
    """Returns the 3-tier catalog, active offer, and current monthly scan quota."""
    user_id = get_current_user_id()
    is_admin = bool(session.get("admin"))
    return jsonify(get_user_plan_status(user_id, is_admin=is_admin, is_local=_is_loopback_request()))


@bp.route("/api/plans/checkout", methods=["POST"])
def security_plans_checkout_api():
    """Starts a Stripe subscription Checkout or local/admin activation for an offer."""
    data = request.get_json(silent=True) or {}
    plan_id = (data.get("plan_id") or "").strip().lower()
    scope = (data.get("scope") or "").strip().lower() or None
    email = (data.get("email") or "").strip()
    user_id = get_current_user_id()
    is_admin = bool(session.get("admin"))
    result = create_plan_checkout(
        user_id=user_id,
        plan_id=plan_id,
        origin_url=request.host_url.rstrip("/"),
        email=email,
        is_admin=is_admin,
        is_local=_is_loopback_request(),
        scope=scope,
    )
    status_code = result.pop("status_code", 200 if result.get("success") else 400)
    return jsonify(result), status_code


@bp.route("/api/plans/stripe-success", methods=["GET"])
def security_plans_stripe_success_api():
    """Verifies Stripe Checkout session server-side before activating the plan."""
    session_id = (request.args.get("session_id") or "").strip()
    user_id = get_current_user_id()
    res = confirm_stripe_checkout_session(session_id, expected_user_id=user_id)
    if not res.get("success"):
        return redirect(f"{BASE}/?plan_error={urllib.parse.quote(res.get('error', 'Paiement invalide'))}")
    plan_id = res["plan_id"]
    if res.get("scope") == "cloner":
        return redirect(f"/__sc/?plan_activated={plan_id}")
    if plan_id in ("enterprise", "suite_enterprise", "suite_business"):
        return redirect(f"{BASE}/sentinel?plan_activated={plan_id}")
    return redirect(f"{BASE}/?plan_activated={plan_id}")


@bp.route("/api/admin/plans", methods=["GET"])
@admin_owner_required
def security_admin_plans_list_api():
    """Lists user subscriptions and monthly usage for SaaS administrators."""
    return jsonify({"subscriptions": list_all_subscriptions()})


@bp.route("/api/admin/plans/assign", methods=["POST"])
@admin_owner_required
def security_admin_plans_assign_api():
    """Manually assigns an Ultron plan, Cloner plan, or Suite Bundle to a user_id."""
    data = request.get_json(silent=True) or {}
    target_uid = (data.get("user_id") or "").strip()
    plan_id = (data.get("plan_id") or "").strip().lower()
    scope = (data.get("scope") or "").strip().lower() or None
    email = (data.get("email") or "").strip()
    if not target_uid or not plan_id:
        return jsonify({"error": "user_id et plan_id sont obligatoires."}), 400
    try:
        sub = set_user_plan(target_uid, plan_id, source="admin_assign", email=email, scope=scope)
        return jsonify({"success": True, "subscription": sub})
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@bp.route("/api/sentinel/mandates", methods=["GET"])
@admin_owner_required
def sentinel_mandates_list():
    """Written authorisations. An offensive action without one is refused before it runs."""
    from .sentinel.mandates import list_mandates
    return jsonify({"mandates": list_mandates()})


@bp.route("/api/sentinel/mandates", methods=["POST"])
@admin_owner_required
def sentinel_mandates_create():
    import time as _time
    from .sentinel.mandates import create_mandate

    data = request.get_json(silent=True) or {}
    try:
        mandate = create_mandate(
            client_name=data.get("client_name", ""),
            scope=data.get("scope") or [],
            classification=data.get("classification", "audit"),
            starts_at=data.get("starts_at") or _time.time(),
            expires_at=data.get("expires_at"),
            approved_by=(data.get("approved_by") or "").strip() or "admin (session)",
            reference=data.get("reference", ""),
            notes=data.get("notes", ""),
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"mandate": mandate}), 201


@bp.route("/api/sentinel/mandates/<mandate_id>/revoke", methods=["POST"])
@admin_owner_required
def sentinel_mandates_revoke(mandate_id):
    from .sentinel.mandates import revoke_mandate

    data = request.get_json(silent=True) or {}
    if not revoke_mandate(mandate_id, data.get("revoked_by") or "admin (session)"):
        return jsonify({"error": "Mandat introuvable ou déjà révoqué."}), 404
    return jsonify({"status": "revoked"})


@bp.route("/api/sentinel/mandates/journal", methods=["GET"])
@admin_owner_required
def sentinel_mandates_journal():
    """Every allow/deny decision, newest first, with the integrity state of the hash chain."""
    from .sentinel.mandates import journal, verify_journal

    try:
        limit = int(request.args.get("limit", 200))
    except (TypeError, ValueError):
        limit = 200
    return jsonify({"entries": journal(limit), "integrity": verify_journal()})


@bp.route("/api/sentinel/ir/status", methods=["GET"])
@admin_owner_required
def sentinel_ir_status():
    from .sentinel import incident_response as ir
    return jsonify(ir.status())


@bp.route("/api/sentinel/ir/scan", methods=["POST"])
@admin_owner_required
def sentinel_ir_scan():
    from .sentinel import incident_response as ir
    data = request.get_json(silent=True) or {}
    try:
        window = int(data.get("window_minutes") or 60)
    except (TypeError, ValueError):
        window = 60
    result = ir.scan(window)
    incident = None
    if result["signals"]:
        incident = ir.open_incident(result["signals"], actor="admin (session)")
    return jsonify({**result, "incident": incident})


@bp.route("/api/sentinel/ir/incidents", methods=["GET"])
@admin_owner_required
def sentinel_ir_incidents():
    from .sentinel import incident_response as ir
    return jsonify({"incidents": ir.list_incidents(request.args.get("status") or None)})


@bp.route("/api/sentinel/ir/incidents/<incident_id>", methods=["GET"])
@admin_owner_required
def sentinel_ir_incident(incident_id):
    from .sentinel import incident_response as ir
    incident = ir.get_incident(incident_id)
    if not incident:
        return jsonify({"error": "Incident introuvable."}), 404
    return jsonify({"incident": incident})


@bp.route("/api/sentinel/ir/incidents/<incident_id>/contain", methods=["POST"])
@admin_owner_required
def sentinel_ir_contain(incident_id):
    from .sentinel import incident_response as ir
    data = request.get_json(silent=True) or {}
    actions = data.get("actions") or ["lockdown", "evidence"]
    try:
        result = ir.contain(incident_id, actions, actor="admin (session)",
                            ip=data.get("ip", ""), minutes=int(data.get("minutes") or 60))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify(result)


@bp.route("/api/sentinel/ir/incidents/<incident_id>/evidence", methods=["POST"])
@admin_owner_required
def sentinel_ir_evidence(incident_id):
    from .sentinel import incident_response as ir
    try:
        return jsonify(ir.collect_evidence(incident_id, actor="admin (session)"))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 404


@bp.route("/api/sentinel/ir/incidents/<incident_id>/verify-evidence", methods=["GET"])
@admin_owner_required
def sentinel_ir_verify_evidence(incident_id):
    from .sentinel import incident_response as ir
    return jsonify(ir.verify_evidence(incident_id))


@bp.route("/api/sentinel/ir/incidents/<incident_id>/resolve", methods=["POST"])
@admin_owner_required
def sentinel_ir_resolve(incident_id):
    from .sentinel import incident_response as ir
    data = request.get_json(silent=True) or {}
    try:
        return jsonify({"incident": ir.resolve(incident_id, data.get("note", ""), actor="admin (session)")})
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 404


@bp.route("/api/sentinel/ir/lockdown", methods=["POST"])
@admin_owner_required
def sentinel_ir_lockdown():
    """Emergency kill of the public site. Never disabled by configuration."""
    from .sentinel import incident_response as ir
    active = bool((request.get_json(silent=True) or {}).get("active"))
    if active:
        ir.set_control("lockdown", "1", "Verrouillage manuel depuis le panneau")
        log_event("IR_LOCKDOWN", "HIGH", "INCIDENT_RESPONSE", "Site verrouillé manuellement.")
    else:
        ir.release("admin (session)")
    return jsonify({"lockdown": ir.is_locked_down()})


@bp.route("/api/sentinel/self-audit/auth", methods=["GET"])
def sentinel_self_audit_auth():
    """Defensive self-audit of THIS application's authentication.

    Configuration-only: it reports how the login is protected (hashing, lockout, password policy,
    session cookies, CSRF, admin secret, temporary-password enforcement). It never submits a login
    attempt, so it cannot lock an account out and it is safe to run as often as needed.
    """
    checks = []

    def add(cid, title, status, detail, remediation=""):
        checks.append({"id": cid, "title": title, "status": status,
                       "detail": detail, "remediation": remediation})

    # 1. Password hashing
    try:
        from security.database import get_connection
        conn = get_connection()
        try:
            row = conn.execute("SELECT password_hash FROM users LIMIT 1").fetchone()
        finally:
            conn.close()
        raw = (row["password_hash"] if row else "") or ""
        method = raw.split("$", 1)[0] if raw else ""
        ok = method.startswith(("pbkdf2", "scrypt"))
        add("hashing", "Hachage des mots de passe", "pass" if ok else "fail",
            f"Algorithme détecté : {method or 'aucun compte utilisateur'}. Aucun mot de passe stocké en clair.",
            "" if ok else "Utiliser generate_password_hash (PBKDF2/scrypt) et jamais un hash nu.")
    except Exception as exc:
        add("hashing", "Hachage des mots de passe", "warn", f"Vérification impossible : {exc}", "")

    # 2. Login lockout
    try:
        import accounts as accounts_mod
        add("lockout", "Verrouillage après échecs", "pass",
            f"{accounts_mod.MAX_LOGIN_ATTEMPTS} échecs consécutifs → blocage {accounts_mod.LOCK_SECONDS}s par IP sur /account/api/login.",
            "")
    except Exception as exc:
        add("lockout", "Verrouillage après échecs", "fail", f"Module accounts indisponible : {exc}", "")

    # 3. Password policy
    try:
        import accounts as accounts_mod
        minimum = int(accounts_mod.MIN_PASSWORD_LEN)
        add("policy", "Longueur minimale du mot de passe",
            "pass" if minimum >= 8 else "warn",
            f"Longueur minimale acceptée : {minimum} caractères.",
            "" if minimum >= 8 else "Relever à 12 caractères minimum (recommandation OWASP).")
    except Exception as exc:
        add("policy", "Longueur minimale du mot de passe", "warn", f"Non déterminée : {exc}", "")

    # 4. Session cookie attributes
    try:
        from flask import current_app
        cfg = current_app.config
        http_only = bool(cfg.get("SESSION_COOKIE_HTTPONLY", False))
        samesite = (cfg.get("SESSION_COOKIE_SAMESITE") or "").lower()
        secure = bool(cfg.get("SESSION_COOKIE_SECURE", False))
        good = http_only and samesite in ("lax", "strict")
        add("cookies", "Attributs des cookies de session", "pass" if good else "warn",
            f"HttpOnly={http_only}, SameSite={samesite or 'absent'}, Secure={secure}.",
            "" if good else "Activer HttpOnly et SameSite=Lax au minimum ; Secure derrière HTTPS.")
    except Exception as exc:
        add("cookies", "Attributs des cookies de session", "warn", f"Non vérifiés : {exc}", "")

    # 5. CSRF on the admin login form
    try:
        import admin as admin_mod
        has_csrf = hasattr(admin_mod, "_check_csrf") and hasattr(admin_mod, "csrf_token")
        add("csrf", "Jeton CSRF sur la connexion admin", "pass" if has_csrf else "fail",
            "Formulaire /admin/login protégé par un jeton de session vérifié en temps constant."
            if has_csrf else "Aucun contrôle CSRF détecté sur le formulaire admin.",
            "" if has_csrf else "Ajouter un jeton CSRF par session et le vérifier avant de traiter le POST.")
    except Exception as exc:
        add("csrf", "Jeton CSRF sur la connexion admin", "warn", f"Non vérifié : {exc}", "")

    # 6. Admin secret hygiene
    try:
        import admin as admin_mod
        leftover = admin_mod.INITIAL_PW_FILE.exists()
        add("admin_secret", "Hygiène du secret administrateur",
            "warn" if leftover else "pass",
            "Le mot de passe admin initial est encore écrit en clair dans data/admin_initial_password.txt."
            if leftover else "Aucun mot de passe administrateur en clair sur le disque.",
            "Connectez-vous à /admin puis changez le mot de passe : le fichier est supprimé automatiquement."
            if leftover else "")
    except Exception as exc:
        add("admin_secret", "Hygiène du secret administrateur", "warn", f"Non vérifié : {exc}", "")

    # 7. Front-door protection in online mode
    try:
        import app as app_mod
        online = bool(getattr(app_mod, "ONLINE", False))
        has_password = bool(getattr(app_mod, "APP_PASSWORD", ""))
        ok = (not online) or has_password
        add("front_auth", "Protection d'accès en mode hébergé", "pass" if ok else "fail",
            "Mode hébergé et APP_PASSWORD renseigné." if ok
            else "Mode hébergé détecté sans APP_PASSWORD : l'application est ouverte à tous.",
            "" if ok else "Définir APP_PASSWORD (ou désactiver RENDER) avant exposition publique.")
    except Exception as exc:
        add("front_auth", "Protection d'accès en mode hébergé", "warn", f"Non vérifié : {exc}", "")

    # 8. Temporary-password enforcement (added with the admin reset feature)
    try:
        import accounts as accounts_mod
        enforced = hasattr(accounts_mod, "admin_reset_password") and hasattr(accounts_mod, "_gate_forced_password_change")
        add("temp_password", "Mots de passe temporaires", "pass" if enforced else "warn",
            "Un mot de passe réinitialisé par l'admin n'ouvre que la page de changement : le reste est refusé."
            if enforced else "Aucune obligation de changement après une réinitialisation.",
            "" if enforced else "Activer must_change_password et le verrou associé.")
    except Exception as exc:
        add("temp_password", "Mots de passe temporaires", "warn", f"Non vérifié : {exc}", "")

    passed = sum(1 for c in checks if c["status"] == "pass")
    failed = sum(1 for c in checks if c["status"] == "fail")
    warned = sum(1 for c in checks if c["status"] == "warn")
    from datetime import datetime, timezone
    return jsonify({
        "checks": checks,
        "summary": {"pass": passed, "warn": warned, "fail": failed, "total": len(checks),
                    "score": round(100 * passed / len(checks)) if checks else 0},
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "note": "Constat de configuration uniquement : aucun essai de connexion n'est envoyé.",
    })


# ==============================================================================
# PHASE 1: THREAT-INFORMED VULNERABILITY PRIORITIZATION ENGINE API (ADMIN ONLY)
# ==============================================================================

@bp.route("/api/sentinel/prioritization/dashboard", methods=["GET"])
@admin_owner_required
def sentinel_prioritization_dashboard_api():
    """Returns aggregated risk metrics and top prioritized CVEs correlated to assets."""
    limit = min(int(request.args.get("limit", 100) or 100), 500)
    return jsonify(get_risk_dashboard(limit=limit))


@bp.route("/api/sentinel/prioritization/cves", methods=["GET"])
@admin_owner_required
def sentinel_prioritization_cves_list_api():
    """Lists imported CVE intelligence records with CVSS, EPSS, KEV and exploit ref flags."""
    limit = min(int(request.args.get("limit", 100) or 100), 500)
    return jsonify({"cves": list_cve_catalog(limit=limit)})


@bp.route("/api/sentinel/prioritization/cves/import", methods=["POST"])
@admin_owner_required
def sentinel_prioritization_cves_import_api():
    """Imports CVE records from NIST NVD API v2.0 (by cve_ids/keyword) or a JSON feed payload."""
    data = request.get_json(silent=True) or {}
    if "payload" in data or "cves" in data or "vulnerabilities" in data:
        raw_payload = data.get("payload", data)
        try:
            res = import_cves_from_payload(raw_payload, source_name=str(data.get("source") or "json_import"))
            return jsonify(res), (200 if res.get("success") else 400)
        except ValueError as exc:
            return jsonify({"success": False, "error": str(exc)}), 400

    cve_ids = data.get("cve_ids")
    keyword = data.get("keyword")
    limit = int(data.get("limit", 10) or 10)
    res = fetch_and_import_nvd_cves(cve_ids=cve_ids, keyword=keyword, limit=limit)
    return jsonify(res), (200 if res.get("success") else 400)


@bp.route("/api/sentinel/prioritization/epss/sync", methods=["POST"])
@admin_owner_required
def sentinel_prioritization_epss_sync_api():
    """Synchronizes FIRST EPSS probability scores from live API, JSON payload, or CSV snapshot."""
    data = request.get_json(silent=True) or {}
    res = sync_epss_scores(
        cve_ids=data.get("cve_ids"),
        epss_payload=data.get("epss_payload"),
        csv_text=data.get("csv_text"),
    )
    return jsonify(res), (200 if res.get("success") else 502)


@bp.route("/api/sentinel/prioritization/kev/sync", methods=["POST"])
@admin_owner_required
def sentinel_prioritization_kev_sync_api():
    """Synchronizes the official CISA Known Exploited Vulnerabilities (KEV) catalog."""
    data = request.get_json(silent=True) or {}
    res = sync_cisa_kev_catalog(
        kev_payload=data.get("kev_payload"),
        auto_register_cves=bool(data.get("auto_register_cves", False)),
        limit_auto_register=int(data.get("limit_auto_register", 50) or 50),
    )
    return jsonify(res), (200 if res.get("success") else 502)


@bp.route("/api/sentinel/prioritization/kev", methods=["GET"])
@admin_owner_required
def sentinel_prioritization_kev_list_api():
    """Lists locally cached CISA KEV entries."""
    limit = min(int(request.args.get("limit", 50) or 50), 250)
    search = request.args.get("q", "")
    return jsonify({"entries": list_kev_entries(limit=limit, search=search)})


@bp.route("/api/sentinel/prioritization/correlate", methods=["POST"])
@admin_owner_required
def sentinel_prioritization_correlate_api():
    """Correlates imported CVEs against inventoried assets & calculates explainable priority scores."""
    data = request.get_json(silent=True) or {}
    res = run_prioritization_correlation(
        project_id=data.get("project_id"),
        include_unmatched_cves=bool(data.get("include_unmatched_cves", True)),
    )
    return jsonify(res)


@bp.route("/api/sentinel/prioritization/risks/<risk_id>/status", methods=["POST"])
@admin_owner_required
def sentinel_prioritization_risk_status_api(risk_id):
    """Updates workflow status ('open', 'mitigated', 'accepted_risk') of a prioritized risk."""
    data = request.get_json(silent=True) or {}
    try:
        updated = update_risk_status(risk_id, data.get("status", ""))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    if not updated:
        return jsonify({"error": "Risque priorisé introuvable."}), 404
    return jsonify({"success": True, "risk_id": risk_id, "status": data.get("status")})


# ==============================================================================
# PHASE 2: THEORETICAL ATTACK GRAPH API (ADMIN ONLY)
# ==============================================================================

@bp.route("/api/sentinel/attack-graph", methods=["GET"])
@admin_owner_required
def sentinel_attack_graph_api():
    """Builds and returns the theoretical attack graph (no active attacks executed)."""
    project_id = request.args.get("project_id") or None
    scenario_id = request.args.get("scenario_id") or None
    try:
        max_hops = int(request.args.get("max_hops", 5) or 5)
    except (TypeError, ValueError):
        max_hops = 5
    try:
        return jsonify(build_theoretical_attack_graph(project_id=project_id, scenario_id=scenario_id, max_hops=max_hops))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 404


@bp.route("/api/sentinel/attack-graph/scenarios", methods=["GET"])
@admin_owner_required
def sentinel_attack_graph_scenarios_api():
    """Lists predefined theoretical attack graph scenarios."""
    return jsonify({"scenarios": list_predefined_scenarios()})


@bp.route("/api/sentinel/attack-graph/relations", methods=["GET", "POST"])
@admin_owner_required
def sentinel_attack_graph_relations_api():
    """Lists or registers directed relationships between inventoried assets."""
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        try:
            rel = register_asset_relation(
                source_asset_id=data.get("source_asset_id", ""),
                target_asset_id=data.get("target_asset_id", ""),
                relation_type=data.get("relation_type", "depends_on"),
                protocol_port=data.get("protocol_port", ""),
                trust_boundary_crossed=bool(data.get("trust_boundary_crossed", True)),
                weight=float(data.get("weight", 1.0) or 1.0),
                notes=data.get("notes", ""),
            )
            return jsonify({"success": True, "relation": rel}), 201
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
    return jsonify({"relations": list_asset_relations()})


# ==============================================================================
# PHASE 3: FAIL-CLOSED PENTAGI ADAPTER API (ADMIN ONLY)
# ==============================================================================

@bp.route("/api/sentinel/pentagi/adapter/availability", methods=["GET"])
@admin_owner_required
def sentinel_pentagi_adapter_availability_api():
    """Returns live PentAGI backend availability, config, and capability statuses."""
    return jsonify({
        "config": pentagi_adapter.get_config(),
        "availability": pentagi_adapter.check_availability(),
    })


@bp.route("/api/sentinel/pentagi/adapter/config", methods=["GET", "POST"])
@admin_owner_required
def sentinel_pentagi_adapter_config_api():
    """Reads or updates the independent PentAGI adapter settings."""
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        actor = session.get("admin_username") or get_current_user_id()
        cfg = pentagi_adapter.update_config(
            server_url=data.get("server_url"),
            api_token=data.get("api_token"),
            is_enabled=data.get("is_enabled"),
            offensive_operations_enabled=data.get("offensive_operations_enabled"),
            allowed_environments=data.get("allowed_environments"),
            verify_ssl=data.get("verify_ssl"),
            timeout_seconds=data.get("timeout_seconds"),
            actor=actor,
        )
        return jsonify({"success": True, "config": cfg})
    return jsonify({"config": pentagi_adapter.get_config()})


@bp.route("/api/sentinel/pentagi/adapter/tasks", methods=["GET", "POST"])
@admin_owner_required
def sentinel_pentagi_adapter_tasks_api():
    """Lists or submits governed PentAGI tasks (offline backend reports 'unavailable')."""
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        target = (data.get("target") or "").strip()
        if not target:
            return jsonify({"error": "target est obligatoire."}), 400
        actor = session.get("admin_username") or get_current_user_id()
        res = pentagi_adapter.create_task(
            target=target,
            goal=(data.get("goal") or "Audit de sécurité encadré").strip(),
            capability_id=(data.get("capability_id") or "surface_audit").strip(),
            actor=actor,
            declared_environment=data.get("environment"),
            mandate_id=data.get("mandate_id"),
            options=data.get("options") or {},
        )
        status = res.get("status")
        code = 200 if res.get("success") else (403 if status == "denied" else (503 if status == "unavailable" else 400))
        return jsonify(res), code
    limit = min(int(request.args.get("limit", 50) or 50), 200)
    return jsonify({"tasks": pentagi_adapter.list_tasks(limit=limit)})


@bp.route("/api/sentinel/pentagi/adapter/tasks/<task_id>/results", methods=["GET"])
@admin_owner_required
def sentinel_pentagi_adapter_task_results_api(task_id):
    """Fetches and normalizes results for an adapter task."""
    actor = session.get("admin_username") or get_current_user_id()
    res = pentagi_adapter.fetch_results(task_id, actor=actor)
    return jsonify(res), (200 if res.get("success") else 400)


# ==============================================================================
# PHASE 4: PURPLE TEAM ISOLATED REPLAY API (ADMIN ONLY)
# ==============================================================================

@bp.route("/api/sentinel/purple-team/scenarios", methods=["GET"])
@admin_owner_required
def sentinel_purple_scenarios_api():
    """Lists MITRE ATT&CK defensive Purple Team scenarios."""
    return jsonify({"scenarios": list_purple_scenarios()})


@bp.route("/api/sentinel/purple-team/exercises", methods=["GET", "POST"])
@admin_owner_required
def sentinel_purple_exercises_api():
    """Lists or executes isolated Purple Team exercises inside lab environments."""
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        actor = session.get("admin_username") or get_current_user_id()
        try:
            res = run_purple_exercise(
                scenario_ids=data.get("scenario_ids"),
                target=data.get("target") or "innotech-lab.local",
                actor=actor,
                mandate_id=data.get("mandate_id") or "",
            )
            code = 200 if res.get("success") else 403
            return jsonify(res), code
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
    limit = min(int(request.args.get("limit", 25) or 25), 100)
    return jsonify({"exercises": list_purple_exercises(limit=limit)})


# ==============================================================================
# PHASE 5: AUDIT EVIDENCE & CRYPTOGRAPHIC CHAIN API (ADMIN ONLY)
# ==============================================================================

@bp.route("/api/sentinel/audit/evidence", methods=["GET"])
@admin_owner_required
def sentinel_audit_evidence_list_api():
    """Lists cryptographic operation evidences linked to mandates & existing guard chain."""
    phase = request.args.get("phase") or None
    limit = min(int(request.args.get("limit", 100) or 100), 300)
    return jsonify({
        "evidences": list_operation_evidences(limit=limit, phase=phase),
        "integrity": verify_audit_and_evidence_chains(),
    })


@bp.route("/api/sentinel/audit/verify", methods=["GET"])
@admin_owner_required
def sentinel_audit_verify_chains_api():
    """Verifies integrity of BOTH existing sentinel_guard_audit chain and evidence chain."""
    return jsonify(verify_audit_and_evidence_chains())


def init_security(app):
    init_db()
    init_plan_tables()
    init_sentinel_tables()
    init_asset_tables()
    init_shield_tables()
    init_remediation_tables()
    init_memory_tables()
    init_realtime_tables()
    init_kali_tables()
    init_user_llm_tables()
    init_pentagi_tables()
    init_prioritization_tables()
    init_attack_graph_tables()
    init_audit_evidence_tables()
    init_pentagi_adapter_tables()
    init_purple_team_tables()
    if not app.config.get("TESTING"):
        from .scheduler import start_background_scheduler
        start_background_scheduler(interval_seconds=60)
    app.register_blueprint(bp)
