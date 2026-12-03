"""
purple_team.py - Phase 4: Defensive Purple Team Scenario Replay Environment
Provides a library of defensive replay scenarios mapped to MITRE ATT&CK tactics
and techniques, executed strictly inside an explicitly isolated laboratory
environment (`innotech-lab.local`, `cyberlab.local`, or `environment='lab'`).

Compares expected detections against real observed telemetry from Sentinel's
WAF/runtime/anomaly/JWT sensors, computes detection coverage, identifies gaps,
and produces concrete hardening recommendations with Phase 5 cryptographic proof.
"""

from __future__ import annotations

import base64
import json
import time
import urllib.parse
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from ..database import get_connection, log_event
from ..network_guard import LAB_HOSTS
from .asset_registry import list_assets
from .audit_evidence import record_operation_evidence
from .jwt_engine import audit_jwt
from .realtime import ingest_request_event, init_realtime_tables
from .waf_signatures import inspect_request

ISOLATED_LAB_HOSTS = set(LAB_HOSTS) | {"innotech-lab.local", "cyberlab.local", "localhost", "127.0.0.1"}

PURPLE_SCENARIO_LIBRARY: Dict[str, Dict[str, Any]] = {
    "PT-T1190-SQLI": {
        "id": "PT-T1190-SQLI",
        "name": "Injection SQL sur Endpoint Public",
        "mitre_tactic_id": "TA0001",
        "mitre_tactic": "Initial Access",
        "mitre_technique_id": "T1190",
        "mitre_technique": "Exploit Public-Facing Application",
        "sensor_target": "realtime_waf",
        "description": "Rejeu d'une sonde SQLi différentielle sur formulaire de recherche en laboratoire isolé.",
        "events": [
            {
                "step": 1,
                "label": "Sonde UNION/OR SQLi dans query string",
                "method": "GET",
                "path": "/__sc/security/lab",
                "query_string": "q=' UNION SELECT username, password FROM lab_users --",
                "body": "",
                "headers": {"User-Agent": "PurpleTeam-Simulator/1.0"},
                "expected_detected": True,
                "expected_category": "sqli",
                "expected_min_severity": "HIGH",
            }
        ],
        "remediation_if_gap": "Activer la signature WAF SQLi stricte et les requêtes SQL paramétrées sur l'endpoint cible.",
    },
    "PT-T1059-XSS": {
        "id": "PT-T1059-XSS",
        "name": "Exécution Script Client (XSS Réfléchi/Stocké)",
        "mitre_tactic_id": "TA0002",
        "mitre_tactic": "Execution",
        "mitre_technique_id": "T1059.007",
        "mitre_technique": "Command and Scripting Interpreter: JavaScript",
        "sensor_target": "realtime_waf",
        "description": "Rejeu d'une charge XSS balisée dans le corps POST pour valider le capteur WAF.",
        "events": [
            {
                "step": 1,
                "label": "Payload XSS <script> dans commentaire sandbox",
                "method": "POST",
                "path": "/__sc/security/lab/comment",
                "query_string": "",
                "body": "author=purple&content=<script>alert('sentinel_purple_test')</script>",
                "headers": {"User-Agent": "PurpleTeam-Simulator/1.0", "Content-Type": "application/x-www-form-urlencoded"},
                "expected_detected": True,
                "expected_category": "xss",
                "expected_min_severity": "MEDIUM",
            }
        ],
        "remediation_if_gap": "Renforcer les règles WAF XSS, appliquer l'encodage contextuel HTML et une CSP sans 'unsafe-inline'.",
    },
    "PT-T1083-TRAVERSAL": {
        "id": "PT-T1083-TRAVERSAL",
        "name": "Traversée de Répertoire / Lecture Fichiers Sensibles",
        "mitre_tactic_id": "TA0007",
        "mitre_tactic": "Discovery",
        "mitre_technique_id": "T1083",
        "mitre_technique": "File and Directory Discovery",
        "sensor_target": "realtime_waf",
        "description": "Rejeu d'une séquence d'échappement ../ vers /etc/passwd sur un endpoint de téléchargement lab.",
        "events": [
            {
                "step": 1,
                "label": "Séquence Path Traversal ../../etc/passwd",
                "method": "GET",
                "path": "/__sc/security/lab/download",
                "query_string": "file=../../../../etc/passwd",
                "body": "",
                "headers": {"User-Agent": "PurpleTeam-Simulator/1.0"},
                "expected_detected": True,
                "expected_category": "path_traversal",
                "expected_min_severity": "MEDIUM",
            }
        ],
        "remediation_if_gap": "Valider les chemins canoniques côté serveur (`Path.is_relative_to`) et détecter `../` dans le WAF.",
    },
    "PT-T1595-RECON-ENV": {
        "id": "PT-T1595-RECON-ENV",
        "name": "Reconnaissance Active de Fichiers Sensibles (.env / .git)",
        "mitre_tactic_id": "TA0043",
        "mitre_tactic": "Reconnaissance",
        "mitre_technique_id": "T1595.002",
        "mitre_technique": "Active Scanning: Vulnerability Scanning",
        "sensor_target": "realtime_waf",
        "description": "Rejeu de requêtes automatisées recherchant /.env et /.git/config pour évaluer la couverture capteur.",
        "events": [
            {
                "step": 1,
                "label": "Sonde HTTP /.env avec User-Agent scanner",
                "method": "GET",
                "path": "/.env",
                "query_string": "",
                "body": "",
                "headers": {"User-Agent": "Nuclei - Open-source project"},
                "expected_detected": True,
                "expected_category": "recon_probe",
                "expected_min_severity": "LOW",
            },
            {
                "step": 2,
                "label": "Sonde HTTP /.git/config",
                "method": "GET",
                "path": "/.git/config",
                "query_string": "",
                "body": "",
                "headers": {"User-Agent": "PurpleTeam-Simulator/1.0"},
                "expected_detected": True,
                "expected_category": "recon_probe",
                "expected_min_severity": "LOW",
            },
        ],
        "remediation_if_gap": "Ajouter une règle WAF/télémétrie dédiée aux sondes /.env et /.git/* et bloquer l'accès niveau Nginx/reverse-proxy.",
    },
    "PT-T1110-ANOMALY-BURST": {
        "id": "PT-T1110-ANOMALY-BURST",
        "name": "Rafale Comportementale Sans Payload (Simulation Brute-Force / Énumération)",
        "mitre_tactic_id": "TA0006",
        "mitre_tactic": "Credential Access",
        "mitre_technique_id": "T1110",
        "mitre_technique": "Brute Force",
        "sensor_target": "realtime_anomaly",
        "description": "Envoi de requêtes répétées en rafale isolée pour vérifier le déclenchement du détecteur d'anomalie de cadence.",
        "events": [
            {
                "step": 1,
                "label": "Rafale isolée de 18 requêtes rapides sur /login",
                "burst_count": 18,
                "method": "POST",
                "path": "/__sc/security/lab/login",
                "query_string": "",
                "body": "username=purple_probe",
                "headers": {"User-Agent": "PurpleTeam-Simulator/1.0"},
                "expected_detected": True,
                "expected_category": "anomaly_rate",
                "expected_min_severity": "MEDIUM",
            }
        ],
        "remediation_if_gap": "Abaisser le seuil de détection d'anomalie comportementale (`anomaly.py`) et activer le verrouillage HTTP 429.",
    },
    "PT-T1550-JWT-NONE": {
        "id": "PT-T1550-JWT-NONE",
        "name": "Altération Jeton JWT alg='none'",
        "mitre_tactic_id": "TA0005",
        "mitre_tactic": "Defense Evasion",
        "mitre_technique_id": "T1550.001",
        "mitre_technique": "Use Alternate Authentication Material: Application Access Token",
        "sensor_target": "jwt_audit",
        "description": "Rejeu d'un jeton JWT forgé avec alg='none' face au moteur de vérification JWT de Sentinel.",
        "events": [
            {
                "step": 1,
                "label": "Jeton JWT synthétique alg='none' avec role='admin'",
                "jwt_header": {"alg": "none", "typ": "JWT"},
                "jwt_payload": {"sub": "purple_lab_user", "role": "admin"},
                "expected_detected": True,
                "expected_category": "JWT_ALG_NONE_DECLARED",
                "expected_min_severity": "CRITICAL",
            }
        ],
        "remediation_if_gap": "Rejeter tout JWT dont l'en-tête déclare alg='none' dans le middleware d'authentification.",
    },
}

_SEVERITY_RANK = {"INFO": 1, "LOW": 2, "MEDIUM": 3, "HIGH": 4, "CRITICAL": 5}


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def init_purple_team_tables() -> None:
    """Initializes persistence table for isolated Purple Team exercise runs."""
    init_realtime_tables()
    conn = get_connection()
    conn.execute("""
    CREATE TABLE IF NOT EXISTS sentinel_purple_exercises (
        id TEXT PRIMARY KEY,
        scenario_id TEXT NOT NULL,
        target TEXT NOT NULL,
        actor TEXT NOT NULL,
        mandate_id TEXT DEFAULT '',
        mitre_technique_id TEXT NOT NULL,
        status TEXT NOT NULL,
        events_total INTEGER NOT NULL DEFAULT 0,
        events_detected INTEGER NOT NULL DEFAULT 0,
        coverage_percent REAL NOT NULL DEFAULT 0.0,
        gaps_count INTEGER NOT NULL DEFAULT 0,
        results_json TEXT NOT NULL DEFAULT '{}',
        gaps_json TEXT NOT NULL DEFAULT '[]',
        recommendations_json TEXT NOT NULL DEFAULT '[]',
        evidence_id TEXT DEFAULT '',
        created_at TEXT NOT NULL
    )
    """)
    conn.commit()
    conn.close()


def is_isolated_lab_target(target: str) -> bool:
    """Allows Purple Team replay ONLY on explicitly isolated lab hosts or assets with environment='lab'/'sandbox'."""
    raw = (target or "").strip().lower()
    if not raw:
        return False
    host = urllib.parse.urlparse(raw if "://" in raw else f"http://{raw}").hostname or raw
    if host in ISOLATED_LAB_HOSTS or host.endswith(".lab.local"):
        return True
    for a in list_assets():
        a_target = str(a.get("target") or "").lower().strip()
        a_host = urllib.parse.urlparse(a_target if "://" in a_target else f"http://{a_target}").hostname or a_target
        if (a_target == raw or a_host == host) and str(a.get("environment") or "").lower() in ("lab", "sandbox", "isolated"):
            return True
    return False


def list_purple_scenarios() -> List[Dict[str, Any]]:
    return [
        {
            "id": s["id"],
            "name": s["name"],
            "mitre_tactic_id": s["mitre_tactic_id"],
            "mitre_tactic": s["mitre_tactic"],
            "mitre_technique_id": s["mitre_technique_id"],
            "mitre_technique": s["mitre_technique"],
            "sensor_target": s["sensor_target"],
            "description": s["description"],
            "events_count": len(s["events"]),
        }
        for s in PURPLE_SCENARIO_LIBRARY.values()
    ]


def _cleanup_lab_telemetry(domain: str, sim_ip: str) -> None:
    """Removes synthetic Purple Team simulation IP blocklist entries so lab UX remains clean."""
    conn = get_connection()
    try:
        conn.execute("DELETE FROM sentinel_blocklist WHERE domain = ? AND source_ip = ?", (domain, sim_ip))
        conn.execute("DELETE FROM sentinel_incidents WHERE domain = ? AND source_ip = ?", (domain, sim_ip))
        conn.commit()
    except Exception:
        pass
    finally:
        conn.close()


def _b64u(obj: Dict[str, Any]) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("utf-8")


def run_purple_exercise(
    *,
    scenario_ids: Optional[List[str]] = None,
    target: str = "innotech-lab.local",
    actor: str = "admin",
    mandate_id: str = "",
) -> Dict[str, Any]:
    """
    Replays selected defensive Purple Team scenarios inside an explicitly isolated lab target,
    captures genuine observed detections vs expected detections, computes MITRE ATT&CK coverage,
    identifies detection gaps, and logs cryptographic Phase 5 evidence.
    """
    init_purple_team_tables()
    clean_target = (target or "innotech-lab.local").strip().lower()
    lab_domain = urllib.parse.urlparse(clean_target if "://" in clean_target else f"http://{clean_target}").hostname or clean_target

    if not is_isolated_lab_target(clean_target):
        reason = (
            f"Rejeu Purple Team refusé : '{clean_target}' n'est pas un laboratoire explicitement isolé "
            "(ex: innotech-lab.local, cyberlab.local ou actif avec environment='lab')."
        )
        ev = record_operation_evidence(
            phase="purple_team",
            operation="replay_denied",
            actor=actor,
            target=clean_target,
            mandate_id=mandate_id,
            authorization_status="denied",
            authorization_reason=reason,
            result_summary=reason,
        )
        return {"success": False, "status": "denied_not_isolated_lab", "error": reason, "evidence": ev}

    selected_ids = scenario_ids or list(PURPLE_SCENARIO_LIBRARY.keys())
    unknown = [sid for sid in selected_ids if sid not in PURPLE_SCENARIO_LIBRARY]
    if unknown:
        raise ValueError(f"Scénario(s) Purple Team inconnu(s) : {unknown}")

    exercise_id = f"purp_{uuid.uuid4().hex[:12]}"
    # Use TEST-NET-2 RFC 5737 synthetic address strictly for isolated lab telemetry replay
    sim_ip = f"198.51.100.{(uuid.uuid4().int % 200) + 10}"
    now = _now_iso()

    step_results: List[Dict[str, Any]] = []
    gaps: List[Dict[str, Any]] = []
    recommendations: List[str] = []
    seen_recs = set()

    total_events = 0
    detected_events = 0

    try:
        for sid in selected_ids:
            scn = PURPLE_SCENARIO_LIBRARY[sid]
            sensor = scn["sensor_target"]

            for ev_spec in scn["events"]:
                total_events += 1
                t0 = time.time()
                observed_detected = False
                observed_categories: List[str] = []
                observed_severity = "NONE"
                observed_blocked = False

                if sensor == "jwt_audit":
                    fake_jwt = f"{_b64u(ev_spec['jwt_header'])}.{_b64u(ev_spec['jwt_payload'])}."
                    jwt_findings = audit_jwt(fake_jwt)
                    if jwt_findings:
                        observed_detected = True
                        observed_categories = [f.get("id", "") for f in jwt_findings]
                        observed_severity = max(
                            (f.get("severity", "LOW") for f in jwt_findings),
                            key=lambda s: _SEVERITY_RANK.get(s, 0),
                        )
                        observed_blocked = True
                elif sensor == "realtime_anomaly":
                    burst = int(ev_spec.get("burst_count") or 15)
                    for _ in range(burst):
                        directive = ingest_request_event(
                            domain=lab_domain,
                            source_ip=sim_ip,
                            method=ev_spec["method"],
                            path=ev_spec["path"],
                            query_string=ev_spec.get("query_string", ""),
                            body=ev_spec.get("body", ""),
                            headers=ev_spec.get("headers") or {},
                        )
                        if directive.get("attack_detected") or directive.get("block"):
                            observed_detected = True
                            observed_blocked = observed_blocked or bool(directive.get("block"))
                            inc = directive.get("incident") or {}
                            if inc.get("severity"):
                                observed_severity = inc["severity"]
                            observed_categories.append("anomaly_rate")
                    observed_categories = sorted(set(observed_categories))
                else:
                    # Direct WAF inspection + isolated realtime pipeline ingestion
                    raw_hits = inspect_request(
                        ev_spec["method"],
                        ev_spec["path"],
                        ev_spec.get("query_string", ""),
                        ev_spec.get("body", ""),
                        ev_spec.get("headers") or {},
                        domain=lab_domain,
                    )
                    directive = ingest_request_event(
                        domain=lab_domain,
                        source_ip=sim_ip,
                        method=ev_spec["method"],
                        path=ev_spec["path"],
                        query_string=ev_spec.get("query_string", ""),
                        body=ev_spec.get("body", ""),
                        headers=ev_spec.get("headers") or {},
                    )
                    if raw_hits or directive.get("attack_detected") or directive.get("block"):
                        observed_detected = True
                        observed_blocked = bool(directive.get("block"))
                        observed_categories = sorted({h.get("category", "") for h in raw_hits if h.get("category")})
                        if raw_hits:
                            observed_severity = max(
                                (h.get("severity", "LOW") for h in raw_hits),
                                key=lambda s: _SEVERITY_RANK.get(s, 0),
                            )
                        elif directive.get("incident"):
                            observed_severity = directive["incident"].get("severity", "MEDIUM")

                latency_ms = round((time.time() - t0) * 1000.0, 2)
                exp_det = bool(ev_spec.get("expected_detected", True))
                exp_min_sev = str(ev_spec.get("expected_min_severity", "LOW")).upper()
                sev_ok = _SEVERITY_RANK.get(observed_severity, 0) >= _SEVERITY_RANK.get(exp_min_sev, 1)
                passed = (observed_detected == exp_det) and (not exp_det or sev_ok)

                if passed:
                    detected_events += 1
                else:
                    gap_msg = (
                        f"Lacune détectée sur {scn['mitre_technique_id']} ({scn['name']} — {ev_spec['label']}) : "
                        f"détection attendue={exp_det} (>={exp_min_sev}), observée={observed_detected} (sévérité={observed_severity})."
                    )
                    gaps.append({
                        "scenario_id": sid,
                        "mitre_technique_id": scn["mitre_technique_id"],
                        "mitre_technique": scn["mitre_technique"],
                        "event_label": ev_spec["label"],
                        "expected": {"detected": exp_det, "min_severity": exp_min_sev, "category": ev_spec.get("expected_category")},
                        "observed": {"detected": observed_detected, "severity": observed_severity, "categories": observed_categories},
                        "gap_description": gap_msg,
                    })
                    rec = f"[{scn['mitre_technique_id']}] {scn['remediation_if_gap']}"
                    if rec not in seen_recs:
                        seen_recs.add(rec)
                        recommendations.append(rec)

                step_results.append({
                    "scenario_id": sid,
                    "scenario_name": scn["name"],
                    "mitre_tactic_id": scn["mitre_tactic_id"],
                    "mitre_tactic": scn["mitre_tactic"],
                    "mitre_technique_id": scn["mitre_technique_id"],
                    "mitre_technique": scn["mitre_technique"],
                    "step": ev_spec["step"],
                    "event_label": ev_spec["label"],
                    "expected_detection": {
                        "detected": exp_det,
                        "category": ev_spec.get("expected_category"),
                        "min_severity": exp_min_sev,
                    },
                    "observed_result": {
                        "detected": observed_detected,
                        "categories": observed_categories,
                        "severity": observed_severity,
                        "blocked": observed_blocked,
                        "latency_ms": latency_ms,
                    },
                    "coverage_passed": passed,
                })
    finally:
        _cleanup_lab_telemetry(lab_domain, sim_ip)

    coverage_pct = round((detected_events / total_events) * 100.0, 2) if total_events else 0.0
    if not recommendations:
        recommendations.append("Couverture de détection satisfaisante sur l'ensemble des techniques MITRE ATT&CK rejouées.")

    mitre_matrix: Dict[str, Dict[str, Any]] = {}
    for st in step_results:
        tid = st["mitre_technique_id"]
        entry = mitre_matrix.setdefault(tid, {
            "technique_id": tid,
            "technique": st["mitre_technique"],
            "tactic": st["mitre_tactic"],
            "tested": 0,
            "detected": 0,
        })
        entry["tested"] += 1
        if st["coverage_passed"]:
            entry["detected"] += 1

    payload_summary = {
        "exercise_id": exercise_id,
        "target": clean_target,
        "isolated_lab": True,
        "events_total": total_events,
        "events_detected": detected_events,
        "coverage_percent": coverage_pct,
        "gaps_count": len(gaps),
    }

    ev = record_operation_evidence(
        phase="purple_team",
        operation="replay_exercise",
        actor=actor,
        target=clean_target,
        mandate_id=mandate_id,
        classification="audit",
        authorization_status="isolated_lab",
        authorization_reason=f"Rejeu défensif Purple Team autorisé en laboratoire isolé ({lab_domain}).",
        result_summary=f"Couverture {coverage_pct}% ({detected_events}/{total_events} détections conformes, {len(gaps)} lacune(s)).",
        result_data=payload_summary,
        evidence_payload={"mitre_matrix": list(mitre_matrix.values()), "gaps": gaps},
    )

    conn = get_connection()
    conn.execute("""
    INSERT INTO sentinel_purple_exercises (
        id, scenario_id, target, actor, mandate_id, mitre_technique_id,
        status, events_total, events_detected, coverage_percent, gaps_count,
        results_json, gaps_json, recommendations_json, evidence_id, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        exercise_id,
        ",".join(selected_ids),
        clean_target,
        actor,
        mandate_id,
        ",".join(sorted(mitre_matrix.keys())),
        "completed",
        total_events,
        detected_events,
        coverage_pct,
        len(gaps),
        json.dumps(step_results, ensure_ascii=False),
        json.dumps(gaps, ensure_ascii=False),
        json.dumps(recommendations, ensure_ascii=False),
        ev["id"],
        now,
    ))
    conn.commit()
    conn.close()

    log_event(
        "PURPLE_TEAM_EXERCISE_COMPLETED",
        "INFO",
        "PURPLE_TEAM",
        f"Exercice {exercise_id} sur {clean_target} : couverture {coverage_pct}% ({detected_events}/{total_events})."
    )

    return {
        "success": True,
        "exercise_id": exercise_id,
        "target": clean_target,
        "isolated_lab": True,
        "status": "completed",
        "summary": payload_summary,
        "mitre_coverage": list(mitre_matrix.values()),
        "results": step_results,
        "gaps": gaps,
        "recommendations": recommendations,
        "evidence": ev,
        "created_at": now,
    }


def list_purple_exercises(limit: int = 25) -> List[Dict[str, Any]]:
    init_purple_team_tables()
    conn = get_connection()
    rows = conn.execute(
        "SELECT * FROM sentinel_purple_exercises ORDER BY created_at DESC LIMIT ?",
        (max(1, int(limit)),)
    ).fetchall()
    conn.close()
    out = []
    for r in rows:
        d = dict(r)
        d["results"] = json.loads(d.pop("results_json") or "[]")
        d["gaps"] = json.loads(d.pop("gaps_json") or "[]")
        d["recommendations"] = json.loads(d.pop("recommendations_json") or "[]")
        out.append(d)
    return out
