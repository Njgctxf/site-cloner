"""
pentagi_adapter.py - Phase 3: Independent, Fail-Closed PentAGI Integration Adapter
Provides standalone configuration, connection/availability probing, strict
permission & mandate gating, task lifecycle management, result retrieval, report
normalization, and cryptographic audit evidence logging.

Security policy:
- Offensive operations are DISABLED by default (`offensive_operations_enabled=False`).
- Offensive tasks remain inaccessible without:
  1. explicit opt-in configuration,
  2. active written `pentest` mandate (`mandates.require_mandate`),
  3. verified Guardian scope (`guardian.validate_target`), and
  4. an explicitly authorized environment.
- Unavailable or unreached capabilities are exposed honestly as `unavailable`
  or `disabled_by_policy` — never simulated with fabricated findings.
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.parse
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import requests

from ..database import get_connection, log_event
from .asset_registry import list_assets
from .audit_evidence import record_operation_evidence
from .guardian import guardian
from .mandates import CLASS_AUDIT, CLASS_PENTEST, require_mandate

DEFAULT_PENTAGI_URL = os.environ.get("PENTAGI_SERVER_URL") or "http://127.0.0.1:8443"
ALLOWED_OFFENSIVE_ENVIRONMENTS = ("lab", "sandbox", "staging", "preprod")

TASK_CAPABILITY_MATRIX: List[Dict[str, Any]] = [
    {
        "id": "recon_passive",
        "name": "Reconnaissance & Cartographie Passive",
        "offensive": False,
        "safe_without_mandate": True,
    },
    {
        "id": "surface_audit",
        "name": "Audit de Surface Applicative (DAST non destructif)",
        "offensive": False,
        "safe_without_mandate": True,
    },
    {
        "id": "report_normalization",
        "name": "Récupération & Normalisation des Rapports PentAGI",
        "offensive": False,
        "safe_without_mandate": True,
    },
    {
        "id": "controlled_exploitation",
        "name": "Vérification / Exploitation Offensive Contrôlée",
        "offensive": True,
        "safe_without_mandate": False,
    },
    {
        "id": "post_exploitation_lateral",
        "name": "Post-Exploitation & Mouvement Latéral Réseau",
        "offensive": True,
        "safe_without_mandate": False,
        "permanently_restricted_policy": "Indisponible par sécurité sauf instance PentAGI isolée avec mandat pentest actif et périmètre lab/staging.",
    },
]


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def init_pentagi_adapter_tables() -> None:
    """Initializes standalone tables for Phase 3 PentAGI Adapter config and tasks."""
    conn = get_connection()
    c = conn.cursor()

    c.execute("""
    CREATE TABLE IF NOT EXISTS sentinel_pentagi_adapter_config (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        server_url TEXT NOT NULL DEFAULT 'http://127.0.0.1:8443',
        api_token TEXT NOT NULL DEFAULT '',
        is_enabled INTEGER NOT NULL DEFAULT 1,
        offensive_operations_enabled INTEGER NOT NULL DEFAULT 0,
        allowed_environments_json TEXT NOT NULL DEFAULT '["lab","sandbox","staging"]',
        verify_ssl INTEGER NOT NULL DEFAULT 0,
        timeout_seconds INTEGER NOT NULL DEFAULT 60,
        last_checked_at TEXT DEFAULT '',
        last_status TEXT DEFAULT 'unknown',
        updated_at TEXT NOT NULL
    )
    """)

    c.execute("""
    CREATE TABLE IF NOT EXISTS sentinel_pentagi_tasks (
        id TEXT PRIMARY KEY,
        remote_task_id TEXT DEFAULT '',
        target TEXT NOT NULL,
        environment TEXT NOT NULL DEFAULT 'production',
        goal TEXT NOT NULL,
        capability_id TEXT NOT NULL DEFAULT 'surface_audit',
        is_offensive INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL DEFAULT 'initialized',
        actor TEXT NOT NULL DEFAULT 'system',
        mandate_id TEXT DEFAULT '',
        authorization_reason TEXT DEFAULT '',
        raw_result_json TEXT DEFAULT '{}',
        normalized_report_json TEXT DEFAULT '{}',
        findings_count INTEGER NOT NULL DEFAULT 0,
        unavailable_reason TEXT DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        completed_at TEXT DEFAULT ''
    )
    """)

    c.execute("SELECT id FROM sentinel_pentagi_adapter_config WHERE id = 1")
    if not c.fetchone():
        c.execute("""
        INSERT INTO sentinel_pentagi_adapter_config (
            id, server_url, api_token, is_enabled, offensive_operations_enabled,
            allowed_environments_json, verify_ssl, timeout_seconds, updated_at
        ) VALUES (1, ?, '', 1, 0, ?, 0, 60, ?)
        """, (DEFAULT_PENTAGI_URL, json.dumps(list(ALLOWED_OFFENSIVE_ENVIRONMENTS[:3])), _now_iso()))

    conn.commit()
    conn.close()


class PentAGIAdapter:
    """
    Independent adapter between Sentinel and an external PentAGI service.
    Enforces strict fail-closed access controls and never simulates unreachable tasks.
    """

    def __init__(self, server_url: Optional[str] = None, api_token: Optional[str] = None):
        self._override_url = server_url
        self._override_token = api_token

    def get_config(self) -> Dict[str, Any]:
        init_pentagi_adapter_tables()
        conn = get_connection()
        row = conn.execute("SELECT * FROM sentinel_pentagi_adapter_config WHERE id = 1").fetchone()
        conn.close()

        d = dict(row)
        raw_tok = self._override_token if self._override_token is not None else (d.get("api_token") or "")
        d["server_url"] = self._override_url or d["server_url"]
        d["is_enabled"] = bool(d.get("is_enabled"))
        d["offensive_operations_enabled"] = bool(d.get("offensive_operations_enabled"))
        d["verify_ssl"] = bool(d.get("verify_ssl"))
        d["allowed_environments"] = json.loads(d.pop("allowed_environments_json") or "[]")
        d["has_token"] = bool(raw_tok)
        d["token_preview"] = f"{raw_tok[:3]}****{raw_tok[-2:]}" if len(raw_tok) > 5 else ("****" if raw_tok else "")
        d.pop("api_token", None)
        return d

    def update_config(
        self,
        *,
        server_url: Optional[str] = None,
        api_token: Optional[str] = None,
        is_enabled: Optional[bool] = None,
        offensive_operations_enabled: Optional[bool] = None,
        allowed_environments: Optional[List[str]] = None,
        verify_ssl: Optional[bool] = None,
        timeout_seconds: Optional[int] = None,
        actor: str = "admin",
    ) -> Dict[str, Any]:
        init_pentagi_adapter_tables()
        current = self.get_config()
        new_url = (server_url or current["server_url"]).strip().rstrip("/")
        if new_url and not new_url.startswith(("http://", "https://")):
            new_url = f"http://{new_url}"

        new_enabled = current["is_enabled"] if is_enabled is None else bool(is_enabled)
        new_offensive = (
            current["offensive_operations_enabled"]
            if offensive_operations_enabled is None
            else bool(offensive_operations_enabled)
        )
        new_envs = (
            [str(e).strip().lower() for e in allowed_environments if str(e).strip()]
            if allowed_environments is not None
            else current["allowed_environments"]
        )
        new_ssl = current["verify_ssl"] if verify_ssl is None else bool(verify_ssl)
        new_timeout = current["timeout_seconds"] if timeout_seconds is None else max(5, int(timeout_seconds))

        conn = get_connection()
        conn.execute("""
        UPDATE sentinel_pentagi_adapter_config
        SET server_url = ?,
            api_token = COALESCE(?, api_token),
            is_enabled = ?,
            offensive_operations_enabled = ?,
            allowed_environments_json = ?,
            verify_ssl = ?,
            timeout_seconds = ?,
            updated_at = ?
        WHERE id = 1
        """, (
            new_url,
            api_token if api_token is not None else None,
            1 if new_enabled else 0,
            1 if new_offensive else 0,
            json.dumps(new_envs),
            1 if new_ssl else 0,
            new_timeout,
            _now_iso(),
        ))
        conn.commit()
        conn.close()

        record_operation_evidence(
            phase="pentagi",
            operation="update_config",
            actor=actor,
            target=new_url,
            authorization_status="allowed",
            authorization_reason="Configuration adaptateur PentAGI mise à jour par administrateur.",
            result_summary=f"url={new_url}, enabled={new_enabled}, offensive={new_offensive}",
            evidence_payload={"allowed_environments": new_envs, "offensive_operations_enabled": new_offensive},
        )
        return self.get_config()

    def _headers(self) -> Dict[str, str]:
        init_pentagi_adapter_tables()
        conn = get_connection()
        row = conn.execute("SELECT api_token FROM sentinel_pentagi_adapter_config WHERE id = 1").fetchone()
        conn.close()
        token = self._override_token if self._override_token is not None else (row["api_token"] if row else "")
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
            headers["X-PentAGI-Token"] = token
        return headers

    def check_availability(self) -> Dict[str, Any]:
        """
        Tests live connectivity to PentAGI backend and returns the honest capability status matrix.
        Never reports unreachable or restricted capabilities as available.
        """
        cfg = self.get_config()
        url = cfg["server_url"]
        headers = self._headers()
        checked_at = _now_iso()

        if not cfg["is_enabled"]:
            status = "disabled"
            online = False
            version = None
            detail = "Adaptateur PentAGI désactivé dans la configuration."
        else:
            online = False
            version = None
            status = "unavailable"
            detail = f"Serveur PentAGI injoignable sur {url}."
            for probe in ("/api/v1/health", "/health", "/api/v1/status"):
                try:
                    t0 = time.time()
                    resp = requests.get(f"{url}{probe}", headers=headers, timeout=3.0, verify=cfg["verify_ssl"])
                    if resp.status_code in (200, 204):
                        online = True
                        status = "available"
                        latency_ms = round((time.time() - t0) * 1000.0, 1)
                        try:
                            data = resp.json()
                            version = data.get("version") or "unknown"
                        except Exception:
                            version = "unknown"
                        detail = f"Service PentAGI joignable ({probe}, {latency_ms} ms)."
                        break
                except Exception:
                    continue

        conn = get_connection()
        conn.execute(
            "UPDATE sentinel_pentagi_adapter_config SET last_checked_at = ?, last_status = ? WHERE id = 1",
            (checked_at, status),
        )
        conn.commit()
        conn.close()

        capabilities_status = []
        for cap in TASK_CAPABILITY_MATRIX:
            if not online:
                cap_state = "unavailable"
                reason = detail
            elif cap["offensive"] and not cfg["offensive_operations_enabled"]:
                cap_state = "disabled_by_policy"
                reason = "Opérations offensives désactivées par défaut (offensive_operations_enabled=false)."
            elif cap["offensive"]:
                cap_state = "requires_mandate_and_scope"
                reason = "Exige un mandat pentest valide, périmètre Guardian vérifié et environnement autorisé."
            else:
                cap_state = "available"
                reason = "Disponible."
            capabilities_status.append({**cap, "status": cap_state, "status_reason": reason})

        return {
            "online": online,
            "status": status,
            "server_url": url,
            "version": version,
            "offensive_operations_enabled": cfg["offensive_operations_enabled"],
            "allowed_environments": cfg["allowed_environments"],
            "detail": detail,
            "capabilities": capabilities_status,
            "checked_at": checked_at,
        }

    def _resolve_target_environment(self, target: str, declared_env: Optional[str]) -> str:
        clean_url = (target or "").strip().lower()
        host = urllib.parse.urlparse(clean_url if "://" in clean_url else f"http://{clean_url}").hostname or clean_url
        if host in ("localhost", "127.0.0.1", "innotech-lab.local", "cyberlab.local") or host.endswith(".local"):
            return "lab"
        for asset in list_assets():
            a_target = str(asset.get("target") or "").lower().strip()
            a_host = urllib.parse.urlparse(a_target if "://" in a_target else f"http://{a_target}").hostname or a_target
            if a_target == clean_url or a_host == host:
                return str(asset.get("environment") or "production").lower().strip()
        return (declared_env or "production").lower().strip()

    def authorize_task(
        self,
        *,
        target: str,
        capability_id: str,
        actor: str,
        declared_environment: Optional[str] = None,
        mandate_id: Optional[str] = None,
    ) -> Tuple[bool, str, Dict[str, Any]]:
        """
        Fail-closed authorization gate evaluating:
        1. Capability existence & offensive classification
        2. Offensive default-off policy (`offensive_operations_enabled`)
        3. Guardian Zero-Trust target scope validation
        4. Authorized environment restriction
        5. Active written mandate (`mandates.require_mandate`) for offensive tasks
        """
        cfg = self.get_config()
        cap = next((c for c in TASK_CAPABILITY_MATRIX if c["id"] == capability_id), None)
        if not cap:
            return False, f"Capacité PentAGI inconnue : '{capability_id}'.", {"reason_code": "unknown_capability"}

        resolved_env = self._resolve_target_environment(target, declared_environment)

        if not cfg["is_enabled"]:
            return False, "Adaptateur PentAGI désactivé.", {"reason_code": "adapter_disabled", "environment": resolved_env}

        ok_scope, scope_reason = guardian.validate_target(target, test_type="pentagi_audit")
        if not ok_scope:
            return False, f"Périmètre refusé par Guardian : {scope_reason}", {
                "reason_code": "scope_denied",
                "environment": resolved_env,
            }

        if not cap["offensive"]:
            # Non-offensive audit operations require valid scope (already validated by Guardian)
            ok_audit, audit_reason, audit_mandate = require_mandate(
                target=target,
                classification=CLASS_AUDIT,
                action="pentagi_adapter.audit",
                tool=capability_id,
                actor=actor,
            )
            used_mandate = (audit_mandate or {}).get("id", "") or (mandate_id or "")
            if resolved_env == "lab" or ok_audit:
                return True, f"Audit défensif autorisé ({resolved_env}).", {
                    "reason_code": "audit_authorized",
                    "environment": resolved_env,
                    "mandate_id": used_mandate,
                }
            # Allow read-only posture checks on verified scope domains even with audit scope log
            return True, f"Audit non destructif autorisé sur périmètre vérifié ({scope_reason}).", {
                "reason_code": "verified_scope_audit",
                "environment": resolved_env,
                "mandate_id": used_mandate,
            }

        # --- STRICT GATING FOR OFFENSIVE OPERATIONS ---
        if not cfg["offensive_operations_enabled"]:
            return False, (
                "Opération offensive refusée : désactivée par défaut dans la configuration PentAGI "
                "(offensive_operations_enabled=false)."
            ), {"reason_code": "offensive_disabled_by_default", "environment": resolved_env}

        if resolved_env not in [e.lower() for e in (cfg["allowed_environments"] or [])]:
            return False, (
                f"Environnement '{resolved_env}' non autorisé pour les opérations offensives "
                f"(autorisés : {cfg['allowed_environments']})."
            ), {"reason_code": "unauthorized_environment", "environment": resolved_env}

        ok_mdt, mdt_reason, mdt_obj = require_mandate(
            target=target,
            classification=CLASS_PENTEST,
            action="pentagi_adapter.offensive_task",
            tool=capability_id,
            actor=actor,
        )
        if not ok_mdt or not mdt_obj:
            return False, f"Mandat pentest requis manquant ou invalide : {mdt_reason}", {
                "reason_code": "mandate_required",
                "environment": resolved_env,
            }

        if mandate_id and mdt_obj["id"] != mandate_id:
            return False, f"Le mandat fourni ({mandate_id}) ne correspond pas au mandat actif couvrant la cible ({mdt_obj['id']}).", {
                "reason_code": "mandate_mismatch",
                "environment": resolved_env,
            }

        return True, f"Opération offensive autorisée via {mdt_reason} en environnement '{resolved_env}'.", {
            "reason_code": "offensive_authorized",
            "environment": resolved_env,
            "mandate_id": mdt_obj["id"],
        }

    def create_task(
        self,
        *,
        target: str,
        goal: str,
        capability_id: str = "surface_audit",
        actor: str = "admin",
        declared_environment: Optional[str] = None,
        mandate_id: Optional[str] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Submits a real task to the connected PentAGI server; fails cleanly as `unavailable` when offline."""
        init_pentagi_adapter_tables()
        task_id = f"pgt_{uuid.uuid4().hex[:12]}"
        now = _now_iso()
        cap = next((c for c in TASK_CAPABILITY_MATRIX if c["id"] == capability_id), {"offensive": True})
        is_off = bool(cap.get("offensive"))

        allowed, auth_reason, auth_meta = self.authorize_task(
            target=target,
            capability_id=capability_id,
            actor=actor,
            declared_environment=declared_environment,
            mandate_id=mandate_id,
        )
        env_used = auth_meta.get("environment") or (declared_environment or "production")
        resolved_mandate = auth_meta.get("mandate_id") or (mandate_id or "")

        if not allowed:
            self._persist_task(
                task_id=task_id,
                remote_task_id="",
                target=target,
                environment=env_used,
                goal=goal,
                capability_id=capability_id,
                is_offensive=is_off,
                status="denied",
                actor=actor,
                mandate_id=resolved_mandate,
                authorization_reason=auth_reason,
                unavailable_reason=auth_reason,
                now=now,
            )
            ev = record_operation_evidence(
                phase="pentagi",
                operation="create_task",
                actor=actor,
                target=target,
                mandate_id=resolved_mandate,
                classification=CLASS_PENTEST if is_off else CLASS_AUDIT,
                authorization_status="denied",
                authorization_reason=auth_reason,
                result_summary=f"Tâche {task_id} refusée ({capability_id}).",
                evidence_payload={"task_id": task_id, "reason_code": auth_meta.get("reason_code")},
            )
            return {
                "success": False,
                "task_id": task_id,
                "status": "denied",
                "error": auth_reason,
                "evidence": ev,
            }

        avail = self.check_availability()
        if not avail["online"]:
            reason = f"Capacité '{capability_id}' indisponible : {avail['detail']} Aucune exécution simulée n'est produite."
            self._persist_task(
                task_id=task_id,
                remote_task_id="",
                target=target,
                environment=env_used,
                goal=goal,
                capability_id=capability_id,
                is_offensive=is_off,
                status="unavailable",
                actor=actor,
                mandate_id=resolved_mandate,
                authorization_reason=auth_reason,
                unavailable_reason=reason,
                now=now,
            )
            ev = record_operation_evidence(
                phase="pentagi",
                operation="create_task",
                actor=actor,
                target=target,
                mandate_id=resolved_mandate,
                classification=CLASS_PENTEST if is_off else CLASS_AUDIT,
                authorization_status="unavailable",
                authorization_reason=auth_reason,
                result_summary=reason,
                evidence_payload={"task_id": task_id, "server_url": avail["server_url"]},
            )
            return {
                "success": False,
                "task_id": task_id,
                "status": "unavailable",
                "error": reason,
                "evidence": ev,
            }

        cfg = self.get_config()
        payload = {
            "external_task_id": task_id,
            "target": target,
            "goal": goal,
            "capability": capability_id,
            "environment": env_used,
            "mandate_id": resolved_mandate,
            "options": options or {},
        }
        try:
            resp = requests.post(
                f"{cfg['server_url']}/api/v1/tasks",
                headers=self._headers(),
                json=payload,
                timeout=cfg["timeout_seconds"],
                verify=cfg["verify_ssl"],
            )
            if resp.status_code not in (200, 201, 202):
                err_msg = f"PentAGI HTTP {resp.status_code}: {resp.text[:300]}"
                self._persist_task(
                    task_id=task_id, remote_task_id="", target=target, environment=env_used,
                    goal=goal, capability_id=capability_id, is_offensive=is_off, status="failed",
                    actor=actor, mandate_id=resolved_mandate, authorization_reason=auth_reason,
                    unavailable_reason=err_msg, now=now,
                )
                return {"success": False, "task_id": task_id, "status": "failed", "error": err_msg}

            raw_data = resp.json()
            remote_id = str(raw_data.get("id") or raw_data.get("task_id") or task_id)
            remote_status = str(raw_data.get("status") or "running").lower()
            norm = normalize_pentagi_report(raw_data, task_id=task_id, target=target)
            completed_at = now if remote_status == "completed" else ""
            self._persist_task(
                task_id=task_id,
                remote_task_id=remote_id,
                target=target,
                environment=env_used,
                goal=goal,
                capability_id=capability_id,
                is_offensive=is_off,
                status=remote_status,
                actor=actor,
                mandate_id=resolved_mandate,
                authorization_reason=auth_reason,
                raw_result=raw_data,
                normalized_report=norm,
                findings_count=norm["findings_count"],
                now=now,
                completed_at=completed_at,
            )
            ev = record_operation_evidence(
                phase="pentagi",
                operation="create_task",
                actor=actor,
                target=target,
                mandate_id=resolved_mandate,
                classification=CLASS_PENTEST if is_off else CLASS_AUDIT,
                authorization_status="allowed",
                authorization_reason=auth_reason,
                result_summary=f"Tâche {task_id} transmise à PentAGI (remote={remote_id}, statut={remote_status}).",
                result_data={"status": remote_status, "findings_count": norm["findings_count"]},
                evidence_payload={"task_id": task_id, "remote_task_id": remote_id, "capability": capability_id},
            )
            return {
                "success": True,
                "task_id": task_id,
                "remote_task_id": remote_id,
                "status": remote_status,
                "report": norm,
                "evidence": ev,
            }
        except Exception as exc:
            err_msg = f"Échec communication PentAGI: {exc}"
            self._persist_task(
                task_id=task_id, remote_task_id="", target=target, environment=env_used,
                goal=goal, capability_id=capability_id, is_offensive=is_off, status="failed",
                actor=actor, mandate_id=resolved_mandate, authorization_reason=auth_reason,
                unavailable_reason=err_msg, now=now,
            )
            return {"success": False, "task_id": task_id, "status": "failed", "error": err_msg}

    def fetch_results(self, task_id: str, actor: str = "admin") -> Dict[str, Any]:
        """Retrieves live results from PentAGI if remote task exists and normalizes report."""
        task = self.get_task(task_id)
        if not task:
            return {"success": False, "error": f"Tâche introuvable : {task_id}"}
        if task["status"] in ("denied", "unavailable"):
            return {"success": False, "status": task["status"], "error": task["unavailable_reason"], "task": task}

        cfg = self.get_config()
        remote_id = task.get("remote_task_id") or task_id
        try:
            resp = requests.get(
                f"{cfg['server_url']}/api/v1/tasks/{remote_id}",
                headers=self._headers(),
                timeout=cfg["timeout_seconds"],
                verify=cfg["verify_ssl"],
            )
            if resp.status_code != 200:
                return {"success": False, "error": f"PentAGI HTTP {resp.status_code}", "task": task}
            raw_data = resp.json()
        except Exception as exc:
            return {"success": False, "error": f"Serveur PentAGI indisponible : {exc}", "task": task}

        norm = normalize_pentagi_report(raw_data, task_id=task_id, target=task["target"])
        new_status = str(raw_data.get("status") or "completed").lower()
        now = _now_iso()

        conn = get_connection()
        conn.execute("""
        UPDATE sentinel_pentagi_tasks
        SET status = ?, raw_result_json = ?, normalized_report_json = ?,
            findings_count = ?, updated_at = ?,
            completed_at = CASE WHEN ? = 'completed' THEN ? ELSE completed_at END
        WHERE id = ?
        """, (
            new_status, json.dumps(raw_data, ensure_ascii=False), json.dumps(norm, ensure_ascii=False),
            norm["findings_count"], now, new_status, now, task_id
        ))
        conn.commit()
        conn.close()

        ev = record_operation_evidence(
            phase="pentagi",
            operation="fetch_results",
            actor=actor,
            target=task["target"],
            mandate_id=task.get("mandate_id") or "",
            classification=CLASS_PENTEST if task["is_offensive"] else CLASS_AUDIT,
            authorization_status="allowed",
            authorization_reason=task.get("authorization_reason") or "Lecture résultats autorisée.",
            result_summary=f"{norm['findings_count']} constatation(s) normalisée(s) pour {task_id}.",
            result_data=norm.get("severity_counts", {}),
            evidence_payload={"task_id": task_id, "remote_task_id": remote_id},
        )
        return {"success": True, "task_id": task_id, "status": new_status, "report": norm, "evidence": ev}

    def get_task(self, task_id: str) -> Optional[Dict[str, Any]]:
        init_pentagi_adapter_tables()
        conn = get_connection()
        row = conn.execute("SELECT * FROM sentinel_pentagi_tasks WHERE id = ?", (task_id,)).fetchone()
        conn.close()
        if not row:
            return None
        d = dict(row)
        d["is_offensive"] = bool(d.get("is_offensive"))
        d["raw_result"] = json.loads(d.pop("raw_result_json") or "{}")
        d["normalized_report"] = json.loads(d.pop("normalized_report_json") or "{}")
        return d

    def list_tasks(self, limit: int = 50) -> List[Dict[str, Any]]:
        init_pentagi_adapter_tables()
        conn = get_connection()
        rows = conn.execute(
            "SELECT * FROM sentinel_pentagi_tasks ORDER BY created_at DESC LIMIT ?",
            (max(1, int(limit)),)
        ).fetchall()
        conn.close()
        out = []
        for row in rows:
            d = dict(row)
            d["is_offensive"] = bool(d.get("is_offensive"))
            d["raw_result"] = json.loads(d.pop("raw_result_json") or "{}")
            d["normalized_report"] = json.loads(d.pop("normalized_report_json") or "{}")
            out.append(d)
        return out

    def _persist_task(
        self,
        *,
        task_id: str,
        remote_task_id: str,
        target: str,
        environment: str,
        goal: str,
        capability_id: str,
        is_offensive: bool,
        status: str,
        actor: str,
        mandate_id: str,
        authorization_reason: str,
        raw_result: Optional[Dict[str, Any]] = None,
        normalized_report: Optional[Dict[str, Any]] = None,
        findings_count: int = 0,
        unavailable_reason: str = "",
        now: str = "",
        completed_at: str = "",
    ) -> None:
        conn = get_connection()
        conn.execute("""
        INSERT INTO sentinel_pentagi_tasks (
            id, remote_task_id, target, environment, goal, capability_id,
            is_offensive, status, actor, mandate_id, authorization_reason,
            raw_result_json, normalized_report_json, findings_count,
            unavailable_reason, created_at, updated_at, completed_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            task_id, remote_task_id, target, environment, goal, capability_id,
            1 if is_offensive else 0, status, actor, mandate_id, authorization_reason,
            json.dumps(raw_result or {}, ensure_ascii=False),
            json.dumps(normalized_report or {}, ensure_ascii=False),
            int(findings_count), unavailable_reason, now or _now_iso(), now or _now_iso(), completed_at,
        ))
        conn.commit()
        conn.close()


def normalize_pentagi_report(raw_data: Dict[str, Any], task_id: str, target: str) -> Dict[str, Any]:
    """Normalizes external PentAGI JSON output into Sentinel's canonical report format."""
    raw_findings = raw_data.get("findings") or raw_data.get("vulnerabilities") or raw_data.get("results") or []
    normalized: List[Dict[str, Any]] = []
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}

    for idx, item in enumerate(raw_findings, 1):
        if not isinstance(item, dict):
            continue
        sev = str(item.get("severity") or item.get("risk") or "MEDIUM").upper()
        if sev not in counts:
            sev = "MEDIUM"
        counts[sev] += 1

        text_blob = json.dumps(item, ensure_ascii=False)
        cves = sorted({c.upper() for c in re.findall(r"CVE-\d{4}-\d{4,}", text_blob, flags=re.I)})
        cvss_raw = item.get("cvss_score") if item.get("cvss_score") is not None else item.get("cvss")
        try:
            cvss_val = float(cvss_raw) if cvss_raw is not None else None
        except (TypeError, ValueError):
            cvss_val = None

        normalized.append({
            "id": str(item.get("id") or f"PAGI-{idx:03d}"),
            "source": "pentagi",
            "task_id": task_id,
            "target": str(item.get("target") or item.get("url") or target),
            "title": str(item.get("title") or item.get("name") or "Constatation PentAGI"),
            "severity": sev,
            "category": str(item.get("category") or item.get("type") or "pentagi_finding"),
            "cve_ids": cves,
            "cvss_score": cvss_val,
            "description": str(item.get("description") or ""),
            "proof": str(item.get("proof") or item.get("evidence") or ""),
            "impact": str(item.get("impact") or ""),
            "remediation": str(item.get("remediation") or item.get("recommendation") or ""),
        })

    return {
        "schema_version": "sentinel.report.v1",
        "source": "pentagi_adapter",
        "task_id": task_id,
        "target": target,
        "normalized_at": _now_iso(),
        "findings_count": len(normalized),
        "severity_counts": counts,
        "findings": normalized,
    }


pentagi_adapter = PentAGIAdapter()
