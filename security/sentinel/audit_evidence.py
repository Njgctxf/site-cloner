"""
audit_evidence.py - Phase 5: Structured Proof & Chained Audit Evidence Registry
Extends (without replacing) the existing tamper-evident hash-chained decision journal
in `mandates.py` (`sentinel_guard_audit`) and `database.log_event`.

Associates every Sentinel operation with:
- Mandate (`mandate_id`)
- User (`actor`)
- Target (`target`)
- Date (`occurred_at`)
- Authorization (`authorization_status`, `authorization_reason`)
- Result (`result_summary`, `result_json`)
- Structured Evidence (`evidence_json`)
- Deterministic SHA-256 cryptographic digest (`evidence_sha256`) & hash chain linking
  directly into `sentinel_guard_audit.entry_hash`.
"""

from __future__ import annotations

import hashlib
import json
import threading
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from ..database import get_connection, log_event
from .mandates import get_mandate, journal as guard_journal, record_decision, verify_journal

_GENESIS = "0" * 64
_EVIDENCE_LOCK = threading.Lock()


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def init_audit_evidence_tables() -> None:
    """Initializes companion cryptographic proof table linked to sentinel_guard_audit."""
    conn = get_connection()
    conn.execute("""
    CREATE TABLE IF NOT EXISTS sentinel_operation_evidences (
        id TEXT PRIMARY KEY,
        occurred_at TEXT NOT NULL,
        phase TEXT NOT NULL,
        operation TEXT NOT NULL,
        actor TEXT NOT NULL,
        target TEXT NOT NULL,
        mandate_id TEXT NOT NULL DEFAULT '',
        authorization_status TEXT NOT NULL,
        authorization_reason TEXT NOT NULL DEFAULT '',
        result_summary TEXT NOT NULL DEFAULT '',
        result_json TEXT NOT NULL DEFAULT '{}',
        evidence_json TEXT NOT NULL DEFAULT '{}',
        evidence_sha256 TEXT NOT NULL,
        guard_entry_hash TEXT NOT NULL DEFAULT '',
        chain_prev_hash TEXT NOT NULL,
        chain_entry_hash TEXT NOT NULL
    )
    """)
    conn.commit()
    conn.close()


def record_operation_evidence(
    *,
    phase: str,
    operation: str,
    actor: str,
    target: str,
    authorization_status: str,
    authorization_reason: str,
    result_summary: str,
    result_data: Optional[Dict[str, Any]] = None,
    evidence_payload: Optional[Dict[str, Any]] = None,
    mandate_id: str = "",
    classification: str = "audit",
) -> Dict[str, Any]:
    """
    Records an immutable, SHA-256-fingerprinted operation proof entry and appends a
    linked decision entry to the existing `mandates.py` hash-chained journal.
    """
    init_audit_evidence_tables()

    op_id = f"evd_{uuid.uuid4().hex[:14]}"
    occurred_at = _now_iso()
    clean_actor = (actor or "system").strip()
    clean_target = (target or "internal").strip()
    clean_mandate = (mandate_id or "").strip()
    clean_status = (authorization_status or "unknown").strip().lower()
    allowed_flag = clean_status in ("allowed", "authorized", "isolated_lab", "completed")

    # Validate mandate metadata if provided (non-blocking if absent for purely defensive/lab ops)
    mandate_snapshot: Dict[str, Any] = {}
    if clean_mandate:
        m = get_mandate(clean_mandate)
        if m:
            mandate_snapshot = {
                "id": m["id"],
                "client_name": m["client_name"],
                "classification": m["classification"],
                "active": m["active"],
            }

    res_obj = result_data or {}
    ev_obj = evidence_payload or {}

    # Compute deterministic SHA-256 fingerprint over all structured proof attributes
    proof_body = {
        "id": op_id,
        "occurred_at": occurred_at,
        "phase": phase,
        "operation": operation,
        "actor": clean_actor,
        "target": clean_target,
        "mandate_id": clean_mandate,
        "mandate_snapshot": mandate_snapshot,
        "authorization_status": clean_status,
        "authorization_reason": authorization_reason,
        "result_summary": result_summary,
        "result": res_obj,
        "evidence": ev_obj,
    }
    evidence_sha256 = hashlib.sha256(_canonical(proof_body).encode("utf-8")).hexdigest()

    # Append to EXISTING hash-chained decision journal (`sentinel_guard_audit`) without replacing it
    guard_entry = record_decision(
        action=f"{phase}.{operation}",
        target=clean_target,
        tool=f"sentinel_{phase}",
        classification=classification,
        allowed=allowed_flag,
        reason=f"[{clean_status}] {authorization_reason} | proof_sha256={evidence_sha256[:16]}...",
        mandate_id=clean_mandate,
        actor=clean_actor,
    )
    guard_entry_hash = guard_entry.get("entry_hash", "")

    with _EVIDENCE_LOCK:
        conn = get_connection()
        try:
            last = conn.execute(
                "SELECT chain_entry_hash FROM sentinel_operation_evidences ORDER BY rowid DESC LIMIT 1"
            ).fetchone()
            prev_hash = last["chain_entry_hash"] if last else _GENESIS
            chain_payload = {
                "evidence_sha256": evidence_sha256,
                "guard_entry_hash": guard_entry_hash,
                "occurred_at": occurred_at,
                "id": op_id,
            }
            chain_hash = hashlib.sha256((prev_hash + "|" + _canonical(chain_payload)).encode("utf-8")).hexdigest()
            conn.execute("""
            INSERT INTO sentinel_operation_evidences (
                id, occurred_at, phase, operation, actor, target, mandate_id,
                authorization_status, authorization_reason, result_summary,
                result_json, evidence_json, evidence_sha256, guard_entry_hash,
                chain_prev_hash, chain_entry_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                op_id, occurred_at, phase, operation, clean_actor, clean_target, clean_mandate,
                clean_status, authorization_reason, result_summary,
                _canonical(res_obj), _canonical(ev_obj), evidence_sha256, guard_entry_hash,
                prev_hash, chain_hash
            ))
            conn.commit()
        finally:
            conn.close()

    log_event(
        "AUDIT_EVIDENCE_RECORDED",
        "INFO" if allowed_flag else "WARNING",
        "AUDIT_CHAIN",
        f"[{phase}/{operation}] cible={clean_target} acteur={clean_actor} mandat={clean_mandate or 'N/A'} sha256={evidence_sha256[:12]}"
    )

    return {
        "id": op_id,
        "occurred_at": occurred_at,
        "phase": phase,
        "operation": operation,
        "actor": clean_actor,
        "target": clean_target,
        "mandate_id": clean_mandate,
        "authorization_status": clean_status,
        "authorization_reason": authorization_reason,
        "result_summary": result_summary,
        "evidence_sha256": evidence_sha256,
        "guard_entry_hash": guard_entry_hash,
        "chain_prev_hash": prev_hash,
        "chain_entry_hash": chain_hash,
    }


def list_operation_evidences(limit: int = 100, phase: Optional[str] = None) -> List[Dict[str, Any]]:
    init_audit_evidence_tables()
    conn = get_connection()
    if phase:
        rows = conn.execute(
            "SELECT * FROM sentinel_operation_evidences WHERE phase = ? ORDER BY rowid DESC LIMIT ?",
            (phase, max(1, int(limit)))
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM sentinel_operation_evidences ORDER BY rowid DESC LIMIT ?",
            (max(1, int(limit)),)
        ).fetchall()
    conn.close()

    out: List[Dict[str, Any]] = []
    for r in rows:
        d = dict(r)
        d["result"] = json.loads(d.pop("result_json") or "{}")
        d["evidence"] = json.loads(d.pop("evidence_json") or "{}")
        out.append(d)
    return out


def verify_audit_and_evidence_chains() -> Dict[str, Any]:
    """
    Verifies BOTH the existing `mandates.py` chained journal (`sentinel_guard_audit`)
    AND the companion `sentinel_operation_evidences` cryptographic chain.
    """
    init_audit_evidence_tables()
    guard_status = verify_journal()

    conn = get_connection()
    rows = conn.execute("SELECT * FROM sentinel_operation_evidences ORDER BY rowid ASC").fetchall()
    conn.close()

    expected_prev = _GENESIS
    ev_ok = True
    broken_at = None
    reason = ""

    for r in rows:
        d = dict(r)
        if d["chain_prev_hash"] != expected_prev:
            ev_ok = False
            broken_at = d["id"]
            reason = "Chaîne des preuves rompue : chain_prev_hash incompatible."
            break
        chain_payload = {
            "evidence_sha256": d["evidence_sha256"],
            "guard_entry_hash": d["guard_entry_hash"],
            "occurred_at": d["occurred_at"],
            "id": d["id"],
        }
        recomputed = hashlib.sha256((expected_prev + "|" + _canonical(chain_payload)).encode("utf-8")).hexdigest()
        if recomputed != d["chain_entry_hash"]:
            ev_ok = False
            broken_at = d["id"]
            reason = "Preuve altérée : chain_entry_hash ne correspond pas au contenu."
            break
        expected_prev = d["chain_entry_hash"]

    return {
        "overall_integrity_ok": bool(guard_status.get("ok")) and ev_ok,
        "existing_guard_journal": guard_status,
        "evidence_chain": {
            "ok": ev_ok,
            "entries": len(rows),
            "broken_at": broken_at,
            "reason": reason,
        },
        "recent_guard_entries_count": len(guard_journal(limit=20)),
    }
