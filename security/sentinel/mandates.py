#!/usr/bin/env python3
"""
mandates.py - Authorization by written mandate, plus a tamper-evident decision journal.

The Guardian already answers "is this target in the operator's scope" (domain ownership, local
lab, enterprise CIDR). That is a *technical* check on the target. It cannot answer the question a
professional offensive engagement actually has to answer:

    who authorised this, on which assets, until when, and for which class of action?

A mandate is that answer. Two consequences follow, and both are enforced in code:

* an offensive action is refused **before it runs** when no active mandate covers the target;
* every decision is appended to a hash-chained journal, so editing or deleting a past entry is
  detectable afterwards (`verify_journal()`).

There is deliberately no switch, environment variable, request parameter or admin toggle that
turns the mandate requirement off. The only way to run an offensive action is to create a mandate
that covers the target and the time window, and that fact is written to the journal.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import threading
import time
import urllib.parse
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

from security.database import get_connection

# Read-only / non-destructive testing.
CLASS_AUDIT = "audit"
# Exploitation of vulnerabilities is authorised.
CLASS_PENTEST = "pentest"
CLASS_RANK = {CLASS_AUDIT: 1, CLASS_PENTEST: 2}

SCOPE_DOMAIN = "domain"
SCOPE_CIDR = "cidr"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS sentinel_mandates (
    id             TEXT PRIMARY KEY,
    client_name    TEXT NOT NULL,
    reference      TEXT NOT NULL DEFAULT '',
    classification TEXT NOT NULL,
    scope_json     TEXT NOT NULL,
    starts_at      REAL NOT NULL,
    expires_at     REAL NOT NULL,
    approved_by    TEXT NOT NULL,
    notes          TEXT NOT NULL DEFAULT '',
    created_at     REAL NOT NULL,
    revoked_at     REAL,
    revoked_by     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_mandates_window ON sentinel_mandates(starts_at, expires_at);

CREATE TABLE IF NOT EXISTS sentinel_guard_audit (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    at             REAL NOT NULL,
    action         TEXT NOT NULL,
    target         TEXT NOT NULL DEFAULT '',
    tool           TEXT NOT NULL DEFAULT '',
    classification TEXT NOT NULL DEFAULT '',
    allowed        INTEGER NOT NULL,
    reason         TEXT NOT NULL DEFAULT '',
    mandate_id     TEXT NOT NULL DEFAULT '',
    actor          TEXT NOT NULL DEFAULT '',
    prev_hash      TEXT NOT NULL,
    entry_hash     TEXT NOT NULL
);
"""

_JOURNAL_LOCK = threading.Lock()
_GENESIS = "0" * 64


# ----------------------------------------------------------------------------- helpers

def _now() -> float:
    return time.time()


def _to_epoch(value: Any) -> float:
    """Accepts epoch seconds, an ISO-8601 string, or a date-only string."""
    if value is None or value == "":
        raise ValueError("date requise")
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip().replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(text).timestamp()
    except ValueError:
        return datetime.strptime(text[:10], "%Y-%m-%d").timestamp()


def _iso(epoch: Optional[float]) -> str:
    if not epoch:
        return ""
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat()


def _init() -> None:
    conn = get_connection()
    try:
        conn.executescript(_SCHEMA)
        conn.commit()
    finally:
        conn.close()


def target_host(target: str) -> str:
    """Host (lowercase) of a URL, a host:port, or a bare IP. Empty string when unreadable."""
    raw = (target or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        raw = "http://" + raw
    try:
        parsed = urllib.parse.urlparse(raw)
        return (parsed.hostname or "").lower().strip(".")
    except ValueError:
        return ""


def _scope_entries(scope: Iterable[Any]) -> List[Dict[str, str]]:
    entries: List[Dict[str, str]] = []
    for item in scope or []:
        if isinstance(item, str):
            value = item.strip()
            kind = SCOPE_CIDR if "/" in value else SCOPE_DOMAIN
        elif isinstance(item, dict):
            kind = str(item.get("type") or "").strip().lower()
            value = str(item.get("value") or "").strip()
            if kind not in (SCOPE_DOMAIN, SCOPE_CIDR):
                kind = SCOPE_CIDR if "/" in value else SCOPE_DOMAIN
        else:
            continue
        if not value:
            continue
        if kind == SCOPE_DOMAIN:
            value = value.lower().lstrip("*.").strip(".")
        else:
            try:
                value = str(ipaddress.ip_network(value, strict=False))
            except ValueError:
                continue  # an invalid CIDR authorises nothing
        entries.append({"type": kind, "value": value})
    return entries


def _covers(host: str, entries: List[Dict[str, str]]) -> bool:
    if not host:
        return False
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None

    for entry in entries:
        if entry["type"] == SCOPE_DOMAIN:
            domain = entry["value"]
            if host == domain or host.endswith("." + domain):
                return True
        elif entry["type"] == SCOPE_CIDR:
            if address is None:
                continue
            if address in ipaddress.ip_network(entry["value"]):
                return True
    return False


def _row_to_mandate(row: Any) -> Dict[str, Any]:
    mandate = dict(row)
    try:
        mandate["scope"] = json.loads(mandate.pop("scope_json") or "[]")
    except (TypeError, ValueError):
        mandate["scope"] = []
    mandate["starts_at_iso"] = _iso(mandate.get("starts_at"))
    mandate["expires_at_iso"] = _iso(mandate.get("expires_at"))
    mandate["created_at_iso"] = _iso(mandate.get("created_at"))
    mandate["revoked_at_iso"] = _iso(mandate.get("revoked_at"))
    mandate["active"] = _is_active(mandate)
    return mandate


def _is_active(mandate: Dict[str, Any]) -> bool:
    if mandate.get("revoked_at"):
        return False
    now = _now()
    return float(mandate.get("starts_at") or 0) <= now <= float(mandate.get("expires_at") or 0)


# ----------------------------------------------------------------------------- CRUD

def create_mandate(client_name: str, scope: Iterable[Any], classification: str,
                   starts_at: Any, expires_at: Any, approved_by: str,
                   reference: str = "", notes: str = "") -> Dict[str, Any]:
    """Registers a written authorisation. Raises ValueError on an invalid or empty scope."""
    client = (client_name or "").strip()
    if not client:
        raise ValueError("Le nom du client est requis.")
    classification = (classification or "").strip().lower()
    if classification not in CLASS_RANK:
        raise ValueError(f"Classification inconnue : {classification!r} (attendu : audit ou pentest).")
    approver = (approved_by or "").strip()
    if not approver:
        raise ValueError("L'approbateur est requis.")

    entries = _scope_entries(scope)
    if not entries:
        raise ValueError("Le périmètre est vide : au moins un domaine ou un CIDR est requis.")

    start = _to_epoch(starts_at)
    end = _to_epoch(expires_at)
    if end <= start:
        raise ValueError("La date de fin doit être postérieure à la date de début.")

    _init()
    mandate_id = "mdt_" + uuid.uuid4().hex[:16]
    now = _now()
    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO sentinel_mandates (id, client_name, reference, classification, scope_json,"
            " starts_at, expires_at, approved_by, notes, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (mandate_id, client, (reference or "").strip(), classification,
             json.dumps(entries, ensure_ascii=False), start, end, approver,
             (notes or "").strip(), now),
        )
        conn.commit()
    finally:
        conn.close()

    record_decision(action="mandate.create", target=client, classification=classification,
                    allowed=True, reason=f"Mandat {mandate_id} créé par {approver}.",
                    mandate_id=mandate_id, actor=approver)
    return get_mandate(mandate_id) or {}


def get_mandate(mandate_id: str) -> Optional[Dict[str, Any]]:
    _init()
    conn = get_connection()
    try:
        row = conn.execute("SELECT * FROM sentinel_mandates WHERE id = ?", (mandate_id,)).fetchone()
    finally:
        conn.close()
    return _row_to_mandate(row) if row else None


def list_mandates(include_revoked: bool = True) -> List[Dict[str, Any]]:
    _init()
    conn = get_connection()
    try:
        if include_revoked:
            rows = conn.execute("SELECT * FROM sentinel_mandates ORDER BY created_at DESC").fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM sentinel_mandates WHERE revoked_at IS NULL ORDER BY created_at DESC").fetchall()
    finally:
        conn.close()
    return [_row_to_mandate(r) for r in rows]


def revoke_mandate(mandate_id: str, revoked_by: str) -> bool:
    _init()
    now = _now()
    conn = get_connection()
    try:
        cur = conn.execute(
            "UPDATE sentinel_mandates SET revoked_at = ?, revoked_by = ?"
            " WHERE id = ? AND revoked_at IS NULL",
            (now, (revoked_by or "").strip(), mandate_id))
        conn.commit()
        revoked = cur.rowcount > 0
    finally:
        conn.close()
    if revoked:
        record_decision(action="mandate.revoke", target=mandate_id, allowed=True,
                        reason=f"Mandat révoqué par {revoked_by or 'inconnu'}.", mandate_id=mandate_id,
                        actor=revoked_by)
    return revoked


# ----------------------------------------------------------------------------- enforcement

def active_mandate_for(target: str, classification: str = CLASS_PENTEST) -> Tuple[Optional[Dict[str, Any]], str]:
    """The mandate that authorises `classification` on `target` right now, or (None, reason)."""
    required = CLASS_RANK.get((classification or "").strip().lower())
    if required is None:
        return None, f"Classification inconnue : {classification!r}."
    host = target_host(target)
    if not host:
        return None, "Cible illisible : impossible d'identifier un nom d'hôte ou une adresse."

    now = _now()
    candidates: List[Dict[str, Any]] = []
    for mandate in list_mandates(include_revoked=False):
        if CLASS_RANK.get(mandate.get("classification"), 0) < required:
            continue
        candidates.append(mandate)
        if not _covers(host, mandate.get("scope") or []):
            continue
        start = float(mandate.get("starts_at") or 0)
        end = float(mandate.get("expires_at") or 0)
        if now < start:
            return None, (f"Le mandat {mandate['id']} couvre {host} mais n'entre en vigueur que "
                          f"le {_iso(start)}.")
        if now > end:
            return None, f"Le mandat {mandate['id']} pour {host} a expiré le {_iso(end)}."
        return mandate, f"mandat {mandate['id']} de {mandate['client_name']} ({mandate['classification']})"

    if not candidates:
        return None, ("Aucun mandat enregistré : l'action offensive exige une autorisation écrite "
                      "(client, périmètre, dates) avant de s'exécuter.")
    return None, f"Aucun mandat actif ne couvre {host} pour une action de classe {classification}."


def require_mandate(target: str, classification: str = CLASS_PENTEST,
                    action: str = "offensive", tool: str = "", actor: str = "") -> Tuple[bool, str, Optional[Dict[str, Any]]]:
    """Gate used by every offensive code path. Records the decision either way."""
    mandate, reason = active_mandate_for(target, classification)
    allowed = mandate is not None
    record_decision(action=action, target=target, tool=tool, classification=classification,
                    allowed=allowed,
                    reason=reason if allowed else f"Refusé : {reason}",
                    mandate_id=(mandate or {}).get("id", ""), actor=actor)
    return allowed, reason, mandate


# ----------------------------------------------------------------------------- journal

def _canonical(payload: Dict[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _entry_hash(prev_hash: str, payload: Dict[str, Any]) -> str:
    return hashlib.sha256((prev_hash + "|" + _canonical(payload)).encode("utf-8")).hexdigest()


def record_decision(action: str, target: str = "", tool: str = "", classification: str = "",
                    allowed: bool = True, reason: str = "", mandate_id: str = "",
                    actor: str = "") -> Dict[str, Any]:
    """Appends one decision to the hash-chained journal.

    The hash covers the previous entry's hash, so altering or removing an entry breaks the chain
    from that point on (`verify_journal()` reports where).
    """
    _init()
    payload = {
        "at": round(_now(), 6),
        "action": action,
        "target": target,
        "tool": tool,
        "classification": classification,
        "allowed": 1 if allowed else 0,
        "reason": reason,
        "mandate_id": mandate_id,
        "actor": actor,
    }
    with _JOURNAL_LOCK:
        conn = get_connection()
        try:
            last = conn.execute(
                "SELECT entry_hash FROM sentinel_guard_audit ORDER BY id DESC LIMIT 1").fetchone()
            prev_hash = last["entry_hash"] if last else _GENESIS
            entry_hash = _entry_hash(prev_hash, payload)
            conn.execute(
                "INSERT INTO sentinel_guard_audit (at, action, target, tool, classification, allowed,"
                " reason, mandate_id, actor, prev_hash, entry_hash) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (payload["at"], payload["action"], payload["target"], payload["tool"],
                 payload["classification"], payload["allowed"], payload["reason"],
                 payload["mandate_id"], payload["actor"], prev_hash, entry_hash))
            conn.commit()
        finally:
            conn.close()
    entry = dict(payload)
    entry["prev_hash"] = prev_hash
    entry["entry_hash"] = entry_hash
    return entry


def journal(limit: int = 200) -> List[Dict[str, Any]]:
    _init()
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT * FROM sentinel_guard_audit ORDER BY id DESC LIMIT ?", (max(1, int(limit)),)).fetchall()
    finally:
        conn.close()
    return [dict(r) for r in rows]


def verify_journal() -> Dict[str, Any]:
    """Recomputes the whole chain. Any edit, deletion or reordering is reported."""
    _init()
    conn = get_connection()
    try:
        rows = conn.execute("SELECT * FROM sentinel_guard_audit ORDER BY id ASC").fetchall()
    finally:
        conn.close()

    expected_prev = _GENESIS
    for row in rows:
        data = dict(row)
        payload = {
            "at": data["at"], "action": data["action"], "target": data["target"],
            "tool": data["tool"], "classification": data["classification"],
            "allowed": data["allowed"], "reason": data["reason"],
            "mandate_id": data["mandate_id"], "actor": data["actor"],
        }
        if data["prev_hash"] != expected_prev:
            return {"ok": False, "entries": len(rows), "broken_at": data["id"],
                    "reason": "chaîne rompue : prev_hash ne correspond pas à l'entrée précédente"}
        if _entry_hash(expected_prev, payload) != data["entry_hash"]:
            return {"ok": False, "entries": len(rows), "broken_at": data["id"],
                    "reason": "entrée modifiée : le hachage ne correspond pas au contenu"}
        expected_prev = data["entry_hash"]
    return {"ok": True, "entries": len(rows), "broken_at": None, "reason": ""}
