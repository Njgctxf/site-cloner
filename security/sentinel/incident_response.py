#!/usr/bin/env python3
"""
incident_response.py - Detect, contain, preserve and recover from an intrusion.

The scenario this answers: an account is compromised, payments are being diverted, and the loss is
measured in minutes. What limits the damage is not retaliation, it is the time between the first
signal and the freeze, plus a provable record of what happened.

Pipeline, each step with a hash-chained timeline entry:

    scan()      -> detectors read the application state and raise signals
    open()      -> signals become an incident
    contain()   -> lockdown, IP block, and an evidence bundle
    resolve()   -> closure note

Every action is an ordinary server-side operation on *this* deployment. Nothing here reaches out to
a third party: blocking an IP, freezing the shop and snapshotting evidence are all local.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from security.database import get_connection, log_event

BASE_DIR = Path(__file__).resolve().parent.parent.parent  # .../SiteCloner-SaaS
DATA_DIR = Path(os.environ.get("DATA_DIR") or (BASE_DIR / "data"))
SHOP_DB = DATA_DIR / "shop.db"
INCIDENTS_DIR = DATA_DIR / "incidents"

# Detector thresholds. Deliberately conservative: a false positive here freezes a shop.
AUTH_EVENTS_PER_HOUR = 40
ORDERS_PER_HOUR = 25
BLOCKED_IPS_PER_HOUR = 25
FILE_CHANGE_SEVERITY = "HIGH"

_GENESIS = "0" * 64
_LOCKDOWN_CACHE: Dict[str, Any] = {"value": None, "at": 0.0}
_LOCKDOWN_TTL = 5.0


# ----------------------------------------------------------------------------- schema

_SCHEMA = """
CREATE TABLE IF NOT EXISTS ir_incidents (
    id           TEXT PRIMARY KEY,
    title        TEXT NOT NULL,
    severity     TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'open',
    signals_json TEXT NOT NULL DEFAULT '[]',
    opened_at    REAL NOT NULL,
    contained_at REAL,
    resolved_at  REAL,
    notes        TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS ir_timeline (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL,
    at          REAL NOT NULL,
    action      TEXT NOT NULL,
    actor       TEXT NOT NULL DEFAULT '',
    detail      TEXT NOT NULL DEFAULT '',
    prev_hash   TEXT NOT NULL,
    entry_hash  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ir_timeline_incident ON ir_timeline(incident_id, id);
CREATE TABLE IF NOT EXISTS ir_file_baseline (
    path        TEXT PRIMARY KEY,
    sha256      TEXT NOT NULL,
    size        INTEGER NOT NULL,
    recorded_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS ir_controls (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    reason     TEXT NOT NULL DEFAULT '',
    updated_at REAL NOT NULL
);
"""


def init_tables() -> None:
    conn = get_connection()
    try:
        conn.executescript(_SCHEMA)
        conn.commit()
    finally:
        conn.close()


# ----------------------------------------------------------------------------- helpers

def _now() -> float:
    return time.time()


def _iso(epoch: Optional[float]) -> str:
    if not epoch:
        return ""
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _canonical(payload: Dict[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _append_timeline(incident_id: str, action: str, detail: str, actor: str = "") -> Dict[str, Any]:
    init_tables()
    payload = {"at": round(_now(), 6), "incident_id": incident_id, "action": action,
               "actor": actor, "detail": detail}
    conn = get_connection()
    try:
        last = conn.execute("SELECT entry_hash FROM ir_timeline ORDER BY id DESC LIMIT 1").fetchone()
        prev = last["entry_hash"] if last else _GENESIS
        entry = _sha256_bytes((prev + "|" + _canonical(payload)).encode("utf-8"))
        conn.execute(
            "INSERT INTO ir_timeline (incident_id, at, action, actor, detail, prev_hash, entry_hash)"
            " VALUES (?,?,?,?,?,?,?)",
            (incident_id, payload["at"], action, actor, detail, prev, entry))
        conn.commit()
    finally:
        conn.close()
    payload["prev_hash"] = prev
    payload["entry_hash"] = entry
    return payload


def verify_timeline(incident_id: Optional[str] = None) -> Dict[str, Any]:
    """Recomputes the incident timeline chain; reports the first altered entry."""
    init_tables()
    conn = get_connection()
    try:
        if incident_id:
            rows = conn.execute(
                "SELECT * FROM ir_timeline WHERE incident_id = ? ORDER BY id ASC", (incident_id,)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM ir_timeline ORDER BY id ASC").fetchall()
    finally:
        conn.close()

    expected = _GENESIS
    for row in rows:
        data = dict(row)
        payload = {"at": data["at"], "incident_id": data["incident_id"], "action": data["action"],
                   "actor": data["actor"], "detail": data["detail"]}
        if data["prev_hash"] != expected or _sha256_bytes(
                (expected + "|" + _canonical(payload)).encode("utf-8")) != data["entry_hash"]:
            return {"ok": False, "entries": len(rows), "broken_at": data["id"],
                    "reason": "chaîne rompue ou entrée modifiée"}
        expected = data["entry_hash"]
    return {"ok": True, "entries": len(rows), "broken_at": None, "reason": ""}


# ----------------------------------------------------------------------------- detectors

def _watched_files() -> List[Path]:
    """Application code, security modules, templates and client scripts."""
    files: List[Path] = []
    files += sorted(BASE_DIR.glob("*.py"))
    files += sorted((BASE_DIR / "security").rglob("*.py"))
    files += sorted((BASE_DIR / "templates").rglob("*.html"))
    files += sorted((BASE_DIR / "static").rglob("*.js"))
    return [p for p in files if p.is_file() and "__pycache__" not in p.parts]


def _rel(path: Path) -> str:
    try:
        return str(path.relative_to(BASE_DIR))
    except ValueError:
        return str(path)


def _detect_file_integrity() -> List[Dict[str, Any]]:
    """Compares the source tree with the baseline taken at the first scan."""
    init_tables()
    conn = get_connection()
    try:
        baseline = {r["path"]: r["sha256"] for r in conn.execute("SELECT path, sha256 FROM ir_file_baseline")}
    finally:
        conn.close()

    current: Dict[str, str] = {}
    sizes: Dict[str, int] = {}
    for path in _watched_files():
        try:
            digest = _sha256_file(path)
        except OSError:
            continue
        key = _rel(path)
        current[key] = digest
        sizes[key] = path.stat().st_size

    if not baseline:
        conn = get_connection()
        try:
            now = _now()
            conn.executemany(
                "INSERT OR REPLACE INTO ir_file_baseline (path, sha256, size, recorded_at) VALUES (?,?,?,?)",
                [(rel, digest, sizes.get(rel, 0), now) for rel, digest in current.items()])
            conn.commit()
        finally:
            conn.close()
        log_event("IR_BASELINE_CREATED", "INFO", "INCIDENT_RESPONSE",
                  f"Empreinte initiale de {len(current)} fichiers source enregistrée.")
        return []

    signals: List[Dict[str, Any]] = []
    changed = [rel for rel, digest in current.items() if rel in baseline and baseline[rel] != digest]
    added = [rel for rel in current if rel not in baseline]
    deleted = [rel for rel in baseline if rel not in current]

    if changed or deleted:
        signals.append({
            "detector": "file_integrity",
            "severity": FILE_CHANGE_SEVERITY,
            "title": "Fichiers de l'application modifiés hors déploiement",
            "detail": ("Modifiés : " + ", ".join(changed[:10]) if changed else "") +
                      (" | Supprimés : " + ", ".join(deleted[:10]) if deleted else ""),
            "target": "application",
        })
    if added:
        signals.append({
            "detector": "file_integrity",
            "severity": "MEDIUM",
            "title": "Fichiers ajoutés dans le code de l'application",
            "detail": "Ajoutés : " + ", ".join(added[:10]),
            "target": "application",
        })

    # The baseline follows reality once reported, otherwise the same finding repeats forever.
    conn = get_connection()
    try:
        now = _now()
        conn.executemany(
            "INSERT OR REPLACE INTO ir_file_baseline (path, sha256, size, recorded_at) VALUES (?,?,?,?)",
            [(rel, digest, sizes.get(rel, 0), now) for rel, digest in current.items()])
        conn.executemany("DELETE FROM ir_file_baseline WHERE path = ?", [(rel,) for rel in deleted])
        conn.commit()
    finally:
        conn.close()
    return signals


def _detect_auth_anomaly(window_minutes: int) -> List[Dict[str, Any]]:
    since = datetime.fromtimestamp(_now() - window_minutes * 60).strftime("%Y-%m-%d %H:%M:%S")
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT event_type, COUNT(*) AS n FROM audit_logs WHERE timestamp >= ?"
            " AND (event_type LIKE '%LOGIN%' OR event_type LIKE '%AUTH%' OR event_type LIKE '%ADMIN%')"
            " GROUP BY event_type", (since,)).fetchall()
    finally:
        conn.close()
    total = sum(int(r["n"]) for r in rows)
    if total < AUTH_EVENTS_PER_HOUR:
        return []
    detail = ", ".join(f"{r['event_type']} ×{r['n']}" for r in rows[:6])
    return [{
        "detector": "auth_anomaly",
        "severity": "MEDIUM",
        "title": "Pic d'événements d'authentification",
        "detail": f"{total} événements en {window_minutes} min ({detail}).",
        "target": "accounts",
    }]


def _detect_payment_anomaly(window_minutes: int) -> List[Dict[str, Any]]:
    if not SHOP_DB.is_file():
        return []
    since = int(_now() - window_minutes * 60)
    try:
        conn = sqlite3.connect(str(SHOP_DB))
        conn.row_factory = sqlite3.Row
        try:
            row = conn.execute(
                "SELECT COUNT(*) AS n, COALESCE(SUM(amount_cents), 0) AS total FROM orders WHERE created_at >= ?",
                (since,)).fetchone()
        finally:
            conn.close()
    except sqlite3.Error:
        return []
    count = int(row["n"] or 0)
    if count < ORDERS_PER_HOUR:
        return []
    return [{
        "detector": "payment_anomaly",
        "severity": "HIGH",
        "title": "Pic de commandes / paiements",
        "detail": f"{count} commandes en {window_minutes} min pour {int(row['total']) / 100:.2f} €.",
        "target": "shop",
    }]


def _detect_waf_spike(window_minutes: int) -> List[Dict[str, Any]]:
    since = datetime.fromtimestamp(_now() - window_minutes * 60).strftime("%Y-%m-%d %H:%M:%S")
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT COUNT(*) AS n FROM sentinel_blocklist WHERE created_at >= ?", (since,)).fetchone()
    except sqlite3.Error:
        return []
    finally:
        conn.close()
    count = int(row["n"] or 0) if row else 0
    if count < BLOCKED_IPS_PER_HOUR:
        return []
    return [{
        "detector": "waf_spike",
        "severity": "MEDIUM",
        "title": "Pic de blocages WAF",
        "detail": f"{count} adresses bloquées en {window_minutes} min : attaque automatisée probable.",
        "target": "shield",
    }]


def scan(window_minutes: int = 60) -> Dict[str, Any]:
    """Runs every detector. Read-only except the file baseline bookkeeping."""
    signals: List[Dict[str, Any]] = []
    errors: List[str] = []
    for detector in (_detect_file_integrity, _detect_auth_anomaly, _detect_payment_anomaly, _detect_waf_spike):
        try:
            if detector is _detect_file_integrity:
                signals += detector()
            else:
                signals += detector(window_minutes)
        except Exception as exc:  # a broken detector must not hide the others
            errors.append(f"{detector.__name__}: {exc}")
    return {"signals": signals, "errors": errors, "scanned_at": _iso(_now()),
            "window_minutes": window_minutes}


# ----------------------------------------------------------------------------- incidents

def _row_to_incident(row: Any) -> Dict[str, Any]:
    data = dict(row)
    try:
        data["signals"] = json.loads(data.pop("signals_json") or "[]")
    except (TypeError, ValueError):
        data["signals"] = []
    data["opened_at_iso"] = _iso(data.get("opened_at"))
    data["contained_at_iso"] = _iso(data.get("contained_at"))
    data["resolved_at_iso"] = _iso(data.get("resolved_at"))
    return data


def open_incident(signals: List[Dict[str, Any]], actor: str = "system") -> Dict[str, Any]:
    if not signals:
        raise ValueError("Aucun signal : pas d'incident à ouvrir.")
    init_tables()
    severity = "HIGH" if any(s.get("severity") == "HIGH" for s in signals) else "MEDIUM"
    incident_id = "inc_" + hashlib.sha256(
        (json.dumps(signals, sort_keys=True) + str(_now())).encode()).hexdigest()[:16]
    title = signals[0].get("title") or "Incident de sécurité"
    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO ir_incidents (id, title, severity, status, signals_json, opened_at)"
            " VALUES (?,?,?,?,?,?)",
            (incident_id, title, severity, "open", json.dumps(signals, ensure_ascii=False), _now()))
        conn.commit()
    finally:
        conn.close()
    _append_timeline(incident_id, "open", f"{len(signals)} signal(s) — {title}", actor)
    log_event("IR_INCIDENT_OPEN", severity, "INCIDENT_RESPONSE", f"Incident {incident_id} ouvert : {title}")
    return get_incident(incident_id) or {}


def get_incident(incident_id: str) -> Optional[Dict[str, Any]]:
    init_tables()
    conn = get_connection()
    try:
        row = conn.execute("SELECT * FROM ir_incidents WHERE id = ?", (incident_id,)).fetchone()
        timeline = conn.execute(
            "SELECT * FROM ir_timeline WHERE incident_id = ? ORDER BY id ASC", (incident_id,)).fetchall()
    finally:
        conn.close()
    if not row:
        return None
    incident = _row_to_incident(row)
    incident["timeline"] = [dict(r) for r in timeline]
    incident["timeline_integrity"] = verify_timeline(incident_id)
    return incident


def list_incidents(status: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
    init_tables()
    conn = get_connection()
    try:
        if status:
            rows = conn.execute("SELECT * FROM ir_incidents WHERE status = ? ORDER BY opened_at DESC LIMIT ?",
                                (status, limit)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM ir_incidents ORDER BY opened_at DESC LIMIT ?",
                                (limit,)).fetchall()
    finally:
        conn.close()
    return [_row_to_incident(r) for r in rows]


# ----------------------------------------------------------------------------- controls

def set_control(key: str, value: str, reason: str = "") -> None:
    init_tables()
    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO ir_controls (key, value, reason, updated_at) VALUES (?,?,?,?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value, reason = excluded.reason,"
            " updated_at = excluded.updated_at",
            (key, str(value), reason, _now()))
        conn.commit()
    finally:
        conn.close()
    _LOCKDOWN_CACHE["at"] = 0.0


def get_control(key: str, default: str = "0") -> str:
    init_tables()
    conn = get_connection()
    try:
        row = conn.execute("SELECT value FROM ir_controls WHERE key = ?", (key,)).fetchone()
    finally:
        conn.close()
    return row["value"] if row else default


def is_locked_down() -> bool:
    """Cheap check for the request path; cached for a few seconds to stay off the DB."""
    now = _now()
    if _LOCKDOWN_CACHE["value"] is not None and now - _LOCKDOWN_CACHE["at"] < _LOCKDOWN_TTL:
        return bool(_LOCKDOWN_CACHE["value"])
    value = False
    try:
        value = get_control("lockdown", "0") == "1"
    except Exception:
        value = False
    _LOCKDOWN_CACHE.update(value=value, at=now)
    return value


def contain(incident_id: str, actions: Iterable[str], actor: str = "admin",
            ip: str = "", minutes: int = 60) -> Dict[str, Any]:
    """Performs the containment actions of an incident, in the order given."""
    incident = get_incident(incident_id)
    if not incident:
        raise ValueError("Incident introuvable.")
    if incident["status"] == "resolved":
        raise ValueError("Incident déjà résolu.")

    done: List[str] = []
    for action in actions:
        action = (action or "").strip().lower()
        if action == "lockdown":
            set_control("lockdown", "1", f"Incident {incident_id}")
            done.append("lockdown")
            _append_timeline(incident_id, "contain:lockdown",
                             "Site en lecture seule (maintenance) pour les visiteurs.", actor)
            log_event("IR_LOCKDOWN", "HIGH", "INCIDENT_RESPONSE", f"Incident {incident_id} : site verrouillé.")
        elif action == "block_ip":
            if not ip:
                raise ValueError("block_ip exige une adresse ip.")
            from .realtime import _block_ip
            _block_ip("sitecloner", ip, f"Incident {incident_id}", minutes=minutes)
            done.append(f"block_ip:{ip}")
            _append_timeline(incident_id, "contain:block_ip", f"{ip} bloquée {minutes} min.", actor)
        elif action == "evidence":
            bundle = collect_evidence(incident_id, actor)
            done.append(f"evidence:{bundle['bundle']}")
        else:
            raise ValueError(f"Action de confinement inconnue : {action}")

    conn = get_connection()
    try:
        conn.execute("UPDATE ir_incidents SET status = 'contained', contained_at = ? WHERE id = ?",
                     (_now(), incident_id))
        conn.commit()
    finally:
        conn.close()
    return {"incident_id": incident_id, "actions": done, "status": "contained"}


def release(actor: str = "admin") -> None:
    set_control("lockdown", "0", f"Levée par {actor}")
    log_event("IR_LOCKDOWN_RELEASED", "INFO", "INCIDENT_RESPONSE", f"Verrouillage levé par {actor}.")


# ----------------------------------------------------------------------------- evidence

def collect_evidence(incident_id: str, actor: str = "admin") -> Dict[str, Any]:
    """Writes a self-contained, hashed evidence bundle usable by an insurer or the police."""
    incident = get_incident(incident_id)
    if not incident:
        raise ValueError("Incident introuvable.")

    bundle_dir = INCIDENTS_DIR / incident_id
    bundle_dir.mkdir(parents=True, exist_ok=True)

    exports: Dict[str, Any] = {
        "incident.json": incident,
        "audit_logs.json": _dump_audit_logs(),
        "orders.json": _dump_orders(),
        "blocklist.json": _dump_blocklist(),
        "system.json": {
            "collected_at": _iso(_now()),
            "collected_by": actor,
            "python": os.sys.version,
            "cwd": str(BASE_DIR),
        },
    }
    manifest_files: List[Dict[str, Any]] = []
    for name, payload in exports.items():
        raw = json.dumps(payload, ensure_ascii=False, indent=2, default=str).encode("utf-8")
        (bundle_dir / name).write_bytes(raw)
        manifest_files.append({"file": name, "sha256": _sha256_bytes(raw), "size": len(raw)})

    prev = _GENESIS
    for entry in manifest_files:
        seed = _canonical({"file": entry["file"], "sha256": entry["sha256"], "prev": prev})
        prev = _sha256_bytes(seed.encode("utf-8"))
        entry["chain"] = prev

    manifest = {
        "incident_id": incident_id,
        "created_at": _iso(_now()),
        "created_by": actor,
        "files": manifest_files,
        "manifest_hash": prev,
        "note": "Chaque fichier est haché ; manifest_hash chaîne l'ensemble. Toute modification "
                "ultérieure invalide la vérification.",
    }
    (bundle_dir / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")

    _append_timeline(incident_id, "evidence", f"Bundle {bundle_dir.name}, hash {manifest['manifest_hash'][:16]}…", actor)
    log_event("IR_EVIDENCE_COLLECTED", "INFO", "INCIDENT_RESPONSE",
              f"Preuves de l'incident {incident_id} collectées dans {bundle_dir}.")
    return {"incident_id": incident_id, "bundle": str(bundle_dir), "manifest": manifest}


def verify_evidence(incident_id: str) -> Dict[str, Any]:
    """Recomputes the bundle hashes; reports any file that changed after collection."""
    bundle_dir = INCIDENTS_DIR / incident_id
    manifest_path = bundle_dir / "manifest.json"
    if not manifest_path.is_file():
        return {"ok": False, "reason": "manifest.json absent"}
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    prev = _GENESIS
    for entry in manifest.get("files", []):
        path = bundle_dir / entry["file"]
        if not path.is_file():
            return {"ok": False, "reason": f"fichier manquant : {entry['file']}", "broken_at": entry["file"]}
        if _sha256_file(path) != entry["sha256"]:
            return {"ok": False, "reason": f"fichier modifié : {entry['file']}", "broken_at": entry["file"]}
        seed = _canonical({"file": entry["file"], "sha256": entry["sha256"], "prev": prev})
        prev = _sha256_bytes(seed.encode("utf-8"))
    if prev != manifest.get("manifest_hash"):
        return {"ok": False, "reason": "manifest_hash incohérent", "broken_at": "manifest"}
    return {"ok": True, "files": len(manifest.get("files", [])), "manifest_hash": prev}


def resolve(incident_id: str, note: str = "", actor: str = "admin") -> Dict[str, Any]:
    incident = get_incident(incident_id)
    if not incident:
        raise ValueError("Incident introuvable.")
    conn = get_connection()
    try:
        conn.execute("UPDATE ir_incidents SET status = 'resolved', resolved_at = ?, notes = ? WHERE id = ?",
                     (_now(), note or incident.get("notes", ""), incident_id))
        conn.commit()
    finally:
        conn.close()
    _append_timeline(incident_id, "resolve", note or "Incident résolu.", actor)
    log_event("IR_INCIDENT_RESOLVED", "INFO", "INCIDENT_RESPONSE", f"Incident {incident_id} résolu : {note}")
    return get_incident(incident_id) or {}


# ----------------------------------------------------------------------------- exports

def _dump_audit_logs(limit: int = 5000) -> List[Dict[str, Any]]:
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    finally:
        conn.close()
    return [dict(r) for r in rows]


def _dump_orders(limit: int = 5000) -> List[Dict[str, Any]]:
    if not SHOP_DB.is_file():
        return []
    try:
        conn = sqlite3.connect(str(SHOP_DB))
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute("SELECT * FROM orders ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        finally:
            conn.close()
    except sqlite3.Error:
        return []
    return [dict(r) for r in rows]


def _dump_blocklist(limit: int = 2000) -> List[Dict[str, Any]]:
    try:
        conn = get_connection()
        try:
            rows = conn.execute(
                "SELECT * FROM sentinel_blocklist ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        finally:
            conn.close()
    except sqlite3.Error:
        return []
    return [dict(r) for r in rows]


def status() -> Dict[str, Any]:
    """What the dashboard needs: lockdown state, open incidents, last detections."""
    incidents = list_incidents(limit=20)
    open_count = sum(1 for i in incidents if i["status"] != "resolved")
    return {
        "lockdown": is_locked_down(),
        "open_incidents": open_count,
        "incidents": incidents,
        "timeline_integrity": verify_timeline(),
        "checked_at": _iso(_now()),
    }
