"""
prioritization.py - Phase 1: Threat-Informed Vulnerability Prioritization Engine
Integrates real CVE advisories (NVD API v2.0 / OSV / JSON imports), CVSS metrics,
FIRST EPSS exploitation probabilities, CISA KEV catalog, asset inventory correlation,
exposure classification, documentary public exploit identification, explainable scoring,
and risk dashboard aggregation.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
import urllib.parse
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

import requests

from ..database import get_connection, log_event
from .asset_registry import init_asset_tables, list_assets

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns"
EPSS_API_URL = "https://api.first.org/data/v1/epss"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

CVE_ID_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)

EXPOSURE_PROFILES: Dict[str, Dict[str, Any]] = {
    "internet_facing": {
        "label": "Exposé Internet (Public)",
        "points": 10.0,
        "multiplier": 1.0,
        "description": "Actif directement accessible depuis Internet sans barrière réseau préalable."
    },
    "dmz": {
        "label": "Zone Démilitarisée / Pré-production exposée",
        "points": 7.0,
        "multiplier": 0.85,
        "description": "Actif en DMZ ou environnement de staging partiellement exposé."
    },
    "authenticated": {
        "label": "Portail Authentifié",
        "points": 5.0,
        "multiplier": 0.78,
        "description": "Surface applicative accessible après authentification valide."
    },
    "internal": {
        "label": "Réseau Interne / Intranet",
        "points": 3.0,
        "multiplier": 0.65,
        "description": "Actif interne non exposé directement sur Internet (accès VPN/LAN requis)."
    },
    "isolated_lab": {
        "label": "Laboratoire Isolé / Sandbox",
        "points": 0.0,
        "multiplier": 0.4,
        "description": "Environnement de test ou bac à sable explicitement cloisonné."
    },
}

CRITICALITY_BONUS = {
    "critical": 5.0,
    "high": 3.0,
    "medium": 0.0,
    "low": -3.0,
}

EXPLOIT_REF_TAGS = {"exploit", "proof of concept", "poc", "third party advisory"}


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def init_prioritization_tables() -> None:
    """Initializes SQLite tables for CVE intelligence, CISA KEV, EPSS, and prioritized risks."""
    init_asset_tables()
    conn = get_connection()
    c = conn.cursor()

    c.execute("""
    CREATE TABLE IF NOT EXISTS sentinel_cve_catalog (
        cve_id TEXT PRIMARY KEY,
        source TEXT NOT NULL DEFAULT 'manual',
        title TEXT DEFAULT '',
        description TEXT DEFAULT '',
        cvss_score REAL,
        cvss_version TEXT DEFAULT '',
        cvss_vector TEXT DEFAULT '',
        cvss_severity TEXT DEFAULT 'UNKNOWN',
        epss_score REAL,
        epss_percentile REAL,
        epss_date TEXT DEFAULT '',
        is_kev INTEGER NOT NULL DEFAULT 0,
        kev_date_added TEXT DEFAULT '',
        kev_due_date TEXT DEFAULT '',
        kev_ransomware_use TEXT DEFAULT '',
        kev_required_action TEXT DEFAULT '',
        has_public_exploit_ref INTEGER NOT NULL DEFAULT 0,
        exploit_references_json TEXT NOT NULL DEFAULT '[]',
        affected_products_json TEXT NOT NULL DEFAULT '[]',
        cwes_json TEXT NOT NULL DEFAULT '[]',
        published_at TEXT DEFAULT '',
        updated_at TEXT NOT NULL,
        raw_json TEXT DEFAULT '{}'
    )
    """)

    c.execute("""
    CREATE TABLE IF NOT EXISTS sentinel_kev_catalog (
        cve_id TEXT PRIMARY KEY,
        vendor_project TEXT DEFAULT '',
        product TEXT DEFAULT '',
        vulnerability_name TEXT DEFAULT '',
        date_added TEXT DEFAULT '',
        short_description TEXT DEFAULT '',
        required_action TEXT DEFAULT '',
        due_date TEXT DEFAULT '',
        known_ransomware_campaign_use TEXT DEFAULT 'Unknown',
        notes TEXT DEFAULT '',
        cwes_json TEXT NOT NULL DEFAULT '[]',
        synced_at TEXT NOT NULL
    )
    """)

    c.execute("""
    CREATE TABLE IF NOT EXISTS sentinel_prioritized_risks (
        id TEXT PRIMARY KEY,
        asset_id TEXT NOT NULL DEFAULT '',
        asset_name TEXT DEFAULT '',
        asset_target TEXT DEFAULT '',
        cve_id TEXT NOT NULL,
        exposure_level TEXT NOT NULL,
        priority_score REAL NOT NULL,
        priority_tier TEXT NOT NULL,
        sla_days INTEGER NOT NULL,
        correlation_reason TEXT NOT NULL,
        breakdown_json TEXT NOT NULL,
        remediation_guidance TEXT DEFAULT '',
        status TEXT NOT NULL DEFAULT 'open',
        calculated_at TEXT NOT NULL,
        UNIQUE(asset_id, cve_id)
    )
    """)

    conn.commit()
    conn.close()


def _normalize_cve_id(cve_id: str) -> str:
    clean = (cve_id or "").strip().upper()
    if not CVE_ID_PATTERN.match(clean):
        raise ValueError(f"Identifiant CVE invalide : '{cve_id}' (format attendu : CVE-YYYY-NNNN)")
    return clean


def _severity_from_cvss(score: Optional[float], raw_sev: str = "") -> str:
    sev = (raw_sev or "").strip().upper()
    if sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        return sev
    if score is None:
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "NONE"


def _extract_cpe_product(criteria: str) -> Optional[Dict[str, str]]:
    """Extracts vendor, product and version from a CPE 2.3 formatted string."""
    parts = (criteria or "").split(":")
    if len(parts) < 6 or parts[0] != "cpe":
        return None
    vendor = parts[3] if len(parts) > 3 and parts[3] != "*" else ""
    product = parts[4] if len(parts) > 4 and parts[4] != "*" else ""
    version = parts[5] if len(parts) > 5 and parts[5] not in ("*", "-") else ""
    if not product:
        return None
    return {"vendor": vendor, "product": product, "version": version, "cpe": criteria}


def _extract_exploit_references(references: Iterable[Dict[str, Any]]) -> Tuple[bool, List[Dict[str, Any]]]:
    """
    Identifies documentary references to public exploits / PoCs / advisories
    from vulnerability metadata without fetching or executing exploit payloads.
    """
    exploit_refs: List[Dict[str, Any]] = []
    has_exploit = False
    seen_urls = set()

    for ref in references or []:
        if not isinstance(ref, dict):
            continue
        url = str(ref.get("url") or "").strip()
        if not url or url in seen_urls:
            continue
        tags = [str(t).strip() for t in (ref.get("tags") or []) if str(t).strip()]
        lower_tags = {t.lower() for t in tags}
        lower_url = url.lower()

        is_exploit_tag = "exploit" in lower_tags or "proof of concept" in lower_tags or "poc" in lower_tags
        is_exploit_db_doc = any(
            domain in lower_url
            for domain in ("exploit-db.com/exploits", "packetstormsecurity.com", "github.com/advisories", "nvd.nist.gov")
        )
        if is_exploit_tag or (is_exploit_db_doc and ("exploit" in lower_url or "poc" in lower_url)):
            has_exploit = True
            seen_urls.add(url)
            exploit_refs.append({
                "url": url,
                "source": str(ref.get("source") or "nvd_reference"),
                "tags": tags or (["Exploit"] if is_exploit_tag else ["Advisory"]),
                "kind": "documentary_exploit_ref"
            })
        elif lower_tags & EXPLOIT_REF_TAGS:
            seen_urls.add(url)
            exploit_refs.append({
                "url": url,
                "source": str(ref.get("source") or "advisory"),
                "tags": tags,
                "kind": "documentary_advisory"
            })

    return has_exploit, exploit_refs


def _parse_nvd_cve_item(cve_obj: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    cve_id = str(cve_obj.get("id") or "").strip().upper()
    if not CVE_ID_PATTERN.match(cve_id):
        return None

    descriptions = cve_obj.get("descriptions") or []
    description = ""
    for d in descriptions:
        if d.get("lang") == "en":
            description = d.get("value", "")
            break
    if not description and descriptions:
        description = descriptions[0].get("value", "")

    metrics = cve_obj.get("metrics") or {}
    cvss_score: Optional[float] = None
    cvss_version = ""
    cvss_vector = ""
    cvss_severity = "UNKNOWN"

    for key, ver_label in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        metric_list = metrics.get(key) or []
        if metric_list:
            data = metric_list[0].get("cvssData") or {}
            try:
                cvss_score = float(data.get("baseScore")) if data.get("baseScore") is not None else None
            except (TypeError, ValueError):
                cvss_score = None
            cvss_vector = str(data.get("vectorString") or "")
            cvss_version = str(data.get("version") or ver_label)
            raw_sev = data.get("baseSeverity") or metric_list[0].get("baseSeverity") or ""
            cvss_severity = _severity_from_cvss(cvss_score, raw_sev)
            break

    has_exploit_ref, exploit_refs = _extract_exploit_references(cve_obj.get("references") or [])

    affected_products: List[Dict[str, str]] = []
    seen_cpe = set()
    for cfg in cve_obj.get("configurations") or []:
        for node in cfg.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                parsed_cpe = _extract_cpe_product(match.get("criteria", ""))
                if parsed_cpe:
                    k = f"{parsed_cpe['vendor']}:{parsed_cpe['product']}:{parsed_cpe['version']}"
                    if k not in seen_cpe:
                        seen_cpe.add(k)
                        affected_products.append(parsed_cpe)

    cwes: List[str] = []
    for weak in cve_obj.get("weaknesses") or []:
        for wd in weak.get("description") or []:
            val = str(wd.get("value") or "").strip()
            if val.startswith("CWE-") and val not in cwes:
                cwes.append(val)

    return {
        "cve_id": cve_id,
        "source": "nvd",
        "title": f"{cve_id} — {(description[:90] + '...') if len(description) > 90 else description}",
        "description": description,
        "cvss_score": cvss_score,
        "cvss_version": cvss_version,
        "cvss_vector": cvss_vector,
        "cvss_severity": cvss_severity,
        "has_public_exploit_ref": has_exploit_ref,
        "exploit_references": exploit_refs,
        "affected_products": affected_products,
        "cwes": cwes,
        "published_at": str(cve_obj.get("published") or ""),
        "raw": cve_obj,
    }


def upsert_cve_record(record: Dict[str, Any]) -> Dict[str, Any]:
    """Persists or updates a normalized CVE intelligence record in SQLite, preserving existing EPSS/KEV enrichment."""
    init_prioritization_tables()
    cve_id = _normalize_cve_id(record["cve_id"])
    now = _now_iso()

    conn = get_connection()
    c = conn.cursor()
    c.execute("SELECT * FROM sentinel_cve_catalog WHERE cve_id = ?", (cve_id,))
    existing = c.fetchone()
    c.execute("SELECT * FROM sentinel_kev_catalog WHERE cve_id = ?", (cve_id,))
    kev_row = c.fetchone()

    prev = dict(existing) if existing else {}
    cvss_score = record.get("cvss_score") if record.get("cvss_score") is not None else prev.get("cvss_score")
    cvss_version = record.get("cvss_version") or prev.get("cvss_version") or ""
    cvss_vector = record.get("cvss_vector") or prev.get("cvss_vector") or ""
    cvss_severity = _severity_from_cvss(cvss_score, record.get("cvss_severity") or prev.get("cvss_severity") or "")

    epss_score = record.get("epss_score") if record.get("epss_score") is not None else prev.get("epss_score")
    epss_percentile = record.get("epss_percentile") if record.get("epss_percentile") is not None else prev.get("epss_percentile")
    epss_date = record.get("epss_date") or prev.get("epss_date") or ""

    is_kev = bool(record.get("is_kev")) or bool(prev.get("is_kev")) or bool(kev_row)
    kev_date_added = record.get("kev_date_added") or (kev_row["date_added"] if kev_row else prev.get("kev_date_added") or "")
    kev_due_date = record.get("kev_due_date") or (kev_row["due_date"] if kev_row else prev.get("kev_due_date") or "")
    kev_ransom = record.get("kev_ransomware_use") or (kev_row["known_ransomware_campaign_use"] if kev_row else prev.get("kev_ransomware_use") or "")
    kev_action = record.get("kev_required_action") or (kev_row["required_action"] if kev_row else prev.get("kev_required_action") or "")

    prev_refs = json.loads(prev.get("exploit_references_json") or "[]") if prev else []
    new_refs = record.get("exploit_references") or []
    merged_refs_by_url = {r.get("url"): r for r in prev_refs if isinstance(r, dict) and r.get("url")}
    for r in new_refs:
        if isinstance(r, dict) and r.get("url"):
            merged_refs_by_url[r["url"]] = r
    if is_kev and "https://www.cisa.gov/known-exploited-vulnerabilities-catalog" not in merged_refs_by_url:
        merged_refs_by_url["https://www.cisa.gov/known-exploited-vulnerabilities-catalog"] = {
            "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            "source": "CISA_KEV",
            "tags": ["Exploit", "In-The-Wild"],
            "kind": "documentary_kev_advisory"
        }

    merged_refs = list(merged_refs_by_url.values())
    has_exploit = (
        bool(record.get("has_public_exploit_ref"))
        or bool(prev.get("has_public_exploit_ref"))
        or is_kev
        or any("exploit" in " ".join(r.get("tags") or []).lower() for r in merged_refs)
    )

    prev_prods = json.loads(prev.get("affected_products_json") or "[]") if prev else []
    new_prods = list(record.get("affected_products") or [])
    if kev_row and kev_row["product"]:
        new_prods.append({"vendor": kev_row["vendor_project"], "product": kev_row["product"], "version": "", "cpe": ""})
    merged_prods_map: Dict[str, Dict[str, Any]] = {}
    for p in [*prev_prods, *new_prods]:
        if isinstance(p, dict):
            pk = f"{str(p.get('vendor', '')).lower()}:{str(p.get('product', '')).lower()}:{str(p.get('version', '')).lower()}:{str(p.get('cpe', '')).lower()}"
            merged_prods_map[pk] = p
    merged_prods = list(merged_prods_map.values())

    prev_cwes = json.loads(prev.get("cwes_json") or "[]") if prev else []
    merged_cwes = list(dict.fromkeys([*(prev_cwes or []), *(record.get("cwes") or [])]))

    title = record.get("title") or prev.get("title") or (kev_row["vulnerability_name"] if kev_row else cve_id)
    description = record.get("description") or prev.get("description") or (kev_row["short_description"] if kev_row else "")

    c.execute("""
    INSERT INTO sentinel_cve_catalog (
        cve_id, source, title, description,
        cvss_score, cvss_version, cvss_vector, cvss_severity,
        epss_score, epss_percentile, epss_date,
        is_kev, kev_date_added, kev_due_date, kev_ransomware_use, kev_required_action,
        has_public_exploit_ref, exploit_references_json, affected_products_json, cwes_json,
        published_at, updated_at, raw_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(cve_id) DO UPDATE SET
        source = excluded.source,
        title = excluded.title,
        description = excluded.description,
        cvss_score = excluded.cvss_score,
        cvss_version = excluded.cvss_version,
        cvss_vector = excluded.cvss_vector,
        cvss_severity = excluded.cvss_severity,
        epss_score = excluded.epss_score,
        epss_percentile = excluded.epss_percentile,
        epss_date = excluded.epss_date,
        is_kev = excluded.is_kev,
        kev_date_added = excluded.kev_date_added,
        kev_due_date = excluded.kev_due_date,
        kev_ransomware_use = excluded.kev_ransomware_use,
        kev_required_action = excluded.kev_required_action,
        has_public_exploit_ref = excluded.has_public_exploit_ref,
        exploit_references_json = excluded.exploit_references_json,
        affected_products_json = excluded.affected_products_json,
        cwes_json = excluded.cwes_json,
        published_at = CASE WHEN excluded.published_at != '' THEN excluded.published_at ELSE sentinel_cve_catalog.published_at END,
        updated_at = excluded.updated_at,
        raw_json = CASE WHEN excluded.raw_json != '{}' THEN excluded.raw_json ELSE sentinel_cve_catalog.raw_json END
    """, (
        cve_id,
        record.get("source") or prev.get("source") or "manual",
        title,
        description,
        cvss_score,
        cvss_version,
        cvss_vector,
        cvss_severity,
        epss_score,
        epss_percentile,
        epss_date,
        1 if is_kev else 0,
        kev_date_added,
        kev_due_date,
        kev_ransom,
        kev_action,
        1 if has_exploit else 0,
        json.dumps(merged_refs, ensure_ascii=False),
        json.dumps(merged_prods, ensure_ascii=False),
        json.dumps(merged_cwes, ensure_ascii=False),
        record.get("published_at") or prev.get("published_at") or "",
        now,
        json.dumps(record.get("raw") or {}, ensure_ascii=False) if record.get("raw") else (prev.get("raw_json") or "{}"),
    ))
    conn.commit()
    conn.close()
    return get_cve_record(cve_id) or {}


def get_cve_record(cve_id: str) -> Optional[Dict[str, Any]]:
    init_prioritization_tables()
    clean = _normalize_cve_id(cve_id)
    conn = get_connection()
    c = conn.cursor()
    c.execute("SELECT * FROM sentinel_cve_catalog WHERE cve_id = ?", (clean,))
    row = c.fetchone()
    conn.close()
    if not row:
        return None
    d = dict(row)
    d["is_kev"] = bool(d.get("is_kev"))
    d["has_public_exploit_ref"] = bool(d.get("has_public_exploit_ref"))
    d["exploit_references"] = json.loads(d.pop("exploit_references_json") or "[]")
    d["affected_products"] = json.loads(d.pop("affected_products_json") or "[]")
    d["cwes"] = json.loads(d.pop("cwes_json") or "[]")
    d.pop("raw_json", None)
    return d


def list_cve_catalog(limit: int = 100) -> List[Dict[str, Any]]:
    init_prioritization_tables()
    conn = get_connection()
    c = conn.cursor()
    c.execute("SELECT * FROM sentinel_cve_catalog ORDER BY updated_at DESC LIMIT ?", (max(1, int(limit)),))
    rows = []
    for row in c.fetchall():
        d = dict(row)
        d["is_kev"] = bool(d.get("is_kev"))
        d["has_public_exploit_ref"] = bool(d.get("has_public_exploit_ref"))
        d["exploit_references"] = json.loads(d.pop("exploit_references_json") or "[]")
        d["affected_products"] = json.loads(d.pop("affected_products_json") or "[]")
        d["cwes"] = json.loads(d.pop("cwes_json") or "[]")
        d.pop("raw_json", None)
        rows.append(d)
    conn.close()
    return rows


# --------------------------------------------------------------------------
# Real Feed Connectors: NIST NVD 2.0, FIRST EPSS, CISA KEV, JSON Import
# --------------------------------------------------------------------------

def fetch_and_import_nvd_cves(cve_ids: Optional[List[str]] = None, keyword: Optional[str] = None,
                              limit: int = 10, timeout: float = 8.0) -> Dict[str, Any]:
    """Queries live NIST NVD API v2.0 by CVE IDs or keyword and stores normalized records."""
    init_prioritization_tables()
    imported: List[Dict[str, Any]] = []
    errors: List[str] = []
    headers = {"User-Agent": "Sentinel-RiskEngine/1.0 (AppSec Threat Prioritization)"}

    queries: List[Dict[str, Any]] = []
    if cve_ids:
        for cid in cve_ids:
            try:
                queries.append({"cveId": _normalize_cve_id(cid)})
            except ValueError as exc:
                errors.append(str(exc))
    elif keyword:
        queries.append({"keywordSearch": keyword.strip(), "resultsPerPage": min(max(1, int(limit)), 25)})
    else:
        return {"success": False, "imported_count": 0, "imported": [], "errors": ["cve_ids ou keyword requis."]}

    for params in queries:
        try:
            resp = requests.get(NVD_API_URL, params=params, headers=headers, timeout=timeout)
            if resp.status_code != 200:
                errors.append(f"NVD HTTP {resp.status_code} pour {params}")
                continue
            payload = resp.json()
            for item in payload.get("vulnerabilities") or []:
                parsed = _parse_nvd_cve_item(item.get("cve") or {})
                if parsed:
                    imported.append(upsert_cve_record(parsed))
        except Exception as exc:
            errors.append(f"Erreur réseau NVD ({params}): {exc}")

    if imported:
        log_event("CVE_NVD_IMPORTED", "INFO", "PRIORITIZATION",
                  f"{len(imported)} CVE importée(s) depuis NIST NVD API v2.0.")
    return {
        "success": len(imported) > 0 or not errors,
        "imported_count": len(imported),
        "imported": imported,
        "errors": errors,
    }


def import_cves_from_payload(payload: Any, source_name: str = "json_import") -> Dict[str, Any]:
    """
    Imports real CVE records from either:
    - NIST NVD 2.0 JSON (`{"vulnerabilities": [...]}`)
    - Direct list or dict of normalized CVE objects (`{"cves": [...]}` or `[...]`)
    """
    init_prioritization_tables()
    items: List[Dict[str, Any]] = []
    if isinstance(payload, dict) and isinstance(payload.get("vulnerabilities"), list):
        for entry in payload["vulnerabilities"]:
            cve_obj = entry.get("cve") if isinstance(entry, dict) and "cve" in entry else entry
            if isinstance(cve_obj, dict):
                parsed = _parse_nvd_cve_item(cve_obj)
                if parsed:
                    parsed["source"] = source_name
                    items.append(parsed)
    elif isinstance(payload, dict) and isinstance(payload.get("cves"), list):
        items = list(payload["cves"])
    elif isinstance(payload, list):
        items = [x for x in payload if isinstance(x, dict)]
    elif isinstance(payload, dict) and payload.get("cve_id"):
        items = [payload]
    else:
        raise ValueError("Format d'import CVE non reconnu (attendu : format NVD 2.0, liste JSON ou objet CVE).")

    imported: List[Dict[str, Any]] = []
    errors: List[str] = []
    for raw in items:
        try:
            cid = _normalize_cve_id(raw.get("cve_id") or raw.get("id") or "")
            raw_refs = raw.get("exploit_references") or raw.get("references") or []
            has_exp, parsed_refs = _extract_exploit_references(raw_refs)
            products = raw.get("affected_products") or []
            if not products and raw.get("product"):
                products = [{
                    "vendor": str(raw.get("vendor") or ""),
                    "product": str(raw.get("product") or ""),
                    "version": str(raw.get("version") or ""),
                    "cpe": str(raw.get("cpe") or ""),
                }]
            rec = upsert_cve_record({
                "cve_id": cid,
                "source": raw.get("source") or source_name,
                "title": raw.get("title") or cid,
                "description": raw.get("description") or raw.get("summary") or "",
                "cvss_score": float(raw["cvss_score"]) if raw.get("cvss_score") is not None else None,
                "cvss_version": str(raw.get("cvss_version") or "3.1"),
                "cvss_vector": str(raw.get("cvss_vector") or ""),
                "cvss_severity": str(raw.get("cvss_severity") or raw.get("severity") or ""),
                "epss_score": float(raw["epss_score"]) if raw.get("epss_score") is not None else None,
                "epss_percentile": float(raw["epss_percentile"]) if raw.get("epss_percentile") is not None else None,
                "epss_date": str(raw.get("epss_date") or ""),
                "is_kev": bool(raw.get("is_kev")),
                "has_public_exploit_ref": bool(raw.get("has_public_exploit_ref")) or has_exp,
                "exploit_references": parsed_refs or (raw_refs if isinstance(raw_refs, list) else []),
                "affected_products": products,
                "cwes": raw.get("cwes") or [],
                "published_at": str(raw.get("published_at") or ""),
                "raw": raw,
            })
            imported.append(rec)
        except Exception as exc:
            errors.append(str(exc))

    if imported:
        log_event("CVE_BULK_IMPORTED", "INFO", "PRIORITIZATION",
                  f"{len(imported)} CVE importée(s) via {source_name}.")
    return {"success": len(imported) > 0, "imported_count": len(imported), "imported": imported, "errors": errors}


def sync_epss_scores(cve_ids: Optional[List[str]] = None, epss_payload: Optional[Dict[str, Any]] = None,
                     csv_text: Optional[str] = None, timeout: float = 8.0) -> Dict[str, Any]:
    """
    Enriches stored CVEs with FIRST EPSS probability scores & percentiles.
    Accepts either live FIRST EPSS API fetch, an explicit FIRST API JSON payload, or FIRST CSV rows.
    """
    init_prioritization_tables()
    target_cves: List[str] = []
    if cve_ids:
        for cid in cve_ids:
            try:
                target_cves.append(_normalize_cve_id(cid))
            except ValueError:
                continue
    elif not epss_payload and not csv_text:
        target_cves = [r["cve_id"] for r in list_cve_catalog(limit=200)]

    records: List[Dict[str, Any]] = []
    errors: List[str] = []

    if epss_payload is not None:
        records = [x for x in (epss_payload.get("data") or []) if isinstance(x, dict)]
    elif csv_text is not None:
        lines = [ln for ln in csv_text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        reader = csv.DictReader(io.StringIO("\n".join(lines)))
        for row in reader:
            if row.get("cve"):
                records.append(row)
    else:
        if not target_cves:
            return {"success": True, "updated_count": 0, "records": [], "errors": []}
        # FIRST EPSS API supports batched comma-separated cve query parameters
        for idx in range(0, len(target_cves), 30):
            batch = target_cves[idx:idx + 30]
            try:
                resp = requests.get(
                    EPSS_API_URL,
                    params={"cve": ",".join(batch)},
                    headers={"User-Agent": "Sentinel-RiskEngine/1.0"},
                    timeout=timeout,
                )
                if resp.status_code == 200:
                    data = resp.json()
                    records.extend(data.get("data") or [])
                else:
                    errors.append(f"EPSS API HTTP {resp.status_code}")
            except Exception as exc:
                errors.append(f"Erreur réseau FIRST EPSS: {exc}")

    updated: List[Dict[str, Any]] = []
    for rec in records:
        try:
            cid = _normalize_cve_id(rec.get("cve") or rec.get("cve_id") or "")
            score = max(0.0, min(1.0, float(rec.get("epss"))))
            pct = rec.get("percentile")
            percentile = max(0.0, min(1.0, float(pct))) if pct not in (None, "") else None
            epss_date = str(rec.get("date") or _now_iso()[:10])
            updated_rec = upsert_cve_record({
                "cve_id": cid,
                "epss_score": round(score, 6),
                "epss_percentile": round(percentile, 6) if percentile is not None else None,
                "epss_date": epss_date,
            })
            updated.append(updated_rec)
        except Exception as exc:
            errors.append(str(exc))

    if updated:
        log_event("EPSS_SYNCED", "INFO", "PRIORITIZATION", f"Scores EPSS mis à jour pour {len(updated)} CVE.")
    return {"success": len(updated) > 0 or not errors, "updated_count": len(updated), "updated": updated, "errors": errors}


def sync_cisa_kev_catalog(kev_payload: Optional[Dict[str, Any]] = None,
                          auto_register_cves: bool = False,
                          limit_auto_register: int = 50,
                          timeout: float = 10.0) -> Dict[str, Any]:
    """
    Synchronizes the official CISA Known Exploited Vulnerabilities (KEV) catalog.
    Updates any matching CVEs already in Sentinel's catalog and caches all KEV entries locally.
    """
    init_prioritization_tables()
    errors: List[str] = []
    payload = kev_payload
    if payload is None:
        try:
            resp = requests.get(CISA_KEV_URL, headers={"User-Agent": "Sentinel-RiskEngine/1.0"}, timeout=timeout)
            if resp.status_code != 200:
                return {"success": False, "synced_count": 0, "matched_catalog_cves": 0,
                        "errors": [f"CISA KEV HTTP {resp.status_code}"]}
            payload = resp.json()
        except Exception as exc:
            return {"success": False, "synced_count": 0, "matched_catalog_cves": 0,
                    "errors": [f"Erreur réseau CISA KEV: {exc}"]}

    vulns = payload.get("vulnerabilities") or []
    now = _now_iso()
    conn = get_connection()
    c = conn.cursor()
    synced = 0

    for v in vulns:
        cid = str(v.get("cveID") or "").strip().upper()
        if not CVE_ID_PATTERN.match(cid):
            continue
        cwes = v.get("cwes") if isinstance(v.get("cwes"), list) else []
        c.execute("""
        INSERT INTO sentinel_kev_catalog (
            cve_id, vendor_project, product, vulnerability_name, date_added,
            short_description, required_action, due_date,
            known_ransomware_campaign_use, notes, cwes_json, synced_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(cve_id) DO UPDATE SET
            vendor_project = excluded.vendor_project,
            product = excluded.product,
            vulnerability_name = excluded.vulnerability_name,
            date_added = excluded.date_added,
            short_description = excluded.short_description,
            required_action = excluded.required_action,
            due_date = excluded.due_date,
            known_ransomware_campaign_use = excluded.known_ransomware_campaign_use,
            notes = excluded.notes,
            cwes_json = excluded.cwes_json,
            synced_at = excluded.synced_at
        """, (
            cid,
            str(v.get("vendorProject") or ""),
            str(v.get("product") or ""),
            str(v.get("vulnerabilityName") or ""),
            str(v.get("dateAdded") or ""),
            str(v.get("shortDescription") or ""),
            str(v.get("requiredAction") or ""),
            str(v.get("dueDate") or ""),
            str(v.get("knownRansomwareCampaignUse") or "Unknown"),
            str(v.get("notes") or ""),
            json.dumps(cwes, ensure_ascii=False),
            now,
        ))
        synced += 1

    conn.commit()

    # Flag already-imported CVE catalog items that belong to CISA KEV
    c.execute("SELECT cve_id FROM sentinel_cve_catalog")
    existing_cves = [r["cve_id"] for r in c.fetchall()]
    conn.close()

    matched_count = 0
    for cid in existing_cves:
        conn = get_connection()
        krow = conn.execute("SELECT * FROM sentinel_kev_catalog WHERE cve_id = ?", (cid,)).fetchone()
        conn.close()
        if krow:
            matched_count += 1
            upsert_cve_record({
                "cve_id": cid,
                "is_kev": True,
                "kev_date_added": krow["date_added"],
                "kev_due_date": krow["due_date"],
                "kev_ransomware_use": krow["known_ransomware_campaign_use"],
                "kev_required_action": krow["required_action"],
                "has_public_exploit_ref": True,
            })

    if auto_register_cves and synced > 0:
        conn = get_connection()
        krows = conn.execute(
            "SELECT * FROM sentinel_kev_catalog ORDER BY date_added DESC LIMIT ?",
            (max(1, int(limit_auto_register)),)
        ).fetchall()
        conn.close()
        for krow in krows:
            upsert_cve_record({
                "cve_id": krow["cve_id"],
                "source": "cisa_kev",
                "title": krow["vulnerability_name"] or krow["cve_id"],
                "description": krow["short_description"],
                "is_kev": True,
                "kev_date_added": krow["date_added"],
                "kev_due_date": krow["due_date"],
                "kev_ransomware_use": krow["known_ransomware_campaign_use"],
                "kev_required_action": krow["required_action"],
                "has_public_exploit_ref": True,
                "affected_products": [{
                    "vendor": krow["vendor_project"],
                    "product": krow["product"],
                    "version": "",
                    "cpe": "",
                }],
                "cwes": json.loads(krow["cwes_json"] or "[]"),
            })

    log_event("CISA_KEV_SYNCED", "INFO", "PRIORITIZATION",
              f"Catalogue CISA KEV synchronisé ({synced} entrées, {matched_count} corrélées au catalogue CVE).")
    return {
        "success": True,
        "catalog_version": payload.get("catalogVersion", ""),
        "synced_count": synced,
        "matched_catalog_cves": matched_count,
        "errors": errors,
    }


def list_kev_entries(limit: int = 50, search: str = "") -> List[Dict[str, Any]]:
    init_prioritization_tables()
    conn = get_connection()
    c = conn.cursor()
    if search.strip():
        q = f"%{search.strip()}%"
        c.execute("""
        SELECT * FROM sentinel_kev_catalog
        WHERE cve_id LIKE ? OR vendor_project LIKE ? OR product LIKE ? OR vulnerability_name LIKE ?
        ORDER BY date_added DESC LIMIT ?
        """, (q, q, q, q, max(1, int(limit))))
    else:
        c.execute("SELECT * FROM sentinel_kev_catalog ORDER BY date_added DESC LIMIT ?", (max(1, int(limit)),))
    rows = []
    for r in c.fetchall():
        d = dict(r)
        d["cwes"] = json.loads(d.pop("cwes_json") or "[]")
        rows.append(d)
    conn.close()
    return rows


# --------------------------------------------------------------------------
# Exposure Classification, Asset Correlation & Explainable Scoring
# --------------------------------------------------------------------------

def _is_private_or_loopback_target(target: str) -> bool:
    raw = (target or "").strip().lower()
    if not raw:
        return False
    host = raw
    if "://" in raw:
        host = (urllib.parse.urlparse(raw).hostname or "").lower()
    elif "/" in raw:
        try:
            net = ipaddress.ip_network(raw, strict=False)
            return net.is_private or net.is_loopback
        except ValueError:
            host = raw.split("/")[0]
    if host in ("localhost", "innotech-lab.local", "cyberlab.local") or host.endswith(".local") or host.endswith(".internal"):
        return True
    try:
        ip_obj = ipaddress.ip_address(host)
        return ip_obj.is_private or ip_obj.is_loopback
    except ValueError:
        return False


def classify_asset_exposure(asset: Dict[str, Any]) -> Dict[str, Any]:
    """Deterministically classifies an asset's network/application exposure."""
    meta = asset.get("metadata") if isinstance(asset.get("metadata"), dict) else {}
    if not meta and asset.get("metadata_json"):
        try:
            meta = json.loads(asset["metadata_json"])
        except Exception:
            meta = {}

    env = str(asset.get("environment") or "production").lower().strip()
    atype = str(asset.get("asset_type") or "domain").lower().strip()
    target = str(asset.get("target") or "").lower().strip()
    explicit_exp = str(meta.get("exposure") or "").lower().strip()

    if explicit_exp in EXPOSURE_PROFILES:
        level = explicit_exp
        reason = f"Exposition déclarée explicitement dans les métadonnées de l'actif ({explicit_exp})."
    elif env in ("lab", "sandbox", "isolated") or "lab" in target and target.endswith(".local"):
        level = "isolated_lab"
        reason = f"Environnement '{env}' ou hôte de laboratoire cloisonné ({target})."
    elif bool(meta.get("requires_auth")) and env in ("production", "staging"):
        level = "authenticated"
        reason = "Actif nécessitant une authentification préalable (requires_auth=true)."
    elif _is_private_or_loopback_target(target) or env in ("internal", "intranet", "corp", "dev", "development"):
        level = "internal"
        reason = f"Adresse privée/interne ou environnement non public ({env}, cible={target})."
    elif env in ("staging", "preprod", "dmz"):
        level = "dmz"
        reason = f"Environnement intermédiaire '{env}' en zone DMZ/pré-production."
    elif atype in ("database",) and not bool(meta.get("public")):
        level = "internal"
        reason = "Base de données non marquée comme publique (segment interne par défaut)."
    elif atype in ("domain", "subdomain", "web_app", "api") or bool(meta.get("public")):
        level = "internet_facing"
        reason = f"Actif de type '{atype}' en environnement '{env}' exposé publiquement."
    else:
        level = "dmz"
        reason = f"Actif '{atype}' en environnement '{env}' classé en exposition modérée (DMZ)."

    profile = EXPOSURE_PROFILES[level]
    return {
        "exposure_level": level,
        "label": profile["label"],
        "points": profile["points"],
        "multiplier": profile["multiplier"],
        "reason": reason,
    }


def calculate_explainable_priority(cve_record: Dict[str, Any],
                                   exposure_level: str = "internet_facing",
                                   asset_criticality: str = "medium") -> Dict[str, Any]:
    """
    Computes a transparent, auditable 0-100 risk priority score with full factor breakdown.
    Weights:
      - CVSS severity (0..35 pts)
      - EPSS probability (0..25 pts)
      - CISA KEV active exploitation (+18 pts, +4 pts if ransomware-linked)
      - Documentary public exploit/PoC availability (+8 pts)
      - Asset exposure level (0..10 pts)
      - Asset business criticality adjustment (-3..+5 pts), clamped to [0, 100]
    """
    cvss = cve_record.get("cvss_score")
    cvss_val = float(cvss) if cvss is not None else 0.0
    cvss_pts = round(max(0.0, min(10.0, cvss_val)) / 10.0 * 35.0, 2)

    epss = cve_record.get("epss_score")
    epss_val = float(epss) if epss is not None else 0.0
    epss_pts = round(max(0.0, min(1.0, epss_val)) * 25.0, 2)

    is_kev = bool(cve_record.get("is_kev"))
    kev_pts = 18.0 if is_kev else 0.0

    ransomware_known = str(cve_record.get("kev_ransomware_use") or "").strip().lower() == "known"
    ransom_pts = 4.0 if (is_kev and ransomware_known) else 0.0

    has_exploit = bool(cve_record.get("has_public_exploit_ref")) or is_kev
    exploit_pts = 8.0 if has_exploit else 0.0

    exp_profile = EXPOSURE_PROFILES.get(exposure_level, EXPOSURE_PROFILES["dmz"])
    exp_pts = float(exp_profile["points"])

    crit_key = (asset_criticality or "medium").lower().strip()
    crit_pts = float(CRITICALITY_BONUS.get(crit_key, 0.0))

    raw_total = cvss_pts + epss_pts + kev_pts + ransom_pts + exploit_pts + exp_pts + crit_pts
    score = round(max(0.0, min(100.0, raw_total)), 2)

    if score >= 80.0 or (is_kev and exposure_level == "internet_facing" and score >= 65.0):
        tier = "P1_IMMEDIATE"
        sla_days = 2
    elif score >= 60.0:
        tier = "P2_HIGH"
        sla_days = 7
    elif score >= 35.0:
        tier = "P3_MEDIUM"
        sla_days = 30
    else:
        tier = "P4_LOW"
        sla_days = 90

    components = [
        {
            "factor": "CVSS Base Score",
            "raw_value": cvss_val if cvss is not None else "N/A",
            "max_points": 35.0,
            "points": cvss_pts,
            "reason": f"Score CVSS {cvss_val}/10 ({cve_record.get('cvss_severity', 'UNKNOWN')})" if cvss is not None else "Score CVSS absent (0 pt)."
        },
        {
            "factor": "EPSS Exploitation Probability",
            "raw_value": round(epss_val * 100, 2) if epss is not None else "N/A",
            "max_points": 25.0,
            "points": epss_pts,
            "reason": (
                f"Probabilité d'exploitation EPSS à 30j : {epss_val * 100:.2f}%"
                + (f" (percentile {float(cve_record['epss_percentile']) * 100:.1f}%)" if cve_record.get("epss_percentile") is not None else "")
            ) if epss is not None else "Score EPSS non disponible (0 pt)."
        },
        {
            "factor": "CISA KEV (Exploitation Active Confirmée)",
            "raw_value": is_kev,
            "max_points": 18.0,
            "points": kev_pts,
            "reason": f"Référencée au catalogue CISA KEV (échéance {cve_record.get('kev_due_date') or 'N/A'})." if is_kev else "Absente du catalogue CISA KEV."
        },
        {
            "factor": "Usage Ransomware Documenté",
            "raw_value": ransomware_known,
            "max_points": 4.0,
            "points": ransom_pts,
            "reason": "Associée à des campagnes ransomware connues (CISA KEV)." if ransom_pts > 0 else "Aucun usage ransomware KEV confirmé."
        },
        {
            "factor": "Preuve/Exploit Public Documentaire",
            "raw_value": has_exploit,
            "max_points": 8.0,
            "points": exploit_pts,
            "reason": f"{len(cve_record.get('exploit_references') or [])} référence(s) documentaire(s) d'exploit/avis identifiée(s)." if has_exploit else "Aucun PoC/exploit public documenté dans les métadonnées."
        },
        {
            "factor": "Classification d'Exposition",
            "raw_value": exposure_level,
            "max_points": 10.0,
            "points": exp_pts,
            "reason": f"{exp_profile['label']} (+{exp_pts} pts)."
        },
        {
            "factor": "Criticité Métier de l'Actif",
            "raw_value": crit_key,
            "max_points": 5.0,
            "points": crit_pts,
            "reason": f"Criticité '{crit_key}' ({crit_pts:+.1f} pts)."
        },
    ]

    summary = (
        f"Score {score}/100 ({tier}, SLA {sla_days}j) = "
        f"CVSS({cvss_pts}) + EPSS({epss_pts}) + KEV({kev_pts + ransom_pts}) + "
        f"ExploitDoc({exploit_pts}) + Exposition({exp_pts}) + Criticité({crit_pts:+.1f})"
    )

    return {
        "priority_score": score,
        "priority_tier": tier,
        "sla_days": sla_days,
        "exposure_level": exposure_level,
        "asset_criticality": crit_key,
        "components": components,
        "explanation": summary,
    }


def _match_asset_with_cve(asset: Dict[str, Any], cve: Dict[str, Any],
                          scan_cves_by_target: Dict[str, set]) -> Optional[str]:
    """Returns a human-readable correlation reason if the asset is exposed to the CVE, else None."""
    target = str(asset.get("target") or "").lower().strip()
    name = str(asset.get("name") or "").lower().strip()
    meta = asset.get("metadata") if isinstance(asset.get("metadata"), dict) else {}

    # 1. Direct match from prior Sentinel/DAST/Scanner findings stored in `scans`
    target_host = urllib.parse.urlparse(target if "://" in target else f"http://{target}").hostname or target
    if cve["cve_id"] in scan_cves_by_target.get(target, set()) or cve["cve_id"] in scan_cves_by_target.get(target_host, set()):
        return f"Détectée directement lors d'un scan antérieur sur {asset.get('target')}."

    # 2. Match against asset metadata technologies / packages / CPEs
    tech_tokens: List[str] = []
    for key in ("technologies", "packages", "services", "stack", "cpes"):
        val = meta.get(key)
        if isinstance(val, list):
            tech_tokens.extend(str(x).lower() for x in val)
        elif isinstance(val, str):
            tech_tokens.append(val.lower())
    for key in ("cms", "server", "framework", "os", "software", "product", "cpe"):
        if meta.get(key):
            tech_tokens.append(str(meta[key]).lower())

    haystack = " ".join([name, target, *tech_tokens])

    for prod in cve.get("affected_products") or []:
        product = str(prod.get("product") or "").lower().strip()
        vendor = str(prod.get("vendor") or "").lower().strip()
        cpe = str(prod.get("cpe") or "").lower().strip()
        if cpe and any(cpe[:18] in tok or tok in cpe for tok in tech_tokens if len(tok) >= 4):
            return f"Corrélation CPE exacte ({cpe}) sur l'actif '{asset.get('name')}'."
        if product and len(product) >= 3 and re.search(rf"\b{re.escape(product)}\b", haystack):
            ver = prod.get("version") or ""
            return f"Composant inventorié correspondant au produit affecté '{vendor} {product} {ver}'.".strip()

    return None


def _collect_scan_cves_by_target() -> Dict[str, set]:
    """Extracts CVE identifiers already observed in `scans.findings_json` keyed by target URL & host."""
    mapping: Dict[str, set] = {}
    conn = get_connection()
    c = conn.cursor()
    try:
        c.execute("SELECT target_url, findings_json FROM scans ORDER BY id DESC LIMIT 200")
        rows = c.fetchall()
    except Exception:
        rows = []
    conn.close()

    for row in rows:
        t_url = str(row["target_url"] or "").lower().strip()
        host = urllib.parse.urlparse(t_url if "://" in t_url else f"http://{t_url}").hostname or t_url
        found = set(re.findall(r"CVE-\d{4}-\d{4,}", row["findings_json"] or "", flags=re.I))
        upper_found = {f.upper() for f in found}
        if upper_found:
            mapping.setdefault(t_url, set()).update(upper_found)
            mapping.setdefault(host, set()).update(upper_found)
    return mapping


def run_prioritization_correlation(project_id: Optional[str] = None,
                                   include_unmatched_cves: bool = True) -> Dict[str, Any]:
    """
    Correlates all CVE records in Sentinel's intelligence catalog with inventoried assets
    (`sentinel_assets`) and historical scan findings, classifies exposure, computes explainable
    priority scores, and persists the risk queue for the dashboard.
    """
    init_prioritization_tables()
    assets = list_assets(project_id=project_id)
    cves = list_cve_catalog(limit=500)
    scan_cves = _collect_scan_cves_by_target()

    now = _now_iso()
    conn = get_connection()
    c = conn.cursor()

    prioritized: List[Dict[str, Any]] = []
    matched_cve_ids = set()

    for cve in cves:
        for asset in assets:
            reason = _match_asset_with_cve(asset, cve, scan_cves)
            if not reason:
                continue
            matched_cve_ids.add(cve["cve_id"])
            exposure = classify_asset_exposure(asset)
            meta = asset.get("metadata") if isinstance(asset.get("metadata"), dict) else {}
            criticality = str(meta.get("criticality") or ("critical" if asset.get("environment") == "production" else "medium"))
            scoring = calculate_explainable_priority(cve, exposure_level=exposure["exposure_level"], asset_criticality=criticality)
            remediation = (
                cve.get("kev_required_action")
                or f"Appliquer le correctif éditeur pour {cve['cve_id']} sous {scoring['sla_days']} jours."
            )
            risk_id = f"rsk_{uuid.uuid4().hex[:10]}"
            c.execute("""
            INSERT INTO sentinel_prioritized_risks (
                id, asset_id, asset_name, asset_target, cve_id,
                exposure_level, priority_score, priority_tier, sla_days,
                correlation_reason, breakdown_json, remediation_guidance, status, calculated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?)
            ON CONFLICT(asset_id, cve_id) DO UPDATE SET
                asset_name = excluded.asset_name,
                asset_target = excluded.asset_target,
                exposure_level = excluded.exposure_level,
                priority_score = excluded.priority_score,
                priority_tier = excluded.priority_tier,
                sla_days = excluded.sla_days,
                correlation_reason = excluded.correlation_reason,
                breakdown_json = excluded.breakdown_json,
                remediation_guidance = excluded.remediation_guidance,
                calculated_at = excluded.calculated_at
            """, (
                risk_id, asset["id"], asset["name"], asset["target"], cve["cve_id"],
                exposure["exposure_level"], scoring["priority_score"], scoring["priority_tier"],
                scoring["sla_days"], reason, json.dumps(scoring, ensure_ascii=False), remediation, now
            ))
            c.execute("DELETE FROM sentinel_prioritized_risks WHERE asset_id = '' AND cve_id = ?", (cve["cve_id"],))
            prioritized.append({
                "asset_id": asset["id"],
                "asset_name": asset["name"],
                "asset_target": asset["target"],
                "cve_id": cve["cve_id"],
                "exposure_level": exposure["exposure_level"],
                "correlation_reason": reason,
                **scoring,
            })

        if include_unmatched_cves and cve["cve_id"] not in matched_cve_ids:
            scoring = calculate_explainable_priority(cve, exposure_level="dmz", asset_criticality="medium")
            remediation = cve.get("kev_required_action") or f"Vérifier l'inventaire logiciel pour {cve['cve_id']}."
            risk_id = f"rsk_{uuid.uuid4().hex[:10]}"
            c.execute("""
            INSERT INTO sentinel_prioritized_risks (
                id, asset_id, asset_name, asset_target, cve_id,
                exposure_level, priority_score, priority_tier, sla_days,
                correlation_reason, breakdown_json, remediation_guidance, status, calculated_at
            ) VALUES (?, '', 'Catalogue Global (non corrélé)', 'inventory_pending', ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?)
            ON CONFLICT(asset_id, cve_id) DO UPDATE SET
                exposure_level = excluded.exposure_level,
                priority_score = excluded.priority_score,
                priority_tier = excluded.priority_tier,
                sla_days = excluded.sla_days,
                correlation_reason = excluded.correlation_reason,
                breakdown_json = excluded.breakdown_json,
                remediation_guidance = excluded.remediation_guidance,
                calculated_at = excluded.calculated_at
            """, (
                risk_id, cve["cve_id"], "dmz", scoring["priority_score"], scoring["priority_tier"],
                scoring["sla_days"], "CVE importée sans correspondance directe dans l'inventaire actuel (évaluation par défaut DMZ).",
                json.dumps(scoring, ensure_ascii=False), remediation, now
            ))
            prioritized.append({
                "asset_id": "",
                "asset_name": "Catalogue Global (non corrélé)",
                "asset_target": "inventory_pending",
                "cve_id": cve["cve_id"],
                "exposure_level": "dmz",
                "correlation_reason": "CVE importée sans correspondance directe dans l'inventaire actuel.",
                **scoring,
            })

    conn.commit()
    conn.close()

    prioritized.sort(key=lambda x: x["priority_score"], reverse=True)
    log_event(
        "RISK_PRIORITIZATION_RUN",
        "INFO",
        "PRIORITIZATION",
        f"Corrélation exécutée : {len(assets)} actif(s), {len(cves)} CVE(s), {len(prioritized)} risque(s) priorisé(s)."
    )
    return {
        "success": True,
        "assets_evaluated": len(assets),
        "cves_evaluated": len(cves),
        "matched_cves_count": len(matched_cve_ids),
        "risks_count": len(prioritized),
        "prioritized_risks": prioritized,
        "calculated_at": now,
    }


def update_risk_status(risk_id: str, status: str) -> bool:
    init_prioritization_tables()
    clean = (status or "").strip().lower()
    if clean not in ("open", "mitigated", "accepted_risk"):
        raise ValueError("Statut invalide (attendu : open, mitigated, accepted_risk).")
    conn = get_connection()
    cur = conn.execute("UPDATE sentinel_prioritized_risks SET status = ? WHERE id = ?", (clean, risk_id))
    conn.commit()
    affected = cur.rowcount
    conn.close()
    return affected > 0


def get_risk_dashboard(limit: int = 100) -> Dict[str, Any]:
    """Returns aggregated Phase 1 Risk Prioritization Dashboard metrics and top prioritized entries."""
    init_prioritization_tables()
    conn = get_connection()
    c = conn.cursor()

    c.execute("""
    SELECT r.*, c.cvss_score, c.cvss_severity, c.epss_score, c.epss_percentile,
           c.is_kev, c.kev_due_date, c.kev_ransomware_use, c.has_public_exploit_ref,
           c.exploit_references_json, c.title as cve_title, c.description as cve_description
    FROM sentinel_prioritized_risks r
    LEFT JOIN sentinel_cve_catalog c ON r.cve_id = c.cve_id
    ORDER BY r.priority_score DESC
    LIMIT ?
    """, (max(1, int(limit)),))

    risks: List[Dict[str, Any]] = []
    tier_counts = {"P1_IMMEDIATE": 0, "P2_HIGH": 0, "P3_MEDIUM": 0, "P4_LOW": 0}
    exposure_counts: Dict[str, int] = {}
    kev_open_count = 0
    exploit_ref_count = 0

    for row in c.fetchall():
        d = dict(row)
        d["is_kev"] = bool(d.get("is_kev"))
        d["has_public_exploit_ref"] = bool(d.get("has_public_exploit_ref"))
        d["breakdown"] = json.loads(d.pop("breakdown_json") or "{}")
        d["exploit_references"] = json.loads(d.pop("exploit_references_json") or "[]")
        risks.append(d)

        if d.get("status") == "open":
            tier = d.get("priority_tier", "P4_LOW")
            tier_counts[tier] = tier_counts.get(tier, 0) + 1
            exp = d.get("exposure_level", "dmz")
            exposure_counts[exp] = exposure_counts.get(exp, 0) + 1
            if d["is_kev"]:
                kev_open_count += 1
            if d["has_public_exploit_ref"]:
                exploit_ref_count += 1

    cve_total = conn.execute("SELECT COUNT(*) FROM sentinel_cve_catalog").fetchone()[0]
    kev_total = conn.execute("SELECT COUNT(*) FROM sentinel_kev_catalog").fetchone()[0]
    asset_total = conn.execute("SELECT COUNT(*) FROM sentinel_assets").fetchone()[0]
    conn.close()

    open_risks = [r for r in risks if r.get("status") == "open"]
    avg_score = round(sum(r["priority_score"] for r in open_risks) / len(open_risks), 2) if open_risks else 0.0

    return {
        "summary": {
            "cves_in_catalog": cve_total,
            "kev_catalog_entries": kev_total,
            "inventoried_assets": asset_total,
            "total_risks": len(risks),
            "open_risks": len(open_risks),
            "kev_open_risks": kev_open_count,
            "public_exploit_ref_open_risks": exploit_ref_count,
            "average_open_priority_score": avg_score,
            "by_tier": tier_counts,
            "by_exposure": exposure_counts,
        },
        "risks": risks,
    }
