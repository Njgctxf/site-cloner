"""
attack_graph.py - Phase 2: Theoretical Attack Path & Dependency Modeling Engine
Models assets, inter-asset relationships, associated vulnerabilities (from Phase 1
prioritization and scan findings), theoretical lateral-movement paths, blast-radius
dependencies, and chokepoint hardening recommendations — strictly analytical, with
zero live exploit or network attack execution.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from ..database import get_connection, log_event
from .asset_registry import init_asset_tables, list_assets
from .prioritization import classify_asset_exposure, init_prioritization_tables

VALID_RELATION_TYPES = {
    "routes_to",
    "depends_on",
    "queries_db",
    "authenticates_with",
    "exposes",
    "hosts",
    "lateral_access",
    "replicates_to",
}

PREDEFINED_SCENARIOS: Dict[str, Dict[str, Any]] = {
    "saas_dmz_to_crown_db": {
        "id": "saas_dmz_to_crown_db",
        "name": "Architecture SaaS 3-Tiers (WAF/Web -> API -> PostgreSQL)",
        "description": "Scénario type d'exposition d'une API interne accessible depuis le frontal web sans mTLS ni micro-segmentation vers la base client.",
        "assets": [
            {
                "id": "scn_edge_web",
                "name": "Portail Web Public",
                "asset_type": "web_app",
                "target": "https://portal.enterprise-demo.local",
                "environment": "production",
                "exposure_level": "internet_facing",
                "criticality": "high",
                "is_entry_point": True,
                "is_crown_jewel": False,
                "vulnerabilities": [
                    {
                        "cve_id": "CVE-2024-38077",
                        "title": "SSRF / Mauvaise validation URL sur connecteur webhook",
                        "priority_score": 74.0,
                        "priority_tier": "P2_HIGH",
                        "cvss_score": 8.2,
                        "is_kev": False,
                    }
                ],
            },
            {
                "id": "scn_core_api",
                "name": "Passerelle API Métier",
                "asset_type": "api",
                "target": "https://api-internal.enterprise-demo.local",
                "environment": "dmz",
                "exposure_level": "dmz",
                "criticality": "high",
                "is_entry_point": False,
                "is_crown_jewel": False,
                "vulnerabilities": [
                    {
                        "cve_id": "CVE-2021-44228",
                        "title": "Apache Log4j2 RCE (service journalisation interne)",
                        "priority_score": 93.5,
                        "priority_tier": "P1_IMMEDIATE",
                        "cvss_score": 10.0,
                        "is_kev": True,
                    }
                ],
            },
            {
                "id": "scn_auth_iam",
                "name": "Service IAM / OAuth2",
                "asset_type": "api",
                "target": "https://iam.enterprise-demo.local",
                "environment": "internal",
                "exposure_level": "internal",
                "criticality": "critical",
                "is_entry_point": False,
                "is_crown_jewel": False,
                "vulnerabilities": [
                    {
                        "cve_id": "JWT-WEAK-SECRET",
                        "title": "Secret de signature JWT faible partagé inter-microservices",
                        "priority_score": 81.0,
                        "priority_tier": "P1_IMMEDIATE",
                        "cvss_score": 8.8,
                        "is_kev": False,
                    }
                ],
            },
            {
                "id": "scn_prod_db",
                "name": "Base PostgreSQL Clients (PII / Paiements)",
                "asset_type": "database",
                "target": "10.20.30.50:5432",
                "environment": "internal",
                "exposure_level": "internal",
                "criticality": "critical",
                "is_entry_point": False,
                "is_crown_jewel": True,
                "vulnerabilities": [
                    {
                        "cve_id": "DB-EXCESSIVE-PRIVS",
                        "title": "Compte applicatif avec privilèges SUPERUSER sur toutes les tables",
                        "priority_score": 68.0,
                        "priority_tier": "P2_HIGH",
                        "cvss_score": 7.5,
                        "is_kev": False,
                    }
                ],
            },
        ],
        "relations": [
            {"source_asset_id": "scn_edge_web", "target_asset_id": "scn_core_api", "relation_type": "routes_to", "protocol_port": "HTTPS/443", "trust_boundary_crossed": True},
            {"source_asset_id": "scn_edge_web", "target_asset_id": "scn_auth_iam", "relation_type": "authenticates_with", "protocol_port": "HTTPS/443", "trust_boundary_crossed": True},
            {"source_asset_id": "scn_core_api", "target_asset_id": "scn_prod_db", "relation_type": "queries_db", "protocol_port": "PostgreSQL/5432", "trust_boundary_crossed": True},
            {"source_asset_id": "scn_auth_iam", "target_asset_id": "scn_prod_db", "relation_type": "queries_db", "protocol_port": "PostgreSQL/5432", "trust_boundary_crossed": True},
        ],
    },
    "hybrid_admin_bastion_drift": {
        "id": "hybrid_admin_bastion_drift",
        "name": "Exposition Interface Admin & Dérive Serveur Linux",
        "description": "Scénario d'interface d'administration exposée menant à un serveur Linux applicatif puis au coffre-fort/stockage.",
        "assets": [
            {
                "id": "scn_admin_ui",
                "name": "Console Admin Publique",
                "asset_type": "web_app",
                "target": "https://admin.demo-corp.local",
                "environment": "production",
                "exposure_level": "internet_facing",
                "criticality": "high",
                "is_entry_point": True,
                "is_crown_jewel": False,
                "vulnerabilities": [
                    {
                        "cve_id": "CFG-NO-MFA-ADMIN",
                        "title": "Absence de MFA obligatoire sur l'espace d'administration",
                        "priority_score": 76.0,
                        "priority_tier": "P2_HIGH",
                        "cvss_score": 8.0,
                        "is_kev": False,
                    }
                ],
            },
            {
                "id": "scn_app_linux",
                "name": "Serveur Applicatif Linux",
                "asset_type": "linux_server",
                "target": "10.10.2.15",
                "environment": "internal",
                "exposure_level": "internal",
                "criticality": "high",
                "is_entry_point": False,
                "is_crown_jewel": False,
                "vulnerabilities": [
                    {
                        "cve_id": "CVE-2024-6387",
                        "title": "OpenSSH regreSSHion (surface SSH exposée en interne)",
                        "priority_score": 72.0,
                        "priority_tier": "P2_HIGH",
                        "cvss_score": 8.1,
                        "is_kev": False,
                    }
                ],
            },
            {
                "id": "scn_vault_db",
                "name": "Coffre Secrets & Sauvegardes",
                "asset_type": "cloud_resource",
                "target": "vault.demo-corp.internal",
                "environment": "internal",
                "exposure_level": "internal",
                "criticality": "critical",
                "is_entry_point": False,
                "is_crown_jewel": True,
                "vulnerabilities": [],
            },
        ],
        "relations": [
            {"source_asset_id": "scn_admin_ui", "target_asset_id": "scn_app_linux", "relation_type": "hosts", "protocol_port": "SSH/22", "trust_boundary_crossed": True},
            {"source_asset_id": "scn_app_linux", "target_asset_id": "scn_vault_db", "relation_type": "depends_on", "protocol_port": "HTTPS/8200", "trust_boundary_crossed": True},
        ],
    },
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def init_attack_graph_tables() -> None:
    """Creates persistence table for explicit asset-to-asset relationships."""
    init_asset_tables()
    init_prioritization_tables()
    conn = get_connection()
    c = conn.cursor()
    c.execute("""
    CREATE TABLE IF NOT EXISTS sentinel_asset_relations (
        id TEXT PRIMARY KEY,
        source_asset_id TEXT NOT NULL,
        target_asset_id TEXT NOT NULL,
        relation_type TEXT NOT NULL,
        protocol_port TEXT DEFAULT '',
        trust_boundary_crossed INTEGER NOT NULL DEFAULT 1,
        weight REAL NOT NULL DEFAULT 1.0,
        notes TEXT DEFAULT '',
        created_at TEXT NOT NULL,
        UNIQUE(source_asset_id, target_asset_id, relation_type)
    )
    """)
    conn.commit()
    conn.close()


def register_asset_relation(source_asset_id: str, target_asset_id: str,
                            relation_type: str = "depends_on",
                            protocol_port: str = "",
                            trust_boundary_crossed: bool = True,
                            weight: float = 1.0,
                            notes: str = "") -> Dict[str, Any]:
    """Registers a directed relationship edge between two inventoried assets."""
    init_attack_graph_tables()
    clean_rel = (relation_type or "depends_on").strip().lower()
    if clean_rel not in VALID_RELATION_TYPES:
        raise ValueError(f"Type de relation invalide '{clean_rel}'. Autorisés : {sorted(VALID_RELATION_TYPES)}")
    if not source_asset_id or not target_asset_id or source_asset_id == target_asset_id:
        raise ValueError("Les identifiants source_asset_id et target_asset_id doivent être distincts et valides.")

    rel_id = f"rel_{uuid.uuid4().hex[:10]}"
    now = _now_iso()
    conn = get_connection()
    c = conn.cursor()
    c.execute("""
    INSERT INTO sentinel_asset_relations (
        id, source_asset_id, target_asset_id, relation_type,
        protocol_port, trust_boundary_crossed, weight, notes, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(source_asset_id, target_asset_id, relation_type) DO UPDATE SET
        protocol_port = excluded.protocol_port,
        trust_boundary_crossed = excluded.trust_boundary_crossed,
        weight = excluded.weight,
        notes = excluded.notes
    """, (
        rel_id, source_asset_id.strip(), target_asset_id.strip(), clean_rel,
        protocol_port.strip(), 1 if trust_boundary_crossed else 0, float(weight), notes.strip(), now
    ))
    conn.commit()
    row = c.execute(
        "SELECT * FROM sentinel_asset_relations WHERE source_asset_id = ? AND target_asset_id = ? AND relation_type = ?",
        (source_asset_id.strip(), target_asset_id.strip(), clean_rel)
    ).fetchone()
    conn.close()

    log_event("ATTACK_GRAPH_RELATION_ADDED", "INFO", "ATTACK_GRAPH",
              f"Relation ajoutée : {source_asset_id} -[{clean_rel}]-> {target_asset_id}")
    return dict(row) if row else {}


def list_asset_relations() -> List[Dict[str, Any]]:
    init_attack_graph_tables()
    conn = get_connection()
    rows = [dict(r) for r in conn.execute("SELECT * FROM sentinel_asset_relations ORDER BY created_at DESC").fetchall()]
    conn.close()
    for r in rows:
        r["trust_boundary_crossed"] = bool(r.get("trust_boundary_crossed"))
    return rows


def list_predefined_scenarios() -> List[Dict[str, Any]]:
    return [
        {
            "id": s["id"],
            "name": s["name"],
            "description": s["description"],
            "assets_count": len(s["assets"]),
            "relations_count": len(s["relations"]),
        }
        for s in PREDEFINED_SCENARIOS.values()
    ]


def _load_vulnerabilities_by_asset() -> Dict[str, List[Dict[str, Any]]]:
    """Pulls Phase 1 prioritized vulnerabilities grouped by asset_id."""
    init_prioritization_tables()
    conn = get_connection()
    rows = conn.execute("""
    SELECT r.asset_id, r.cve_id, r.priority_score, r.priority_tier, r.sla_days,
           r.remediation_guidance, c.title, c.cvss_score, c.is_kev
    FROM sentinel_prioritized_risks r
    LEFT JOIN sentinel_cve_catalog c ON r.cve_id = c.cve_id
    WHERE r.status = 'open' AND r.asset_id != ''
    ORDER BY r.priority_score DESC
    """).fetchall()
    conn.close()

    by_asset: Dict[str, List[Dict[str, Any]]] = {}
    for row in rows:
        d = dict(row)
        d["is_kev"] = bool(d.get("is_kev"))
        by_asset.setdefault(d["asset_id"], []).append(d)
    return by_asset


def _infer_relations_from_assets(nodes: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Infers plausible architectural edges from metadata (`depends_on`, `routes_to`)
    and standard multi-tier dependencies inside the same project when explicit edges
    do not already connect web/api/database tiers.
    """
    inferred: List[Dict[str, Any]] = []
    nodes_by_id = {n["id"]: n for n in nodes}
    nodes_by_target = {str(n.get("target") or "").lower(): n["id"] for n in nodes}

    # 1. Explicit metadata declarations (metadata.depends_on = ["ast_...", "https://..."])
    for n in nodes:
        meta = n.get("metadata") or {}
        for key, rel_type in (("depends_on", "depends_on"), ("routes_to", "routes_to"), ("queries_db", "queries_db")):
            deps = meta.get(key) or []
            if isinstance(deps, str):
                deps = [deps]
            for dep in deps:
                target_id = dep if dep in nodes_by_id else nodes_by_target.get(str(dep).lower())
                if target_id and target_id != n["id"]:
                    inferred.append({
                        "source_asset_id": n["id"],
                        "target_asset_id": target_id,
                        "relation_type": rel_type,
                        "protocol_port": "inferred_metadata",
                        "trust_boundary_crossed": n.get("exposure_level") != nodes_by_id[target_id].get("exposure_level"),
                        "weight": 1.0,
                        "inferred": True,
                    })

    # 2. Same-project tier wiring (web_app/domain -> api -> database/linux_server)
    by_proj: Dict[str, List[Dict[str, Any]]] = {}
    for n in nodes:
        by_proj.setdefault(str(n.get("project_id") or "_default"), []).append(n)

    for proj_nodes in by_proj.values():
        webs = [n for n in proj_nodes if n.get("asset_type") in ("domain", "subdomain", "web_app")]
        apis = [n for n in proj_nodes if n.get("asset_type") == "api"]
        dbs = [n for n in proj_nodes if n.get("asset_type") in ("database", "cloud_resource")]
        for w in webs:
            for a in apis:
                inferred.append({
                    "source_asset_id": w["id"],
                    "target_asset_id": a["id"],
                    "relation_type": "routes_to",
                    "protocol_port": "HTTPS/443 (inféré)",
                    "trust_boundary_crossed": w.get("exposure_level") != a.get("exposure_level"),
                    "weight": 0.85,
                    "inferred": True,
                })
            if not apis:
                for db in dbs:
                    inferred.append({
                        "source_asset_id": w["id"],
                        "target_asset_id": db["id"],
                        "relation_type": "queries_db",
                        "protocol_port": "DB/TCP (inféré)",
                        "trust_boundary_crossed": True,
                        "weight": 0.8,
                        "inferred": True,
                    })
        for a in apis:
            for db in dbs:
                inferred.append({
                    "source_asset_id": a["id"],
                    "target_asset_id": db["id"],
                    "relation_type": "queries_db",
                    "protocol_port": "DB/TCP (inféré)",
                    "trust_boundary_crossed": a.get("exposure_level") != db.get("exposure_level"),
                    "weight": 0.9,
                    "inferred": True,
                })

    return inferred


def _compute_path_risk(path_nodes: List[Dict[str, Any]], path_edges: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Calculates an explainable 0-100 risk score for a theoretical attack chain."""
    entry = path_nodes[0]
    target = path_nodes[-1]

    exp_base = {"internet_facing": 25.0, "dmz": 18.0, "authenticated": 12.0, "internal": 8.0, "isolated_lab": 4.0}
    entry_pts = exp_base.get(entry.get("exposure_level", "dmz"), 15.0)

    vuln_scores: List[float] = []
    kev_nodes = 0
    for node in path_nodes:
        vulns = node.get("vulnerabilities") or []
        if vulns:
            top_v = max(float(v.get("priority_score") or 0.0) for v in vulns)
            vuln_scores.append(top_v)
            if any(v.get("is_kev") for v in vulns):
                kev_nodes += 1

    vuln_pts = round(min(45.0, (max(vuln_scores) * 0.45) if vuln_scores else 10.0), 2)
    hop_count = max(1, len(path_edges))
    # Shorter paths with trust boundary crossings carry higher feasibility
    feasibility_pts = round(max(4.0, 20.0 - (hop_count - 1) * 3.5), 2)
    crown_bonus = 10.0 if target.get("is_crown_jewel") or target.get("criticality") == "critical" else 5.0
    kev_bonus = min(10.0, kev_nodes * 5.0)

    total = round(min(100.0, entry_pts + vuln_pts + feasibility_pts + crown_bonus + kev_bonus), 2)
    severity = "CRITICAL" if total >= 80.0 else ("HIGH" if total >= 60.0 else ("MEDIUM" if total >= 35.0 else "LOW"))

    return {
        "path_risk_score": total,
        "severity": severity,
        "hop_count": hop_count,
        "breakdown": {
            "entry_exposure_points": entry_pts,
            "chain_vulnerability_points": vuln_pts,
            "path_feasibility_points": feasibility_pts,
            "target_impact_bonus": crown_bonus,
            "kev_amplifier": kev_bonus,
        },
    }


def _build_hardening_recommendations(nodes_by_id: Dict[str, Dict[str, Any]],
                                     paths: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Identifies strategic remediation chokepoints: vulnerabilities and edges appearing
    across the largest share of critical/high theoretical attack paths.
    """
    recs: List[Dict[str, Any]] = []
    vuln_path_hits: Dict[Tuple[str, str], Dict[str, Any]] = {}
    edge_path_hits: Dict[Tuple[str, str, str], Dict[str, Any]] = {}

    for p in paths:
        pid = p["path_id"]
        score = p["path_risk_score"]
        seen_vulns_in_path: Set[Tuple[str, str]] = set()
        for step in p["nodes"]:
            nid = step["asset_id"]
            for v in nodes_by_id.get(nid, {}).get("vulnerabilities") or []:
                key = (nid, str(v.get("cve_id") or v.get("title")))
                if key in seen_vulns_in_path:
                    continue
                seen_vulns_in_path.add(key)
                entry = vuln_path_hits.setdefault(key, {
                    "asset_id": nid,
                    "asset_name": step["name"],
                    "cve_id": key[1],
                    "title": v.get("title") or key[1],
                    "paths_blocked": set(),
                    "max_path_risk": 0.0,
                })
                entry["paths_blocked"].add(pid)
                entry["max_path_risk"] = max(entry["max_path_risk"], score)

        for edge in p["edges"]:
            ekey = (edge["source_asset_id"], edge["target_asset_id"], edge["relation_type"])
            e_entry = edge_path_hits.setdefault(ekey, {
                "source_id": ekey[0],
                "target_id": ekey[1],
                "relation_type": ekey[2],
                "paths_blocked": set(),
                "max_path_risk": 0.0,
            })
            e_entry["paths_blocked"].add(pid)
            e_entry["max_path_risk"] = max(e_entry["max_path_risk"], score)

    for item in sorted(vuln_path_hits.values(), key=lambda x: (len(x["paths_blocked"]), x["max_path_risk"]), reverse=True)[:8]:
        count = len(item["paths_blocked"])
        recs.append({
            "kind": "patch_vulnerability",
            "priority": "CRITICAL" if item["max_path_risk"] >= 80 else "HIGH",
            "asset_id": item["asset_id"],
            "asset_name": item["asset_name"],
            "target_ref": item["cve_id"],
            "paths_disrupted_count": count,
            "recommendation": (
                f"Corriger {item['cve_id']} sur '{item['asset_name']}' ({item['title']}) — "
                f"interrompt {count} chemin(s) d'attaque théorique(s) (risque max {item['max_path_risk']}/100)."
            ),
        })

    for item in sorted(edge_path_hits.values(), key=lambda x: (len(x["paths_blocked"]), x["max_path_risk"]), reverse=True)[:6]:
        src_name = nodes_by_id.get(item["source_id"], {}).get("name", item["source_id"])
        dst_name = nodes_by_id.get(item["target_id"], {}).get("name", item["target_id"])
        count = len(item["paths_blocked"])
        recs.append({
            "kind": "network_segmentation",
            "priority": "HIGH" if item["max_path_risk"] >= 60 else "MEDIUM",
            "asset_id": item["target_id"],
            "asset_name": f"{src_name} -> {dst_name}",
            "target_ref": item["relation_type"],
            "paths_disrupted_count": count,
            "recommendation": (
                f"Cloisonner le flux '{item['relation_type']}' entre '{src_name}' et '{dst_name}' "
                f"(ACL strictes / mTLS / moindre privilège) — réduit {count} chemin(s) de mouvement latéral."
            ),
        })

    return recs


def build_theoretical_attack_graph(project_id: Optional[str] = None,
                                   scenario_id: Optional[str] = None,
                                   max_hops: int = 5) -> Dict[str, Any]:
    """
    Constructs the complete theoretical attack graph over either:
    - Real inventoried assets (`sentinel_assets`) + relations (`sentinel_asset_relations`) + Phase 1 risks
    - Or a predefined reference scenario (`scenario_id`) for tabletop/architectural modeling.
    Executes zero active probes or attacks.
    """
    init_attack_graph_tables()

    if scenario_id:
        if scenario_id not in PREDEFINED_SCENARIOS:
            raise ValueError(f"Scénario prédéfini introuvable : '{scenario_id}'.")
        scn = PREDEFINED_SCENARIOS[scenario_id]
        source_mode = f"scenario:{scenario_id}"
        raw_nodes = [dict(a) for a in scn["assets"]]
        raw_edges = [dict(e, inferred=False) for e in scn["relations"]]
    else:
        source_mode = "inventory"
        assets = list_assets(project_id=project_id)
        vulns_by_asset = _load_vulnerabilities_by_asset()
        raw_nodes = []
        for a in assets:
            exp = classify_asset_exposure(a)
            meta = a.get("metadata") if isinstance(a.get("metadata"), dict) else {}
            crit = str(meta.get("criticality") or ("critical" if a.get("asset_type") == "database" or a.get("environment") == "production" else "medium"))
            is_crown = bool(meta.get("crown_jewel")) or a.get("asset_type") in ("database", "cloud_resource") or crit == "critical"
            is_entry = bool(meta.get("entry_point")) or exp["exposure_level"] in ("internet_facing", "dmz", "authenticated")
            raw_nodes.append({
                "id": a["id"],
                "project_id": a.get("project_id"),
                "name": a["name"],
                "asset_type": a["asset_type"],
                "target": a["target"],
                "environment": a.get("environment", "production"),
                "metadata": meta,
                "exposure_level": exp["exposure_level"],
                "criticality": crit,
                "is_entry_point": is_entry,
                "is_crown_jewel": is_crown,
                "vulnerabilities": vulns_by_asset.get(a["id"], []),
            })

        explicit_edges = [dict(e, inferred=False) for e in list_asset_relations()]
        asset_ids = {n["id"] for n in raw_nodes}
        explicit_edges = [e for e in explicit_edges if e["source_asset_id"] in asset_ids and e["target_asset_id"] in asset_ids]
        inferred_edges = _infer_relations_from_assets(raw_nodes)

        dedup_edges: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
        for e in [*inferred_edges, *explicit_edges]:
            dedup_edges[(e["source_asset_id"], e["target_asset_id"], e["relation_type"])] = e
        raw_edges = list(dedup_edges.values())

    nodes_by_id = {n["id"]: n for n in raw_nodes}
    adj: Dict[str, List[Dict[str, Any]]] = {n["id"]: [] for n in raw_nodes}
    rev_adj: Dict[str, List[Dict[str, Any]]] = {n["id"]: [] for n in raw_nodes}
    for e in raw_edges:
        if e["source_asset_id"] in adj and e["target_asset_id"] in adj:
            adj[e["source_asset_id"]].append(e)
            rev_adj[e["target_asset_id"]].append(e)

    # Dependencies & Blast Radius view per asset
    dependencies: Dict[str, Dict[str, Any]] = {}
    for nid, node in nodes_by_id.items():
        # BFS downstream to measure theoretical blast radius
        visited: Set[str] = set()
        queue = [e["target_asset_id"] for e in adj.get(nid, [])]
        while queue:
            curr = queue.pop(0)
            if curr in visited or curr == nid:
                continue
            visited.add(curr)
            for next_e in adj.get(curr, []):
                queue.append(next_e["target_asset_id"])
        dependencies[nid] = {
            "asset_id": nid,
            "name": node["name"],
            "depends_on": [
                {"asset_id": e["target_asset_id"], "name": nodes_by_id[e["target_asset_id"]]["name"], "relation": e["relation_type"], "port": e.get("protocol_port", "")}
                for e in adj.get(nid, [])
            ],
            "depended_by": [
                {"asset_id": e["source_asset_id"], "name": nodes_by_id[e["source_asset_id"]]["name"], "relation": e["relation_type"], "port": e.get("protocol_port", "")}
                for e in rev_adj.get(nid, [])
            ],
            "blast_radius_count": len(visited),
            "reachable_assets": [nodes_by_id[rid]["name"] for rid in sorted(visited)],
        }

    # Theoretical Attack Path Enumeration (Entry Points -> Crown Jewels)
    entry_ids = [n["id"] for n in raw_nodes if n.get("is_entry_point")]
    target_ids = {n["id"] for n in raw_nodes if n.get("is_crown_jewel")}
    if not target_ids and raw_nodes:
        # Fallback: non-entry sink nodes with highest criticality
        target_ids = {n["id"] for n in raw_nodes if n["id"] not in entry_ids}

    theoretical_paths: List[Dict[str, Any]] = []
    max_depth = max(1, min(int(max_hops), 8))

    def _dfs(curr_id: str, node_chain: List[Dict[str, Any]], edge_chain: List[Dict[str, Any]], seen: Set[str]) -> None:
        if len(edge_chain) > 0 and curr_id in target_ids:
            risk = _compute_path_risk(node_chain, edge_chain)
            pid = f"path_{len(theoretical_paths) + 1:03d}"
            theoretical_paths.append({
                "path_id": pid,
                "entry_asset": node_chain[0]["name"],
                "target_asset": node_chain[-1]["name"],
                "path_risk_score": risk["path_risk_score"],
                "severity": risk["severity"],
                "hop_count": risk["hop_count"],
                "breakdown": risk["breakdown"],
                "summary": " -> ".join(n["name"] for n in node_chain),
                "nodes": [
                    {
                        "asset_id": n["id"],
                        "name": n["name"],
                        "asset_type": n["asset_type"],
                        "exposure_level": n.get("exposure_level", "dmz"),
                        "vulnerabilities_count": len(n.get("vulnerabilities") or []),
                        "top_cve": (n["vulnerabilities"][0]["cve_id"] if n.get("vulnerabilities") else None),
                    }
                    for n in node_chain
                ],
                "edges": list(edge_chain),
            })
        if len(edge_chain) >= max_depth:
            return
        for edge in adj.get(curr_id, []):
            nxt = edge["target_asset_id"]
            if nxt in seen:
                continue
            seen.add(nxt)
            _dfs(nxt, [*node_chain, nodes_by_id[nxt]], [*edge_chain, edge], seen)
            seen.remove(nxt)

    for eid in entry_ids:
        _dfs(eid, [nodes_by_id[eid]], [], {eid})

    theoretical_paths.sort(key=lambda p: p["path_risk_score"], reverse=True)
    recommendations = _build_hardening_recommendations(nodes_by_id, theoretical_paths)

    highest_risk = theoretical_paths[0]["path_risk_score"] if theoretical_paths else 0.0
    critical_paths = sum(1 for p in theoretical_paths if p["severity"] == "CRITICAL")

    log_event(
        "THEORETICAL_ATTACK_GRAPH_BUILT",
        "INFO",
        "ATTACK_GRAPH",
        f"Graphe théorique calculé ({source_mode}) : {len(raw_nodes)} actifs, {len(raw_edges)} relations, {len(theoretical_paths)} chemins."
    )

    return {
        "mode": source_mode,
        "execution_policy": "theoretical_only_no_active_attack",
        "summary": {
            "assets_count": len(raw_nodes),
            "relations_count": len(raw_edges),
            "entry_points_count": len(entry_ids),
            "crown_jewels_count": len(target_ids),
            "attack_paths_count": len(theoretical_paths),
            "critical_paths_count": critical_paths,
            "max_path_risk_score": highest_risk,
        },
        "nodes": raw_nodes,
        "edges": raw_edges,
        "attack_paths": theoretical_paths,
        "dependencies": dependencies,
        "recommendations": recommendations,
    }
