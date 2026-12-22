"""
Proxsynth - Application Feature Graph Builder
Converts raw discovered routes, observed HTTP traffic, and workflow hints into a
normalized feature graph (FeatureNode / FeatureEdge) so an agent can map business
features, dependencies, auth boundaries and attack-relevant neighbors.
"""

import json
import logging
import re
import urllib.parse
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from backend.database import (
    SessionLocal,
    FeatureNode,
    FeatureEdge,
    HttpLog,
    TargetAsset,
    TargetEndpoint,
)

logger = logging.getLogger("proxsynth.feature_graph_builder")

_UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_INT_RE = re.compile(r"/\d+(?=/|$)")
_HEX_RE = re.compile(r"/[0-9a-fA-F]{8,}(?=/|$)")

_AUTH_TOKENS = ("login", "logout", "signin", "sign-in", "signup", "sign-up", "register",
                "auth", "oauth", "token", "session", "password", "reset", "verify-email", "refresh")
_ADMIN_TOKENS = ("admin", "manage", "management", "internal", "superuser", "control", "config", "settings", "audit")
_WORKFLOW_TOKENS = ("approve", "approval", "submit", "confirm", "authorize", "checkout", "pay", "payment",
                    "transfer", "withdraw", "deposit", "refund", "cancel", "purchase", "publish",
                    "activate", "finalize", "settle", "fulfil", "fulfill", "invite", "redeem", "coupon")


def normalize_route(path: str) -> str:
    """Normalizes a route path so instance-specific IDs collapse into placeholders."""
    clean = (path or "/").split("?", 1)[0].split("#", 1)[0]
    if not clean.startswith("/"):
        clean = "/" + clean
    clean = _UUID_RE.sub("{uuid}", clean)
    clean = _HEX_RE.sub("/{id}", clean)
    clean = _INT_RE.sub("/{id}", clean)
    # Collapse trailing slashes (except root)
    if len(clean) > 1:
        clean = clean.rstrip("/") or "/"
    return clean


def infer_feature_kind(method: str, path: str) -> str:
    """Classifies a normalized route into an application feature kind."""
    p = (path or "").lower()
    m = (method or "GET").upper()
    if any(tok in p for tok in _ADMIN_TOKENS):
        return "ADMIN"
    if any(tok in p for tok in _AUTH_TOKENS):
        return "AUTH"
    if any(tok in p for tok in _WORKFLOW_TOKENS):
        return "WORKFLOW"
    if p.startswith("/api") or "/api/" in p or "graphql" in p:
        return "API"
    if "/{id}" in p or p.count("/") >= 2:
        return "RESOURCE"
    return "ENDPOINT"


def infer_feature_name(method: str, normalized_path: str) -> str:
    """Human-friendly feature name from method + normalized path."""
    segments = [s for s in normalized_path.split("/") if s]
    if not segments:
        return f"{method.upper()} root"
    tail = segments[-1].replace("{id}", "").strip("-_")
    if not tail and len(segments) > 1:
        tail = segments[-2]
    tail = tail.replace("{", "").replace("}", "").replace("-", " ").replace("_", " ").strip()
    verb_map = {
        "GET": "View", "POST": "Create/Submit", "PUT": "Update", "PATCH": "Modify",
        "DELETE": "Delete"
    }
    verb = verb_map.get(method.upper(), method.upper())
    return f"{verb} {tail.title()}" if tail else f"{verb} {normalized_path}"


def feature_key_for(method: str, normalized_path: str) -> str:
    return f"{method.upper()}:{normalized_path}"


def _extract_params(raw_params: Any) -> List[str]:
    if isinstance(raw_params, list):
        return [str(p) for p in raw_params]
    if isinstance(raw_params, str):
        try:
            val = json.loads(raw_params)
            if isinstance(val, list):
                return [str(p) for p in val]
        except Exception:
            pass
    return []


def extract_features_from_endpoints(endpoints: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Pure helper: converts a list of endpoint dicts
    [{method, path, url, host, auth_required, parameters, tested_status, source?}] into
    deduplicated normalized feature records.
    """
    features: Dict[str, Dict[str, Any]] = {}
    for ep in endpoints:
        method = (ep.get("method") or "GET").upper()
        path = ep.get("path") or urllib.parse.urlparse(ep.get("url") or "").path or "/"
        norm = normalize_route(path)
        key = feature_key_for(method, norm)
        if key in features:
            features[key]["occurrences"] += 1
            if ep.get("url") and ep["url"] not in features[key]["urls"]:
                features[key]["urls"].append(ep["url"])
            params = set(features[key]["params"]) | set(_extract_params(ep.get("parameters")))
            features[key]["params"] = sorted(params)
            if ep.get("auth_required"):
                features[key]["auth_required"] = True
            continue
        features[key] = {
            "feature_key": key,
            "name": infer_feature_name(method, norm),
            "kind": infer_feature_kind(method, norm),
            "method": method,
            "route": norm,
            "host": (ep.get("host") or "").lower(),
            "params": _extract_params(ep.get("parameters")),
            "urls": [ep["url"]] if ep.get("url") else [],
            "auth_required": bool(ep.get("auth_required")),
            "occurrences": 1,
            "tested_status": ep.get("tested_status") or "UNTESTED",
            "source": ep.get("source") or "ENDPOINT",
        }
    return sorted(features.values(), key=lambda f: f["feature_key"])


def _derive_edges(features: List[Dict[str, Any]], flow_transitions: List[Tuple[str, str]]) -> List[Dict[str, Any]]:
    """Derives deterministic typed edges between feature keys."""
    keys = {f["feature_key"] for f in features}
    edges: List[Dict[str, Any]] = []
    seen = set()

    def _add(src: str, dst: str, relation: str, evidence: str, weight: int = 1):
        if src == dst or (src, dst, relation) in seen:
            return
        seen.add((src, dst, relation))
        edges.append({
            "src_key": src,
            "dst_key": dst,
            "relation": relation,
            "evidence": evidence,
            "weight": weight
        })

    # Auth dependencies: any auth-required feature depends on the closest auth feature
    auth_features = [f["feature_key"] for f in features if f["kind"] == "AUTH"]
    if auth_features:
        auth_target = auth_features[0]
        for f in features:
            if f.get("auth_required") and f["kind"] != "AUTH":
                _add(f["feature_key"], auth_target, "REQUIRES_AUTH",
                     f"{f['method']} {f['route']} marked auth_required")

    # Route hierarchy: /api/orders/{id} -> parent /api/orders (if present)
    for f in features:
        route = f["route"]
        if route.count("/") < 2:
            continue
        parts = [p for p in route.split("/") if p]
        parent_route = "/" + "/".join(parts[:-1])
        # Find any feature serving the parent collection route (GET/POST)
        for candidate in features:
            if candidate["route"] == parent_route and candidate["feature_key"] != f["feature_key"]:
                if candidate["method"] in ("GET", "POST") and f["method"] in ("GET", "PUT", "PATCH", "DELETE"):
                    _add(candidate["feature_key"], f["feature_key"], "PARENT_OF",
                         f"Route nesting {parent_route} -> {route}")

    # CRUD relationships on the same normalized route: collection GET/POST -> item GET/PUT/PATCH/DELETE
    for f in features:
        if "/{id}" in f["route"] or f["kind"] == "RESOURCE":
            base_route = re.sub(r"/\{id\}.*$", "", f["route"]) or "/"
            for candidate in features:
                if candidate["route"] == base_route and candidate["method"] == "POST":
                    _add(candidate["feature_key"], f["feature_key"], "CREATES",
                         f"POST {base_route} creates resources at {f['route']}")

    # Observed traffic flow transitions (ordered logs): FOLLOWS edges
    for src, dst in flow_transitions:
        if src in keys and dst in keys and src != dst:
            _add(src, dst, "FOLLOWS", "Observed sequentially in captured HTTP traffic")

    # Workflow action verbs relate to the preceding resource feature
    for f in features:
        if f["kind"] == "WORKFLOW":
            segments = [s for s in f["route"].split("/") if s and not s.startswith("{")]
            resource_token = segments[-1] if segments else ""
            for candidate in features:
                if candidate["feature_key"] == f["feature_key"]:
                    continue
                if resource_token and resource_token in candidate["route"] and candidate["kind"] == "RESOURCE":
                    _add(candidate["feature_key"], f["feature_key"], "TRIGGERS",
                         f"Workflow action in {candidate['route']} relates to {f['route']}")

    return edges


def build_feature_graph(project: str = "default", db=None) -> Dict[str, Any]:
    """
    Builds (or refreshes) the normalized feature graph for a project from TargetEndpoint,
    observed HttpLog traffic, and derives typed FeatureEdge relationships.
    """
    clean_project = (project or "default").strip().lower()
    close_db = False
    if db is None:
        db = SessionLocal()
        close_db = True

    try:
        # 1. Collect endpoints for the project
        ep_query = db.query(TargetEndpoint).join(TargetAsset)
        if clean_project not in ("all", "*", "any", "global"):
            ep_query = ep_query.filter(TargetAsset.project == clean_project)
        endpoints = ep_query.all()

        endpoint_dicts: List[Dict[str, Any]] = []
        for ep in endpoints:
            host_str = ep.asset.host if getattr(ep, "asset", None) else ""
            endpoint_dicts.append({
                "method": ep.method or "GET",
                "path": ep.path or urllib.parse.urlparse(ep.url or "").path or "/",
                "url": ep.url or "",
                "host": host_str,
                "auth_required": bool(ep.auth_required),
                "parameters": _extract_params(ep.parameters),
                "tested_status": ep.tested_status,
                "source": "ENDPOINT"
            })

        # 2. Supplement with observed traffic routes not yet registered as endpoints
        log_query = db.query(HttpLog)
        if clean_project not in ("all", "*", "any", "global"):
            log_query = log_query.filter(HttpLog.project == clean_project)
        logs = log_query.order_by(HttpLog.id.asc()).limit(2000).all()

        known_keys = {feature_key_for(d["method"], normalize_route(d["path"])) for d in endpoint_dicts}
        for log in logs:
            path = log.path or urllib.parse.urlparse(log.url or "").path or "/"
            method = (log.method or "GET").upper()
            norm = normalize_route(path)
            key = feature_key_for(method, norm)
            if key not in known_keys:
                known_keys.add(key)
                endpoint_dicts.append({
                    "method": method,
                    "path": path,
                    "url": log.url or "",
                    "host": log.host or "",
                    "auth_required": False,
                    "parameters": list(urllib.parse.parse_qs(urllib.parse.urlparse(log.url or "").query).keys()),
                    "tested_status": log.flag_status or "UNTESTED",
                    "source": "HTTP_LOG"
                })

        features = extract_features_from_endpoints(endpoint_dicts)

        # 3. Derive ordered traffic transitions per host for FOLLOWS edges
        transitions: List[Tuple[str, str]] = []
        last_by_host: Dict[str, str] = {}
        for log in logs:
            host = (log.host or "").lower()
            path = log.path or urllib.parse.urlparse(log.url or "").path or "/"
            key = feature_key_for((log.method or "GET").upper(), normalize_route(path))
            prev = last_by_host.get(host)
            if prev and prev != key:
                transitions.append((prev, key))
            last_by_host[host] = key

        edges = _derive_edges(features, transitions)

        # 4. Persist nodes (upsert) and replace edges
        now = datetime.now()
        existing_nodes = {
            n.feature_key: n for n in db.query(FeatureNode).filter(FeatureNode.project == clean_project).all()
        }
        for f in features:
            node = existing_nodes.get(f["feature_key"])
            metadata = {
                "urls": f.get("urls", [])[:10],
                "auth_required": f.get("auth_required", False),
                "occurrences": f.get("occurrences", 1),
                "tested_status": f.get("tested_status", "UNTESTED"),
            }
            if node:
                node.name = f["name"]
                node.kind = f["kind"]
                node.method = f["method"]
                node.route = f["route"]
                node.host = f.get("host") or ""
                node.params_json = json.dumps(f.get("params", []))
                node.source = f.get("source", "ENDPOINT")
                node.metadata_json = json.dumps(metadata)
                node.updated_at = now
            else:
                node = FeatureNode(
                    project=clean_project,
                    host=f.get("host") or "",
                    feature_key=f["feature_key"],
                    name=f["name"],
                    kind=f["kind"],
                    method=f["method"],
                    route=f["route"],
                    params_json=json.dumps(f.get("params", [])),
                    source=f.get("source", "ENDPOINT"),
                    confidence="HIGH" if f.get("occurrences", 1) > 1 else "MEDIUM",
                    metadata_json=json.dumps(metadata),
                )
                db.add(node)
                existing_nodes[f["feature_key"]] = node

        db.query(FeatureEdge).filter(FeatureEdge.project == clean_project).delete()
        for e in edges:
            db.add(FeatureEdge(
                project=clean_project,
                src_key=e["src_key"],
                dst_key=e["dst_key"],
                relation=e["relation"],
                evidence=e["evidence"],
                weight=e.get("weight", 1)
            ))
        db.commit()

        nodes_out = [n.to_dict() for n in db.query(FeatureNode).filter(FeatureNode.project == clean_project).all()]
        edges_out = [e.to_dict() for e in db.query(FeatureEdge).filter(FeatureEdge.project == clean_project).all()]
        return {
            "status": "success",
            "project": clean_project,
            "feature_count": len(nodes_out),
            "edge_count": len(edges_out),
            "features": nodes_out,
            "edges": edges_out,
            "built_at": now.isoformat(),
        }
    except Exception as ex:
        db.rollback()
        logger.warning(f"Feature graph build failed for {clean_project}: {ex}")
        return {
            "status": "error",
            "project": clean_project,
            "error": str(ex),
            "feature_count": 0,
            "edge_count": 0,
            "features": [],
            "edges": []
        }
    finally:
        if close_db:
            db.close()


def get_feature_graph(project: str = "default", host: Optional[str] = None) -> Dict[str, Any]:
    """Returns the persisted feature graph for a project (building it if empty), optionally filtered by host."""
    clean_project = (project or "default").strip().lower()
    db = SessionLocal()
    try:
        count = db.query(FeatureNode).filter(FeatureNode.project == clean_project).count()
        if count == 0:
            db.close()
            build_feature_graph(clean_project)
            db = SessionLocal()
        q = db.query(FeatureNode).filter(FeatureNode.project == clean_project)
        if host:
            q = q.filter(FeatureNode.host.ilike(f"%{host.strip().lower()}%"))
        nodes = [n.to_dict() for n in q.order_by(FeatureNode.feature_key.asc()).all()]
        keys = {n["feature_key"] for n in nodes}
        edges = [
            e.to_dict() for e in
            db.query(FeatureEdge).filter(FeatureEdge.project == clean_project).all()
            if e.src_key in keys and e.dst_key in keys
        ]
        return {
            "status": "success",
            "project": clean_project,
            "feature_count": len(nodes),
            "edge_count": len(edges),
            "features": nodes,
            "edges": edges
        }
    finally:
        db.close()


def feature_neighbors(project: str, feature_key: str) -> Dict[str, Any]:
    """Returns the target feature node plus incoming and outgoing neighbors."""
    clean_project = (project or "default").strip().lower()
    db = SessionLocal()
    try:
        node = db.query(FeatureNode).filter(
            FeatureNode.project == clean_project,
            FeatureNode.feature_key == feature_key
        ).first()
        if not node:
            return {"status": "error", "error": f"Feature '{feature_key}' not found", "project": clean_project}
        all_edges = db.query(FeatureEdge).filter(FeatureEdge.project == clean_project).all()
        all_nodes = {n.feature_key: n.to_dict() for n in db.query(FeatureNode).filter(FeatureNode.project == clean_project).all()}
        outgoing = [
            {"relation": e.relation, "evidence": e.evidence, "neighbor": all_nodes.get(e.dst_key, {"feature_key": e.dst_key})}
            for e in all_edges if e.src_key == feature_key
        ]
        incoming = [
            {"relation": e.relation, "evidence": e.evidence, "neighbor": all_nodes.get(e.src_key, {"feature_key": e.src_key})}
            for e in all_edges if e.dst_key == feature_key
        ]
        return {
            "status": "success",
            "project": clean_project,
            "feature": node.to_dict(),
            "outgoing": outgoing,
            "incoming": incoming
        }
    finally:
        db.close()
