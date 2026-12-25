"""
Proxsynth Graph Store — unified multi-target relationship edges.

Data model helpers for ``GraphEdge`` rows:
- Canonical node keys: host:<host>, service:<host>:<port>/<proto>,
  endpoint:<id>, ad:<name>, domain:<fqdn>, feature:<key>, finding:<id>,
  share:<host>:<name>, identity:<name>.
- Idempotent ``upsert_edge`` (unique per project + src + dst + relation) with
  provenance (confidence, source_tool, evidence_id, metadata).
- ``derived`` edges are rebuilt by backend.graph_builder; collector edges
  (SMB relations, neighbors, nmap trace, web links, AD sessions) persist.
"""

from __future__ import annotations

import json
import threading
import urllib.parse
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional

from backend.database import SessionLocal, GraphEdge

_EDGE_LOCK = threading.RLock()

REL_HAS_SERVICE = "HAS_SERVICE"
REL_HAS_ENDPOINT = "HAS_ENDPOINT"
REL_HAS_IP = "HAS_IP"
REL_ALIAS_OF = "ALIAS_OF"
REL_CONNECTS_TO = "CONNECTS_TO"
REL_ADJACENT_TO = "ADJACENT_TO"
REL_ROUTES_VIA = "ROUTES_VIA"
REL_HAS_SESSION = "HAS_SESSION"
REL_ADMIN_TO = "ADMIN_TO"
REL_AUTHENTICATED_TO = "AUTHENTICATED_TO"
REL_HAS_SHARE = "HAS_SHARE"
REL_TRUSTS = "TRUSTS"
REL_TALKS_TO = "TALKS_TO"
REL_LINKS_TO = "LINKS_TO"
REL_REDIRECTS_TO = "REDIRECTS_TO"
REL_HAS_FINDING = "HAS_FINDING"
REL_HAS_FEATURE = "HAS_FEATURE"
REL_RELATED_TO = "RELATED_TO"
REL_CONTAINS = "CONTAINS"
REL_TRANSITIONS_TO = "TRANSITIONS_TO"
REL_HAS_CANDIDATE = "HAS_CANDIDATE"
REL_TARGETS = "TARGETS"
REL_REQUIRES_ROLE = "REQUIRES_ROLE"
REL_OPERATES_ON = "OPERATES_ON"
REL_OBSERVED_TRANSITION = "OBSERVED_TRANSITION"
REL_CONFIRMED_BY = "CONFIRMED_BY"

# Relations that connect one host to another host (lateral / topology graph).
HOST_RELATIONS = {
    REL_CONNECTS_TO, REL_ADJACENT_TO, REL_ROUTES_VIA, REL_TALKS_TO,
    REL_LINKS_TO, REL_REDIRECTS_TO,
}

# Relations used by attack-path lateral movement synthesis.
LATERAL_RELATIONS = {
    REL_CONNECTS_TO, REL_ADJACENT_TO, REL_TALKS_TO, REL_LINKS_TO,
    REL_REDIRECTS_TO, REL_HAS_SESSION, REL_ADMIN_TO, REL_TRUSTS,
}

DEFAULT_CONFIDENCE = 0.8


def normalize_host(value: Any) -> str:
    """Normalizes a host/URL/URI target into a bare lowercase host key."""
    raw = str(value or "").strip()
    if not raw:
        return ""
    if raw.startswith("\\\\") or raw.startswith("//"):
        raw = raw.lstrip("\\/")
    if "://" in raw:
        try:
            p = urllib.parse.urlparse(raw)
            return (p.hostname or "").strip().lower()
        except Exception:
            return ""
    # SMB-ish prefix or scheme remnants
    for prefix in ("smb://", "ldap://", "ldaps://", "kerberos://", "ad://"):
        if raw.lower().startswith(prefix):
            raw = raw[len(prefix):]
    raw = raw.split("/")[0].split("?")[0].strip()
    if raw.startswith("[") and "]" in raw:  # IPv6 literal
        return raw[1:].split("]")[0].lower()
    if raw.count(":") == 1:
        host, maybe_port = raw.split(":", 1)
        if maybe_port.isdigit():
            raw = host
    return raw.strip().lower()


def _clean_part(value: Any, max_len: int = 256) -> str:
    s = str(value or "").strip().lower()
    return s[:max_len]


def host_key(host: Any) -> str:
    h = _clean_part(host)
    return f"host:{h}" if h else ""


def service_key(host: Any, port: Any, protocol: Any = "tcp") -> str:
    h = _clean_part(host)
    p = str(port or "").strip()
    proto = _clean_part(protocol or "tcp") or "tcp"
    if not h or not p:
        return ""
    return f"service:{h}:{p}/{proto}"


def endpoint_key(endpoint_id: Any) -> str:
    return f"endpoint:{int(endpoint_id)}" if str(endpoint_id or "").strip() else ""


def ad_key(name: Any) -> str:
    n = _clean_part(name, 512)
    return f"ad:{n}" if n else ""


def domain_key(name: Any) -> str:
    n = _clean_part(normalize_host(name), 255)
    return f"domain:{n}" if n else ""


def share_key(host: Any, share_name: Any) -> str:
    h = _clean_part(host)
    n = _clean_part(share_name, 200)
    return f"share:{h}:{n}" if h and n else ""


def identity_key(name: Any) -> str:
    n = _clean_part(name, 255)
    return f"identity:{n}" if n else ""


def feature_key(key: Any) -> str:
    k = str(key or "").strip()
    return f"feature:{k}" if k else ""


def finding_key(finding_id: Any) -> str:
    return f"finding:{int(finding_id)}" if str(finding_id or "").strip() else ""


def workflow_key(workflow_id: Any) -> str:
    wid = str(workflow_id or "").strip()
    return f"workflow:{wid}" if wid else ""


def candidate_key(candidate_id: Any) -> str:
    cid = str(candidate_id or "").strip()
    return f"candidate:{cid}" if cid else ""


def role_key(name: Any) -> str:
    n = _clean_part(name, 200)
    return f"role:{n}" if n else ""


def entity_key(name: Any) -> str:
    n = _clean_part(name, 200)
    return f"entity:{n}" if n else ""


def node_type_for_key(key: str) -> str:
    prefix = str(key or "").split(":", 1)[0].lower()
    return {
        "host": "host",
        "service": "service",
        "endpoint": "endpoint",
        "ad": "identity",
        "identity": "identity",
        "domain": "domain",
        "feature": "feature",
        "finding": "finding",
        "share": "share",
        "evidence": "evidence",
        "workflow": "workflow",
        "candidate": "candidate",
        "role": "role",
        "entity": "entity",
    }.get(prefix, "node")


def _loads(raw: Any) -> Dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    try:
        val = json.loads(raw) if raw else {}
        return val if isinstance(val, dict) else {}
    except Exception:
        return {}


def _merge_metadata(old: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
    merged = dict(old or {})
    merged.update(new or {})
    return merged


def _apply_edge(existing: GraphEdge, spec: Dict[str, Any], now: datetime) -> bool:
    """Updates an existing row from spec. Returns True if modified."""
    changed = False
    md_new = spec.get("metadata") or {}
    md_old = _loads(existing.metadata_json)
    merged_md = _merge_metadata(md_old, md_new)
    if merged_md != md_old:
        existing.metadata_json = json.dumps(merged_md, default=str)
        changed = True
    conf = spec.get("confidence")
    if conf is not None:
        conf_f = max(0.0, min(1.0, float(conf)))
        if float(existing.confidence or 0.0) < conf_f:
            existing.confidence = conf_f
            changed = True
    if spec.get("evidence_id") and not existing.evidence_id:
        existing.evidence_id = str(spec.get("evidence_id"))
        changed = True
    if spec.get("source_tool") and not existing.source_tool:
        existing.source_tool = str(spec.get("source_tool"))[:96]
        changed = True
    if spec.get("campaign_id") and not existing.campaign_id:
        existing.campaign_id = str(spec.get("campaign_id"))[:64]
        changed = True
    if spec.get("src_type") and not existing.src_type:
        existing.src_type = str(spec.get("src_type"))[:32]
        changed = True
    if spec.get("dst_type") and not existing.dst_type:
        existing.dst_type = str(spec.get("dst_type"))[:32]
        changed = True
    # Collector (non-derived) edges must survive derived rebuilds.
    want_derived = bool(spec.get("derived", False))
    if not want_derived and existing.derived:
        existing.derived = False
        changed = True
    existing.last_seen = now
    existing.first_seen = existing.first_seen or now
    if changed:
        existing.last_seen = now
    return changed


def upsert_edge(
    project: str = "default",
    src_key: str = "",
    dst_key: str = "",
    relation: str = REL_RELATED_TO,
    *,
    src_type: str = "",
    dst_type: str = "",
    confidence: float = DEFAULT_CONFIDENCE,
    source_tool: str = "",
    evidence_id: str = "",
    metadata: Optional[Dict[str, Any]] = None,
    campaign_id: str = "",
    derived: bool = False,
    db=None,
) -> Optional[Dict[str, Any]]:
    """Creates or updates one edge. Returns the persisted dict."""
    result = upsert_edges(project, [{
        "src_key": src_key, "dst_key": dst_key, "relation": relation,
        "src_type": src_type, "dst_type": dst_type,
        "confidence": confidence, "source_tool": source_tool,
        "evidence_id": evidence_id, "metadata": metadata or {},
        "campaign_id": campaign_id, "derived": derived,
    }], db=db)
    return result[0] if result else None


def upsert_edges(project: str, specs: Iterable[Dict[str, Any]], db=None) -> List[Dict[str, Any]]:
    """Batch idempotent edge upsert. Returns persisted edge dicts for valid specs."""
    clean_proj = (project or "default").strip().lower() or "default"
    specs = [s for s in (specs or []) if s.get("src_key") and s.get("dst_key") and s.get("relation")]
    if not specs:
        return []
    close_db = db is None
    if db is None:
        db = SessionLocal()
    out: List[Dict[str, Any]] = []
    now = datetime.now()
    try:
        with _EDGE_LOCK:
            for spec in specs:
                src = str(spec.get("src_key") or "").strip()
                dst = str(spec.get("dst_key") or "").strip()
                rel = str(spec.get("relation") or REL_RELATED_TO).strip().upper()[:64]
                if not src or not dst or not rel:
                    continue
                if src == dst:
                    continue
                row = (
                    db.query(GraphEdge)
                    .filter(
                        GraphEdge.project == clean_proj,
                        GraphEdge.src_key == src,
                        GraphEdge.dst_key == dst,
                        GraphEdge.relation == rel,
                    )
                    .first()
                )
                clean_spec = dict(spec)
                clean_spec["relation"] = rel
                clean_spec["src_type"] = spec.get("src_type") or node_type_for_key(src)
                clean_spec["dst_type"] = spec.get("dst_type") or node_type_for_key(dst)
                if row is None:
                    row = GraphEdge(
                        project=clean_proj,
                        campaign_id=str(spec.get("campaign_id") or "")[:64],
                        src_type=clean_spec["src_type"][:32],
                        src_key=src[:512],
                        dst_type=clean_spec["dst_type"][:32],
                        dst_key=dst[:512],
                        relation=rel,
                        confidence=max(0.0, min(1.0, float(spec.get("confidence", DEFAULT_CONFIDENCE)))),
                        source_tool=str(spec.get("source_tool") or "")[:96],
                        evidence_id=str(spec.get("evidence_id") or "")[:64],
                        metadata_json=json.dumps(spec.get("metadata") or {}, default=str),
                        derived=bool(spec.get("derived", False)),
                        first_seen=now,
                        last_seen=now,
                    )
                    db.add(row)
                    try:
                        with db.begin_nested():
                            db.flush()
                    except Exception:
                        # Concurrent insert race — rollback and retry as update.
                        row = (
                            db.query(GraphEdge)
                            .filter(
                                GraphEdge.project == clean_proj,
                                GraphEdge.src_key == src,
                                GraphEdge.dst_key == dst,
                                GraphEdge.relation == rel,
                            )
                            .first()
                        )
                        if row is None:
                            continue
                        if _apply_edge(row, clean_spec, now):
                            db.flush()
                else:
                    if _apply_edge(row, clean_spec, now):
                        db.flush()
                out.append(row.to_dict())
            db.commit()
        return out
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


def list_edges(
    project: str = "default",
    *,
    relation: Optional[str] = None,
    src_key: Optional[str] = None,
    dst_key: Optional[str] = None,
    host: Optional[str] = None,
    min_confidence: float = 0.0,
    limit: int = 2000,
    db=None,
) -> List[Dict[str, Any]]:
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        q = db.query(GraphEdge).filter(GraphEdge.project == (project or "default").strip().lower())
        if relation:
            q = q.filter(GraphEdge.relation == str(relation).strip().upper())
        if src_key:
            q = q.filter(GraphEdge.src_key == src_key)
        if dst_key:
            q = q.filter(GraphEdge.dst_key == dst_key)
        if min_confidence:
            q = q.filter(GraphEdge.confidence >= float(min_confidence))
        rows = q.order_by(GraphEdge.id.asc()).limit(max(1, min(int(limit), 5000))).all()
        out = [r.to_dict() for r in rows]
        if host:
            h = str(host).strip().lower()
            out = [e for e in out if h in e["src_key"].lower() or h in e["dst_key"].lower()
                   or h in str((e.get("metadata") or {}).get("src_host", "")).lower()
                   or h in str((e.get("metadata") or {}).get("dst_host", "")).lower()]
        return out
    finally:
        if close_db:
            db.close()


def delete_derived_edges(project: str, db=None) -> int:
    """Removes projection edges so graph_builder can rebuild them cleanly."""
    clean_proj = (project or "default").strip().lower()
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        with _EDGE_LOCK:
            n = (
                db.query(GraphEdge)
                .filter(GraphEdge.project == clean_proj, GraphEdge.derived == True)  # noqa: E712
                .delete(synchronize_session=False)
            )
            db.commit()
            return int(n or 0)
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


def delete_edges_for_project(project: str, db=None) -> int:
    clean_proj = (project or "default").strip().lower()
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        with _EDGE_LOCK:
            n = db.query(GraphEdge).filter(GraphEdge.project == clean_proj).delete(synchronize_session=False)
            db.commit()
            return int(n or 0)
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


def delete_node_edges(project: str, node_keys: Iterable[str], db=None) -> int:
    keys = [k for k in (node_keys or []) if k]
    if not keys:
        return 0
    clean_proj = (project or "default").strip().lower()
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        with _EDGE_LOCK:
            from sqlalchemy import or_
            n = (
                db.query(GraphEdge)
                .filter(
                    GraphEdge.project == clean_proj,
                    or_(GraphEdge.src_key.in_(keys), GraphEdge.dst_key.in_(keys)),
                )
                .delete(synchronize_session=False)
            )
            db.commit()
            return int(n or 0)
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


def delete_edges_matching(project: str, prefixes: Iterable[str], relations: Optional[Iterable[str]] = None, db=None) -> int:
    """Deletes edges whose src or dst starts with one of the prefixes."""
    clean_proj = (project or "default").strip().lower()
    pref = [p for p in (prefixes or []) if p]
    if not pref:
        return 0
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        from sqlalchemy import or_
        with _EDGE_LOCK:
            q = db.query(GraphEdge).filter(GraphEdge.project == clean_proj)
            if relations:
                q = q.filter(GraphEdge.relation.in_([str(r).upper() for r in relations]))
            rows = q.all()
            deleted = 0
            for row in rows:
                if any(row.src_key.startswith(p) or row.dst_key.startswith(p) for p in pref):
                    db.delete(row)
                    deleted += 1
            if deleted:
                db.commit()
            return deleted
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()
