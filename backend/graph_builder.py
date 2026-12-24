"""
Proxsynth Graph Builder — unified multi-target topology projection.

Projects every domain's data into one typed node/edge graph:
  * TargetAsset / TargetService / TargetEndpoint  -> host / service / endpoint hierarchy
  * ProtocolExchange (src -> dst)                 -> CONNECTS_TO edges
  * OTFlow (src -> dst)                           -> TALKS_TO edges
  * ADObject / ADEdge / ADDomainInfo trusts       -> identity / host / domain relationships
  * FeatureNode / FeatureEdge                     -> feature graph + host HAS_FEATURE links
  * Finding (web log + evidence-only domain)      -> host HAS_FINDING links
  * Collector GraphEdge rows (SMB, neighbors, trace, web links, AD sessions) persist.

Derived projection edges carry ``derived=True`` and are rebuilt on each call;
collector edges persist across rebuilds.
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple
from xml.sax.saxutils import escape as _xml_escape

from backend.database import (
    ADDomainInfo,
    ADEdge,
    ADObject,
    EvidenceRecord,
    FeatureEdge,
    FeatureNode,
    Finding,
    GraphEdge,
    HttpLog,
    OTFlow,
    ProtocolExchange,
    SessionLocal,
    TargetAsset,
    TargetEndpoint,
    WorkflowRecord,
)
from backend import graph_store


def _clean_project(project: Optional[str]) -> str:
    return (project or "default").strip().lower() or "default"


def _is_all(project: Optional[str]) -> bool:
    return str(project or "").strip().lower() in ("all", "*", "any", "global")


def _loads(raw: Any, fallback: Any = None) -> Any:
    if isinstance(raw, (dict, list)):
        return raw
    try:
        val = json.loads(raw) if raw else fallback
        return val if val is not None else fallback
    except Exception:
        return fallback


def _short_host(host: str) -> str:
    return (host or "").split(".")[0].strip().lower()


def _ensure_node(
    nodes: Dict[str, Dict[str, Any]],
    key: str,
    node_type: Optional[str] = None,
    label: Optional[str] = None,
    parent: Optional[str] = None,
    **attrs: Any,
) -> str:
    if not key:
        return ""
    ntype = node_type or graph_store.node_type_for_key(key)
    if key not in nodes:
        display = label
        if not display:
            raw = key.split(":", 1)[1] if ":" in key else key
            display = raw
        nodes[key] = {
            "id": key,
            "type": ntype,
            "label": str(display)[:240],
            "parent": parent or "",
            "attrs": {},
        }
    else:
        if node_type and nodes[key].get("type") in ("", "node"):
            nodes[key]["type"] = node_type
        if label and (not nodes[key].get("label") or nodes[key]["label"] == key):
            nodes[key]["label"] = str(label)[:240]
        if parent and not nodes[key].get("parent"):
            nodes[key]["parent"] = parent
    attrs = {k: v for k, v in attrs.items() if v is not None}
    if attrs:
        nodes[key]["attrs"].update(attrs)
    return key


def _infer_node(nodes: Dict[str, Dict[str, Any]], key: str, type_hint: str = "") -> None:
    if not key or key in nodes:
        return
    prefix = key.split(":", 1)[0].lower()
    raw = key.split(":", 1)[1] if ":" in key else key
    if prefix == "host":
        _ensure_node(nodes, key, "host", raw, ip=raw)
    elif prefix == "service":
        parts = raw.rsplit(":", 1)
        host = parts[0] if len(parts) > 1 else ""
        port_bit = parts[1] if len(parts) > 1 else raw
        _ensure_node(nodes, key, "service", f"{host} -> {port_bit}", parent=graph_store.host_key(host),
                     port=port_bit)
    elif prefix == "endpoint":
        _ensure_node(nodes, key, "endpoint", f"endpoint #{raw}")
    elif prefix == "ad":
        _ensure_node(nodes, key, "identity", raw)
    elif prefix == "identity":
        _ensure_node(nodes, key, "identity", raw)
    elif prefix == "domain":
        _ensure_node(nodes, key, "domain", raw)
    elif prefix == "feature":
        _ensure_node(nodes, key, "feature", raw)
    elif prefix == "finding":
        _ensure_node(nodes, key, "finding", f"finding #{raw}")
    elif prefix == "workflow":
        _ensure_node(nodes, key, "workflow", raw)
    elif prefix == "candidate":
        _ensure_node(nodes, key, "candidate", raw)
    elif prefix == "role":
        _ensure_node(nodes, key, "role", raw)
    elif prefix == "entity":
        _ensure_node(nodes, key, "entity", raw)
    elif prefix == "share":
        host, _, name = raw.partition(":")
        _ensure_node(nodes, key, "share", name or raw, parent=graph_store.host_key(host),
                     host=host, share=name)
    else:
        _ensure_node(nodes, key, type_hint or "", raw)


def project_findings(db, project: str) -> List[Finding]:
    """Returns findings for a project across web logs AND evidence-only domain records."""
    if _is_all(project):
        return db.query(Finding).order_by(Finding.id.desc()).limit(500).all()
    ev_ids = [
        r[0] for r in db.query(EvidenceRecord.evidence_id).filter(EvidenceRecord.project == project).all()
    ]
    log_ids = [r[0] for r in db.query(HttpLog.id).filter(HttpLog.project == project).all()]
    if not ev_ids and not log_ids:
        # Findings without log/evidence can still carry an explicit project column.
        return (
            db.query(Finding)
            .filter(Finding.project == project)
            .order_by(Finding.id.desc())
            .limit(500)
            .all()
        )
    from sqlalchemy import or_
    conds = []
    if ev_ids:
        conds.append(Finding.evidence_id.in_(ev_ids))
    if log_ids:
        conds.append(Finding.log_id.in_(log_ids))
    if conds:
        conds.append(Finding.project == project)
    return (
        db.query(Finding)
        .filter(or_(*conds))
        .order_by(Finding.id.desc())
        .limit(500)
        .all()
    )


def _finding_host(finding: Finding, ev_by_id: Dict[str, Any]) -> str:
    log = getattr(finding, "log", None)
    if log is not None and getattr(log, "host", ""):
        return graph_store.normalize_host(log.host)
    ev = ev_by_id.get(str(getattr(finding, "evidence_id", "") or ""))
    if ev is not None and getattr(ev, "target_ref", ""):
        ref = str(ev.target_ref)
        # target_ref may be "10.0.0.5:443" or "host (desc)" — keep first token.
        host = graph_store.normalize_host(ref)
        if host:
            return host
    return ""


def _feature_node_key(raw: Any) -> str:
    val = str(raw or "").strip()
    if not val:
        return ""
    if val.lower().startswith("feature:"):
        val = val.split(":", 1)[1].strip()
    return graph_store.feature_key(val) if val else ""


def _obs_feature_keys(obs: Dict[str, Any]) -> List[str]:
    """Extracts ordered feature keys from a workflow observation (steps/feature_keys)."""
    def _collect(seq: Any) -> List[str]:
        keys: List[str] = []
        if not isinstance(seq, (list, tuple)):
            return keys
        for item in seq:
            if isinstance(item, dict):
                fk = item.get("feature_key")
                if fk:
                    k = str(fk).strip()
                    if k:
                        keys.append(k)
                nested = item.get("steps")
                if isinstance(nested, (list, tuple)):
                    keys.extend(_collect(nested))
            elif isinstance(item, str) and item.strip():
                keys.append(item.strip())
        return keys

    keys = _collect(obs.get("steps"))
    if not keys:
        raw_fk = obs.get("feature_keys")
        if isinstance(raw_fk, (list, tuple)):
            keys = [str(k).strip() for k in raw_fk if str(k or "").strip()]
    if not keys:
        details = obs.get("details")
        if isinstance(details, dict):
            keys = _collect(details.get("steps"))
            if not keys:
                d_fk = details.get("feature_keys")
                if isinstance(d_fk, (list, tuple)):
                    keys = [str(k).strip() for k in d_fk if str(k or "").strip()]
    return keys


def _build_single_project(db, project: str) -> Dict[str, Any]:
    proj = _clean_project(project)
    # Remove previous derived projection edges; collector edges persist.
    graph_store.delete_derived_edges(proj, db=db)
    db.expire_all()

    nodes: Dict[str, Dict[str, Any]] = {}
    derived: List[Dict[str, Any]] = []

    def add_edge(src: str, dst: str, relation: str, *, confidence: float = 0.8,
                 source_tool: str = "graph_builder", evidence_id: str = "",
                 metadata: Optional[Dict[str, Any]] = None, campaign_id: str = "") -> None:
        if not src or not dst or src == dst:
            return
        derived.append({
            "src_key": src, "dst_key": dst, "relation": relation,
            "confidence": confidence, "source_tool": source_tool,
            "evidence_id": evidence_id or "", "metadata": metadata or {},
            "campaign_id": campaign_id or "", "derived": True,
        })

    # ---- 1. Assets, services, endpoints --------------------------------
    assets = db.query(TargetAsset).filter(TargetAsset.project == proj).all()
    asset_by_host: Dict[str, TargetAsset] = {}
    asset_by_ip: Dict[str, TargetAsset] = {}
    short_host_map: Dict[str, TargetAsset] = {}
    for a in assets:
        host_l = (a.host or "").lower()
        hkey = graph_store.host_key(host_l)
        if not hkey:
            continue
        asset_by_host[host_l] = a
        if a.ip:
            asset_by_ip[(a.ip or "").strip().lower()] = a
        if host_l:
            short_host_map[host_l] = a
            short_host_map.setdefault(_short_host(host_l), a)
        _ensure_node(
            nodes, hkey, "host", host_l, parent="",
            asset_id=a.id, ip=a.ip or "", os_info=a.os_info or "",
            platform=a.platform or "WEB", asset_type=a.asset_type or "",
            tags=[t.strip() for t in (a.tags or "").split(",") if t.strip()],
            notes=a.notes or "",
        )
        if a.ip and a.ip.strip().lower() != host_l:
            ip_key = graph_store.host_key(a.ip)
            _ensure_node(nodes, ip_key, "host", a.ip.strip().lower(), ip=a.ip.strip().lower(), alias=True)
            add_edge(
                ip_key, hkey, graph_store.REL_ALIAS_OF,
                confidence=0.95, source_tool="asset_inventory",
                metadata={"source": "asset_ip", "ip": a.ip.strip().lower()},
            )
        for s in (a.services or []):
            skey = graph_store.service_key(host_l, s.port, s.protocol)
            if not skey:
                continue
            _ensure_node(
                nodes, skey, "service",
                f"{s.port}/{s.protocol or 'tcp'} {s.service_name or 'service'}",
                parent=hkey,
                port=s.port, protocol=s.protocol or "tcp", service_name=s.service_name or "unknown",
                product=s.product or "", version=s.version or "", tls=bool(s.tls),
                state=s.state or "open", transport=s.transport or "tcp", banner=s.banner or "",
            )
            add_edge(
                hkey, skey, graph_store.REL_HAS_SERVICE,
                confidence=0.98, source_tool="asset_inventory",
                metadata={
                    "port": s.port, "protocol": s.protocol or "tcp",
                    "service_name": s.service_name or "unknown",
                    "product": s.product or "", "version": s.version or "",
                    "tls": bool(s.tls), "state": s.state or "open",
                    "banner": (s.banner or "")[:300],
                },
            )
        for e in (a.endpoints or []):
            ekey = graph_store.endpoint_key(e.id)
            if not ekey:
                continue
            _ensure_node(
                nodes, ekey, "endpoint",
                f"{e.method or 'GET'} {e.path or '/'}",
                parent=hkey,
                method=e.method or "GET", path=e.path or "/", url=e.url or "",
                auth_required=bool(e.auth_required), tested_status=e.tested_status or "UNTESTED",
            )
            add_edge(
                hkey, ekey, graph_store.REL_HAS_ENDPOINT,
                confidence=0.95, source_tool="asset_inventory",
                metadata={
                    "method": e.method or "GET", "path": e.path or "/",
                    "url": e.url or "", "auth_required": bool(e.auth_required),
                    "tested_status": e.tested_status or "UNTESTED",
                },
            )

    # ---- 2. Protocol exchanges (non-HTTP raw protocol src -> dst) -------
    for ex in db.query(ProtocolExchange).filter(ProtocolExchange.project == proj).order_by(ProtocolExchange.id.asc()).limit(2000).all():
        src_h = graph_store.normalize_host(ex.src)
        dst_h = graph_store.normalize_host(ex.dst)
        if not src_h or not dst_h or src_h == dst_h:
            continue
        skey = _ensure_node(nodes, graph_store.host_key(src_h), "host", src_h)
        dkey = _ensure_node(nodes, graph_store.host_key(dst_h), "host", dst_h)
        add_edge(
            skey, dkey, graph_store.REL_CONNECTS_TO,
            confidence=0.85,
            source_tool=(ex.tool or "protocol_exchange")[:96],
            evidence_id=ex.evidence_id or "",
            campaign_id=ex.campaign_id or "",
            metadata={
                "protocol": ex.protocol or "", "transport": ex.transport or "tcp",
                "src_port": ex.src_port, "dst_port": ex.dst_port,
                "status": ex.status or "", "exchange_id": ex.exchange_id,
                "kind": "protocol_exchange",
            },
        )

    # ---- 3. OT flows ----------------------------------------------------
    for fl in db.query(OTFlow).filter(OTFlow.project == proj).order_by(OTFlow.id.asc()).limit(2000).all():
        src_h = graph_store.normalize_host(fl.src)
        dst_h = graph_store.normalize_host(fl.dst)
        if not src_h or not dst_h or src_h == dst_h:
            continue
        skey = _ensure_node(nodes, graph_store.host_key(src_h), "host", src_h)
        dkey = _ensure_node(nodes, graph_store.host_key(dst_h), "host", dst_h)
        add_edge(
            skey, dkey, graph_store.REL_TALKS_TO,
            confidence=0.8, source_tool="ot_flow",
            metadata={
                "protocol": fl.protocol or "",
                "function_codes": _loads(fl.function_codes, []),
                "packet_count": fl.packet_count or 0,
                "anomaly": fl.anomaly or "",
                "pcap_ref": fl.pcap_ref or "",
                "kind": "ot_flow",
            },
        )

    # ---- 3b. Web traffic link / redirect edges --------------------------
    def _hget(headers_text: Any, name: str) -> str:
        try:
            hdr = json.loads(headers_text) if isinstance(headers_text, str) and headers_text else (headers_text or {})
        except Exception:
            hdr = {}
        if isinstance(hdr, dict):
            for k, v in hdr.items():
                if str(k).lower() == name.lower() and v:
                    return str(v)
        return ""

    for log in (
        db.query(HttpLog)
        .filter(HttpLog.project == proj)
        .order_by(HttpLog.id.desc())
        .limit(2000)
        .all()
    ):
        target_host = graph_store.normalize_host(log.host or log.url)
        if not target_host:
            continue
        target_key = graph_store.host_key(target_host)
        for hdr_name in ("referer", "origin"):
            ref = _hget(log.request_headers, hdr_name)
            if not ref or "://" not in ref:
                continue
            ref_host = graph_store.normalize_host(ref)
            if not ref_host or ref_host == target_host:
                continue
            ref_key = _ensure_node(nodes, graph_store.host_key(ref_host), "host", ref_host)
            _ensure_node(nodes, target_key, "host", target_host)
            add_edge(
                ref_key, target_key, graph_store.REL_LINKS_TO,
                confidence=0.7, source_tool="http_traffic",
                metadata={"header": hdr_name, "log_id": log.id, "path": log.path or ""},
            )
        if int(log.status_code or 0) in (301, 302, 303, 307, 308):
            loc = _hget(log.response_headers, "location")
            loc_host = graph_store.normalize_host(loc) if (loc and "://" in loc) else ""
            if loc_host and loc_host != target_host:
                loc_key = _ensure_node(nodes, graph_store.host_key(loc_host), "host", loc_host)
                _ensure_node(nodes, target_key, "host", target_host)
                add_edge(
                    target_key, loc_key, graph_store.REL_REDIRECTS_TO,
                    confidence=0.8, source_tool="http_traffic",
                    metadata={"status_code": log.status_code, "location": loc[:300], "log_id": log.id},
                )

    # ---- 4. Active Directory graph --------------------------------------
    ad_objs = db.query(ADObject).filter(ADObject.project == proj).all()
    ad_alias: Dict[str, ADObject] = {}
    for o in ad_objs:
        for val in (o.name, o.samaccountname, o.sid):
            if val:
                ad_alias.setdefault(str(val).strip().lower(), o)
        for val in (o.name, o.samaccountname):
            if val and "@" in str(val):
                ad_alias.setdefault(str(val).split("@", 1)[0].strip().lower(), o)
                ad_alias.setdefault(str(val).split("@", 1)[1].strip().lower() + "\\" + str(val).split("@", 1)[0].strip().lower(), o)

    def _ad_node(name: str) -> Tuple[str, Dict[str, Any]]:
        raw = str(name or "").strip()
        low = raw.lower()
        obj = ad_alias.get(low)
        meta = {"ad_name": raw}
        if obj is not None:
            meta.update({
                "ad_object_type": obj.object_type or "",
                "sam": obj.samaccountname or "",
                "sid": obj.sid or "",
                "flags": _loads(obj.flags_json, {}),
            })
            is_computer = "comput" in str(obj.object_type or "").lower()
            if is_computer:
                for cand in (obj.name, obj.samaccountname, low):
                    c = str(cand or "").strip().lower()
                    if not c:
                        continue
                    asset = asset_by_host.get(c) or short_host_map.get(c) or asset_by_ip.get(c)
                    if asset is not None:
                        hkey = graph_store.host_key(asset.host)
                        _ensure_node(nodes, hkey, "host", asset.host)
                        return hkey, meta
                    # Also match with domain suffix stripped (DC01@corp.lab -> dc01)
                    base = c.split("@", 1)[0].split(".", 1)[0]
                    asset = short_host_map.get(base)
                    if asset is not None:
                        hkey = graph_store.host_key(asset.host)
                        _ensure_node(nodes, hkey, "host", asset.host)
                        return hkey, meta
        key = graph_store.ad_key(raw)
        node_type = "identity"
        _ensure_node(nodes, key, node_type, raw, **{k: v for k, v in meta.items() if k != "ad_name"})
        return key, meta

    for edge in db.query(ADEdge).filter(ADEdge.project == proj).order_by(ADEdge.id.asc()).limit(3000).all():
        skey, smeta = _ad_node(edge.src)
        dkey, dmeta = _ad_node(edge.dst)
        if not skey or not dkey or skey == dkey:
            continue
        rel = str(edge.relation or "RELATED_TO").strip().upper().replace(" ", "_")[:64]
        try:
            md = json.loads(edge.metadata_json) if edge.metadata_json else {}
            if not isinstance(md, dict):
                md = {}
        except Exception:
            md = {}
        md = dict(md)
        md["kind"] = "ad_edge"
        md["src_object"] = edge.src
        md["dst_object"] = edge.dst
        add_edge(
            skey, dkey, rel, confidence=0.85, source_tool="ad_graph",
            campaign_id=edge.campaign_id or "",
            metadata=md,
        )

    for info in db.query(ADDomainInfo).filter(ADDomainInfo.project == proj).all():
        trusts = _loads(info.trusts_json, [])
        if isinstance(trusts, dict):
            trusts = [trusts]
        if isinstance(trusts, str):
            trusts = [trusts]
        if not isinstance(trusts, list):
            continue
        dom = str(info.domain or "").strip().lower()
        if not dom:
            continue
        dnode = graph_store.domain_key(dom)
        _ensure_node(nodes, dnode, "domain", dom)
        for t in trusts:
            target = ""
            if isinstance(t, dict):
                for k in ("TargetDomainName", "target_domain", "target", "domain", "name", "trusted_domain"):
                    if t.get(k):
                        target = str(t.get(k))
                        break
            elif isinstance(t, str):
                target = t
            tgt = graph_store.normalize_host(str(target).split()[0]) if target else ""
            if not tgt or tgt == dom:
                continue
            tnode = graph_store.domain_key(tgt)
            _ensure_node(nodes, tnode, "domain", tgt)
            add_edge(
                dnode, tnode, graph_store.REL_TRUSTS,
                confidence=0.85, source_tool="ad_graph",
                metadata={"kind": "ad_trust", "raw": t if isinstance(t, (str, dict)) else str(t)},
            )

    # ---- 5. Application feature graph -----------------------------------
    feature_nodes = db.query(FeatureNode).filter(FeatureNode.project == proj).all()
    known_features: Dict[str, FeatureNode] = {}
    for fn in feature_nodes:
        fkey = graph_store.feature_key(fn.feature_key)
        if not fkey:
            continue
        known_features[fn.feature_key] = fn
        _ensure_node(
            nodes, fkey, "feature", fn.name or fn.feature_key, parent="",
            kind=fn.kind or "ENDPOINT", method=fn.method or "GET",
            route=fn.route or "", host=fn.host or "", confidence=fn.confidence or "MEDIUM",
        )
        fhost = graph_store.normalize_host(fn.host)
        if fhost:
            asset = asset_by_host.get(fhost) or asset_by_ip.get(fhost) or short_host_map.get(fhost)
            hkey = graph_store.host_key(asset.host if asset is not None else fhost)
            if asset is not None:
                _ensure_node(nodes, hkey, "host", asset.host)
            add_edge(
                hkey, fkey, graph_store.REL_HAS_FEATURE,
                confidence=0.8, source_tool="feature_graph",
                metadata={"route": fn.route or "", "kind": fn.kind or "ENDPOINT"},
            )
    for fe in db.query(FeatureEdge).filter(FeatureEdge.project == proj).limit(3000).all():
        skeysrc = graph_store.feature_key(fe.src_key)
        dkey = graph_store.feature_key(fe.dst_key)
        if not skeysrc or not dkey:
            continue
        if skeysrc not in nodes:
            _ensure_node(nodes, skeysrc, "feature", fe.src_key)
        if dkey not in nodes:
            _ensure_node(nodes, dkey, "feature", fe.dst_key)
        rel = str(fe.relation or "RELATED_TO").strip().upper()[:64]
        add_edge(
            skeysrc, dkey, rel, confidence=0.75, source_tool="feature_graph",
            metadata={"evidence": (fe.evidence or "")[:300], "weight": fe.weight or 1},
        )

    # ---- 6. Findings (web + evidence-only domain) -----------------------
    ev_rows = db.query(EvidenceRecord).filter(EvidenceRecord.project == proj).all()
    ev_by_id = {e.evidence_id: e for e in ev_rows}
    findings = project_findings(db, proj)
    for f in findings:
        fkey = graph_store.finding_key(f.id)
        if not fkey:
            continue
        sev = (f.severity or "MEDIUM").upper()
        _ensure_node(
            nodes, fkey, "finding",
            f"[{sev}] {f.title or 'Finding'}",
            severity=sev, category=f.category or "", platform=f.platform or "WEB",
            verification_status=f.verification_status or "UNVERIFIED",
            oracle_name=f.oracle_name or "NONE", evidence_id=f.evidence_id or "",
            control_ref=getattr(f, "control_ref", "") or "",
            mitre_attack_id=getattr(f, "mitre_attack_id", "") or "",
        )
        host = _finding_host(f, ev_by_id)
        if not host:
            continue
        asset = asset_by_host.get(host) or asset_by_ip.get(host) or short_host_map.get(host) or short_host_map.get(_short_host(host))
        if asset is not None:
            hkey = graph_store.host_key(asset.host)
        else:
            hkey = graph_store.host_key(host)
            _ensure_node(nodes, hkey, "host", host)
        add_edge(
            hkey, fkey, graph_store.REL_HAS_FINDING,
            confidence=0.9, source_tool="finding_store",
            evidence_id=f.evidence_id or "",
            metadata={
                "severity": sev, "category": f.category or "",
                "title": f.title or "", "platform": f.platform or "WEB",
                "verification_status": f.verification_status or "UNVERIFIED",
            },
        )

    # ---- 6b. Persisted business workflows (WorkflowRecord) --------------
    try:
        from backend.workflow_inferer import ensure_workflows
        ensure_workflows(proj, db=db)
    except Exception:
        pass
    try:
        workflow_records = (
            db.query(WorkflowRecord)
            .filter(WorkflowRecord.project == proj)
            .order_by(WorkflowRecord.score.desc(), WorkflowRecord.workflow_id.asc())
            .all()
        )
    except Exception:
        workflow_records = []
    _state_changing_methods = ("POST", "PUT", "PATCH", "DELETE")
    for rec in workflow_records:
        wf = rec.to_dict()
        wf_id = str(wf.get("workflow_id") or "").strip()
        if not wf_id:
            continue
        wkey = graph_store.workflow_key(wf_id)
        steps = [s for s in (wf.get("steps") or []) if isinstance(s, dict)]
        candidates = [c for c in (wf.get("candidates") or []) if isinstance(c, dict)]
        observations = [o for o in (wf.get("observations") or []) if isinstance(o, dict)]
        root_path = wf.get("root_path") or ""
        _ensure_node(
            nodes, wkey, "workflow", f"Workflow: {root_path or wf_id}",
            workflow_id=wf_id,
            host=wf.get("host") or "",
            root_path=root_path,
            confidence=wf.get("confidence") or "MEDIUM",
            score=int(wf.get("score") or 0),
            source=wf.get("source") or "TRAFFIC",
            state_fields=wf.get("state_fields") or [],
            numeric_fields=wf.get("numeric_fields") or [],
            owner_fields=wf.get("owner_fields") or [],
            roles=wf.get("roles") or [],
            entities=wf.get("entities") or [],
            invariants=wf.get("invariants") or [],
            step_count=len(steps),
            candidate_count=len(candidates),
            observations_count=len(observations),
        )

        # Steps -> features (CONTAINS) and consecutive transitions.
        step_node_keys: List[str] = []
        for idx, step in enumerate(steps):
            raw_fk = str(step.get("feature_key") or "").strip()
            if not raw_fk:
                try:
                    from backend.feature_graph_builder import normalize_route, feature_key_for
                    method = str(step.get("method") or "GET").upper()
                    raw_fk = feature_key_for(method, normalize_route(step.get("path") or "/"))
                except Exception:
                    raw_fk = ""
            fnode = _feature_node_key(raw_fk)
            step_node_keys.append(fnode)
            if not fnode:
                continue
            method = str(step.get("method") or "GET").upper()
            path = step.get("path") or ""
            step_actor = step.get("actor") or ""
            label = step.get("name") or step.get("step_name") or f"{method} {path}"
            _ensure_node(
                nodes, fnode, "feature", label,
                method=method, path=path, actor=step_actor,
            )
            add_edge(
                wkey, fnode, graph_store.REL_CONTAINS,
                confidence=0.9, source_tool="workflow_inferer",
                metadata={
                    "workflow_id": wf_id, "step_index": idx,
                    "name": label, "method": method, "path": path,
                    "actor": step_actor, "status_code": step.get("status_code"),
                    "state_fields": step.get("state_fields") or [],
                    "numeric_fields": step.get("numeric_fields") or [],
                    "owner_fields": step.get("owner_fields") or [],
                },
            )
        for i in range(len(steps) - 1):
            src = step_node_keys[i] if i < len(step_node_keys) else ""
            dst = step_node_keys[i + 1] if i + 1 < len(step_node_keys) else ""
            if not src or not dst or src == dst:
                continue
            s_from, s_to = steps[i], steps[i + 1]
            m_from = str(s_from.get("method") or "GET").upper()
            m_to = str(s_to.get("method") or "GET").upper()
            actors: List[str] = []
            for a in (s_from.get("actor"), s_to.get("actor")):
                if a and a not in actors:
                    actors.append(a)
            add_edge(
                src, dst, graph_store.REL_TRANSITIONS_TO,
                confidence=0.75, source_tool="workflow_inferer",
                metadata={
                    "workflow_id": wf_id, "from_index": i, "to_index": i + 1,
                    "actors": actors,
                    "state_changing": m_from in _state_changing_methods or m_to in _state_changing_methods,
                    "method_from": m_from, "method_to": m_to,
                },
            )

        # Roles (REQUIRES_ROLE) and entities (OPERATES_ON).
        step_actors = {str(s.get("actor")) for s in steps if s.get("actor")}
        for role in (wf.get("roles") or []):
            rkey = graph_store.role_key(role)
            if not rkey:
                continue
            role_name = str(role)
            _ensure_node(nodes, rkey, "role", role_name)
            add_edge(
                wkey, rkey, graph_store.REL_REQUIRES_ROLE,
                confidence=0.7, source_tool="workflow_inferer",
                metadata={"workflow_id": wf_id, "observed_actor": role_name in step_actors},
            )
        for entity in (wf.get("entities") or []):
            ekey = graph_store.entity_key(entity)
            if not ekey:
                continue
            _ensure_node(nodes, ekey, "entity", str(entity))
            add_edge(
                wkey, ekey, graph_store.REL_OPERATES_ON,
                confidence=0.7, source_tool="workflow_inferer",
                metadata={"workflow_id": wf_id},
            )

        # Candidates (HAS_CANDIDATE -> feature TARGETS).
        last_step_fk = steps[-1].get("feature_key") if steps else ""
        for cand in candidates:
            mutation = cand.get("mutation") or ""
            cid = str(cand.get("candidate_id") or f"{wf_id}:{mutation}")
            ckey = graph_store.candidate_key(cid)
            if not ckey:
                continue
            status_val = cand.get("status") or "PENDING"
            title_val = cand.get("title") or mutation
            cand_attrs = {
                "candidate_id": cid,
                "workflow_id": cand.get("workflow_id") or wf_id,
                "mutation": mutation,
                "title": cand.get("title") or "",
                "reason": cand.get("reason") or "",
                "severity": cand.get("severity") or "",
                "priority": int(cand.get("priority") or 0),
                "status": status_val,
                "verdict": cand.get("verdict"),
                "bypass": cand.get("bypass"),
                "invariant": cand.get("invariant") or "",
                "target_url": cand.get("target_url") or "",
                "feature_key": cand.get("feature_key") or "",
                "evidence_id": cand.get("evidence_id"),
                "finding_id": cand.get("finding_id"),
                "last_tested_at": cand.get("last_tested_at"),
                "attempts": int(cand.get("attempts") or 0),
            }
            _ensure_node(nodes, ckey, "candidate", f"{title_val} [{status_val}]", **cand_attrs)
            if ckey in nodes:
                nodes[ckey]["attrs"].update(cand_attrs)
            add_edge(
                wkey, ckey, graph_store.REL_HAS_CANDIDATE,
                confidence=0.9, source_tool="workflow_inferer",
                metadata={
                    "mutation": mutation,
                    "severity": cand.get("severity") or "",
                    "priority": int(cand.get("priority") or 0),
                    "status": status_val,
                    "verdict": cand.get("verdict"),
                    "invariant": cand.get("invariant") or "",
                    "reason": cand.get("reason") or "",
                    "evidence_id": cand.get("evidence_id"),
                    "finding_id": cand.get("finding_id"),
                },
            )
            cand_fk = str(cand.get("feature_key") or last_step_fk or "").strip()
            target_fnode = _feature_node_key(cand_fk)
            if target_fnode and (target_fnode in nodes or cand_fk in known_features):
                add_edge(
                    ckey, target_fnode, graph_store.REL_TARGETS,
                    confidence=0.8, source_tool="workflow_inferer",
                    metadata={"workflow_id": wf_id, "mutation": mutation},
                )

        # Observations -> CONFIRMED_BY finding edges + OBSERVED_TRANSITION edges.
        for obs in observations:
            mutation = obs.get("mutation") or ""
            verdict = obs.get("verdict")
            bypass = obs.get("bypass")
            ev_id = obs.get("evidence_id") or ""
            tested_at = obs.get("tested_at")
            if obs.get("finding_id") is not None and str(obs.get("finding_id")).strip():
                try:
                    fnode_id = graph_store.finding_key(obs.get("finding_id"))
                except Exception:
                    fnode_id = ""
                if fnode_id:
                    if fnode_id not in nodes:
                        _ensure_node(nodes, fnode_id, "finding", f"finding #{obs.get('finding_id')}")
                    if mutation:
                        obs_ckey = graph_store.candidate_key(f"{wf_id}:{mutation}")
                        if obs_ckey:
                            add_edge(
                                obs_ckey, fnode_id, graph_store.REL_CONFIRMED_BY,
                                confidence=0.95, source_tool="workflow_executor",
                                evidence_id=ev_id,
                                metadata={
                                    "workflow_id": wf_id, "mutation": mutation,
                                    "verdict": verdict, "bypass": bypass,
                                    "tested_at": tested_at,
                                },
                            )
            obs_keys = _obs_feature_keys(obs)
            for j in range(len(obs_keys) - 1):
                k_a = _feature_node_key(obs_keys[j])
                k_b = _feature_node_key(obs_keys[j + 1])
                if not k_a or not k_b or k_a == k_b:
                    continue
                add_edge(
                    k_a, k_b, graph_store.REL_OBSERVED_TRANSITION,
                    confidence=0.8, source_tool="workflow_executor",
                    evidence_id=ev_id,
                    metadata={
                        "workflow_id": wf_id, "mutation": mutation,
                        "verdict": verdict, "bypass": bypass,
                        "tested_at": tested_at,
                    },
                )

    # ---- 7. Persist derived edges and read all edges (incl. collectors) --
    if derived:
        graph_store.upsert_edges(proj, derived, db=db)
    all_edges = graph_store.list_edges(proj, limit=5000, db=db)

    # Build adjacency + node degree for the final graph.
    adjacency: Dict[str, Set[str]] = {}
    degree: Dict[str, int] = {}
    for e in all_edges:
        src_k, dst_k = e["src_key"], e["dst_key"]
        if src_k not in nodes:
            _infer_node(nodes, src_k, e.get("src_type") or "")
        if dst_k not in nodes:
            _infer_node(nodes, dst_k, e.get("dst_type") or "")
        adjacency.setdefault(src_k, set()).add(dst_k)
        adjacency.setdefault(dst_k, set()).add(src_k)
        degree[src_k] = degree.get(src_k, 0) + 1
        degree[dst_k] = degree.get(dst_k, 0) + 1

    node_list: List[Dict[str, Any]] = []
    by_type: Dict[str, int] = {}
    for key, n in nodes.items():
        n["degree"] = degree.get(key, 0)
        by_type[n["type"]] = by_type.get(n["type"], 0) + 1
        node_list.append(n)
    node_list.sort(key=lambda x: (-int(x.get("degree", 0)), x["id"]))

    edge_list: List[Dict[str, Any]] = []
    by_relation: Dict[str, int] = {}
    for e in all_edges:
        by_relation[e["relation"]] = by_relation.get(e["relation"], 0) + 1
        edge_list.append({
            "id": e["id"],
            "source": e["src_key"],
            "target": e["dst_key"],
            "from": e["src_key"],
            "to": e["dst_key"],
            "src_key": e["src_key"],
            "dst_key": e["dst_key"],
            "relation": e["relation"],
            "confidence": e["confidence"],
            "source_tool": e["source_tool"],
            "evidence_id": e["evidence_id"],
            "metadata": e.get("metadata") or {},
            "campaign_id": e.get("campaign_id") or "",
            "derived": bool(e.get("derived")),
        })

    return {
        "status": "success",
        "project": proj,
        "node_count": len(node_list),
        "edge_count": len(edge_list),
        "nodes": node_list,
        "edges": edge_list,
        "summary": {
            "total_nodes": len(node_list),
            "total_edges": len(edge_list),
            "by_type": by_type,
            "by_relation": by_relation,
            "host_count": by_type.get("host", 0),
            "service_count": by_type.get("service", 0),
            "generated_at": datetime.now().isoformat(),
        },
    }


def build_graph(project: str = "default", db=None) -> Dict[str, Any]:
    """Builds (or rebuilds) the unified topology graph for a project (or all)."""
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        raw_proj = (project or "default").strip().lower()
        if _is_all(raw_proj):
            projects: Set[str] = set()
            for model in (TargetAsset, GraphEdge, FeatureNode, OTFlow, ProtocolExchange, ADObject, WorkflowRecord):
                try:
                    rows = db.query(model.project).distinct().all()
                    projects.update(str(r[0] or "default").strip().lower() for r in rows if r and r[0])
                except Exception:
                    continue
            merged_nodes: Dict[str, Dict[str, Any]] = {}
            merged_edges: List[Dict[str, Any]] = []
            seen_edges: Set[Tuple[str, str, str]] = set()
            by_type: Dict[str, int] = {}
            by_relation: Dict[str, int] = {}
            for p in sorted(projects or {"default"}):
                g = _build_single_project(db, p)
                for n in g["nodes"]:
                    if n["id"] not in merged_nodes:
                        merged_nodes[n["id"]] = n
                        by_type[n["type"]] = by_type.get(n["type"], 0) + 1
                for e in g["edges"]:
                    sig = (e["source"], e["target"], e["relation"])
                    if sig in seen_edges:
                        continue
                    seen_edges.add(sig)
                    merged_edges.append(e)
                    by_relation[e["relation"]] = by_relation.get(e["relation"], 0) + 1
            nodes_list = sorted(merged_nodes.values(), key=lambda x: (-int(x.get("degree", 0)), x["id"]))
            return {
                "status": "success",
                "project": "all",
                "projects": sorted(projects),
                "node_count": len(nodes_list),
                "edge_count": len(merged_edges),
                "nodes": nodes_list,
                "edges": merged_edges,
                "summary": {
                    "total_nodes": len(nodes_list),
                    "total_edges": len(merged_edges),
                    "by_type": by_type,
                    "by_relation": by_relation,
                    "generated_at": datetime.now().isoformat(),
                },
            }
        return _build_single_project(db, raw_proj)
    finally:
        if close_db:
            db.close()


def _bfs_subset(
    graph: Dict[str, Any],
    root_keys: Set[str],
    depth: int,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    edges = graph.get("edges") or []
    nodes = graph.get("nodes") or []
    if not root_keys:
        return nodes, edges
    adj: Dict[str, Set[str]] = {}
    for e in edges:
        a, b = e["source"], e["target"]
        adj.setdefault(a, set()).add(b)
        adj.setdefault(b, set()).add(a)
    visited: Set[str] = set(k for k in root_keys if any(n["id"] == k for n in nodes) or k in adj)
    if not visited:
        return [], []
    frontier = set(visited)
    for _ in range(max(0, int(depth or 0))):
        nxt: Set[str] = set()
        for k in frontier:
            for nb in adj.get(k, set()):
                if nb not in visited:
                    nxt.add(nb)
        visited |= nxt
        frontier = nxt
        if not frontier:
            break
    sub_nodes = [n for n in nodes if n["id"] in visited]
    sub_edges = [e for e in edges if e["source"] in visited and e["target"] in visited]
    return sub_nodes, sub_edges


def get_topology(
    project: str = "default",
    *,
    relation: Optional[str] = None,
    asset_id: Optional[int] = None,
    node_key: Optional[str] = None,
    depth: int = 1,
    min_confidence: float = 0.0,
    host: Optional[str] = None,
    node_types: Optional[str] = None,
    rebuild: bool = True,
    db=None,
) -> Dict[str, Any]:
    """Returns the filtered unified topology graph."""
    graph = build_graph(project, db=db)
    nodes = list(graph.get("nodes") or [])
    edges = list(graph.get("edges") or [])

    # Node type filter (comma-separated, case-insensitive).
    if node_types:
        wanted_types = {t.strip().lower() for t in str(node_types).split(",") if t.strip()}
        if wanted_types:
            nodes = [n for n in nodes if str(n.get("type", "")).lower() in wanted_types]
            keep = {n["id"] for n in nodes}
            edges = [e for e in edges if e["source"] in keep and e["target"] in keep]

    # Relation filter (accepts comma-separated list).
    if relation:
        wanted = {r.strip().upper() for r in str(relation).split(",") if r.strip()}
        if wanted:
            edges = [e for e in edges if e["relation"].upper() in wanted]
            keep = {e["source"] for e in edges} | {e["target"] for e in edges}
            nodes = [n for n in nodes if n["id"] in keep]

    if min_confidence and float(min_confidence) > 0:
        edges = [e for e in edges if float(e.get("confidence") or 0.0) >= float(min_confidence)]
        keep = {e["source"] for e in edges} | {e["target"] for e in edges}
        nodes = [n for n in nodes if n["id"] in keep]

    # Host text filter
    if host:
        h = str(host).strip().lower()
        matched = {
            n["id"] for n in nodes
            if h in str(n.get("label", "")).lower() or h in n["id"].lower()
            or h in str((n.get("attrs") or {}).get("ip", "")).lower()
        }
        edges = [e for e in edges if e["source"] in matched or e["target"] in matched]
        keep = set(matched) | {e["source"] for e in edges} | {e["target"] for e in edges}
        nodes = [n for n in nodes if n["id"] in keep]

    # Root node / asset neighborhood filter
    root_keys: Set[str] = set()
    if node_key:
        root_keys.add(node_key)
    if asset_id is not None:
        clean_proj = _clean_project(project if not _is_all(project) else "default")
        db2 = db or SessionLocal()
        try:
            q = db2.query(TargetAsset).filter(TargetAsset.id == int(asset_id))
            if not _is_all(project):
                q = q.filter(TargetAsset.project == clean_proj)
            a = q.first()
            if a is not None:
                root_keys.add(graph_store.host_key(a.host))
        finally:
            if db is None:
                db2.close()
    if root_keys:
        nodes, edges = _bfs_subset({"nodes": nodes, "edges": edges}, root_keys, depth)
        if not nodes and node_key:
            return {
                "status": "not_found", "project": graph.get("project"),
                "node_key": node_key, "node_count": 0, "edge_count": 0,
                "nodes": [], "edges": [], "summary": {},
            }

    return {
        "status": "success",
        "project": graph.get("project"),
        "node_count": len(nodes),
        "edge_count": len(edges),
        "nodes": nodes,
        "edges": edges,
        "summary": graph.get("summary", {}),
        "filters": {
            "relation": relation or "", "asset_id": asset_id,
            "node_key": node_key or "", "depth": int(depth or 0),
            "min_confidence": float(min_confidence or 0.0), "host": host or "",
            "node_types": node_types or "",
        },
    }


def neighbors(project: str = "default", node_key: str = "", depth: int = 1) -> Dict[str, Any]:
    """Returns the neighborhood subgraph around a node key."""
    return get_topology(project=project, node_key=node_key, depth=depth)


def to_graphml(graph: Dict[str, Any]) -> str:
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">',
        '  <key id="type" for="node" attr.name="type" attr.type="string"/>',
        '  <key id="label" for="node" attr.name="label" attr.type="string"/>',
        '  <key id="relation" for="edge" attr.name="relation" attr.type="string"/>',
        '  <key id="confidence" for="edge" attr.name="confidence" attr.type="double"/>',
        f'  <graph id="{_xml_escape(str(graph.get("project", "proxsynth")))}" edgedefault="directed">',
    ]
    for n in graph.get("nodes") or []:
        nid = _xml_escape(str(n.get("id", "")), {'"': "&quot;"})
        lines.append(
            f'    <node id="{nid}"><data key="type">{_xml_escape(str(n.get("type", "")))}</data>'
            f'<data key="label">{_xml_escape(str(n.get("label", "")))}</data></node>'
        )
    for e in graph.get("edges") or []:
        src = _xml_escape(str(e.get("source", "")), {'"': "&quot;"})
        dst = _xml_escape(str(e.get("target", "")), {'"': "&quot;"})
        lines.append(
            f'    <edge source="{src}" target="{dst}">'
            f'<data key="relation">{_xml_escape(str(e.get("relation", "")))}</data>'
            f'<data key="confidence">{float(e.get("confidence") or 0.0)}</data></edge>'
        )
    lines += ["  </graph>", "</graphml>"]
    return "\n".join(lines)


def to_dot(graph: Dict[str, Any]) -> str:
    def q(s: Any) -> str:
        return '"' + str(s or "").replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ") + '"'

    lines = ["digraph proxsynth {", "  rankdir=LR;", "  node [shape=box, style=rounded];"]
    for n in graph.get("nodes") or []:
        label = f'{n.get("label", n.get("id", ""))} [{n.get("type", "")}]'
        lines.append(f"  {q(n.get('id'))} [label={q(label)}];")
    for e in graph.get("edges") or []:
        lines.append(f"  {q(e.get('source'))} -> {q(e.get('target'))} [label={q(e.get('relation'))}];")
    lines.append("}")
    return "\n".join(lines)


def export_graph(project: str = "default", fmt: str = "json") -> Any:
    graph = build_graph(project)
    f = (fmt or "json").strip().lower()
    if f in ("graphml", "xml"):
        return to_graphml(graph)
    if f in ("dot", "gv"):
        return to_dot(graph)
    return graph


def lateral_edges(project: str = "default", db=None) -> List[Dict[str, Any]]:
    """Returns host-to-host / lateral GraphEdge rows for attack-path synthesis."""
    clean_proj = _clean_project(project)
    rows = graph_store.list_edges(clean_proj, limit=3000, db=db)
    out: List[Dict[str, Any]] = []
    for e in rows:
        rel = str(e.get("relation") or "").upper()
        if rel not in graph_store.LATERAL_RELATIONS:
            continue
        src = e["src_key"]
        dst = e["dst_key"]
        if not (src.startswith("host:") or src.startswith("ad:") or src.startswith("identity:") or src.startswith("domain:")):
            continue
        if not (dst.startswith("host:") or dst.startswith("ad:") or dst.startswith("identity:") or dst.startswith("domain:")):
            continue
        out.append(e)
    return out
