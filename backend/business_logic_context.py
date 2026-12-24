"""
Proxsynth - Business-Logic Context Builder.

Builds a compact, budget-aware business-logic testing context from persisted
WorkflowRecord rows: selected workflow, ranked test candidates, next actions,
feature-graph neighborhood, and token budget metadata.
"""

from __future__ import annotations

import json
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

from backend import graph_store
from backend.feature_graph_builder import normalize_route
from backend.workflow_inferer import get_workflow, list_workflows

_CONFIRMED = "CONFIRMED"
_REFUTED = "REFUTED"
_RESOLVED_STATUSES = (_CONFIRMED, _REFUTED)


def _compact_json(obj: Any) -> str:
    return json.dumps(obj, separators=(",", ":"), default=str)


def summarize_for_context(
    workflow: Optional[Dict[str, Any]],
    max_candidates: Optional[int] = 8,
    max_steps: Optional[int] = None,
) -> Dict[str, Any]:
    """Returns a compact context-friendly projection of a workflow dict."""
    wf = workflow or {}
    steps: List[Dict[str, Any]] = []
    for idx, step in enumerate(wf.get("steps") or []):
        if not isinstance(step, dict):
            continue
        if max_steps is not None and len(steps) >= max(0, int(max_steps)):
            break
        item: Dict[str, Any] = {
            "index": idx,
            "name": step.get("name") or step.get("step_name") or "",
            "method": step.get("method") or "",
            "path": step.get("path") or "",
            "feature_key": step.get("feature_key") or "",
            "actor": step.get("actor") or "",
            "status_code": step.get("status_code"),
            "state_fields": step.get("state_fields") or [],
            "numeric_fields": step.get("numeric_fields") or [],
            "owner_fields": step.get("owner_fields") or [],
        }
        steps.append(item)

    candidates: List[Dict[str, Any]] = []
    for cand in wf.get("candidates") or []:
        if not isinstance(cand, dict):
            continue
        candidates.append({
            "candidate_id": cand.get("candidate_id") or "",
            "mutation": cand.get("mutation") or "",
            "title": cand.get("title") or "",
            "severity": cand.get("severity") or "",
            "priority": int(cand.get("priority") or 0),
            "status": cand.get("status") or "PENDING",
            "verdict": cand.get("verdict"),
            "invariant": cand.get("invariant") or "",
            "evidence_id": cand.get("evidence_id"),
            "finding_id": cand.get("finding_id"),
            "last_tested_at": cand.get("last_tested_at"),
        })
    if max_candidates is not None:
        try:
            candidates = candidates[: max(0, int(max_candidates))]
        except Exception:
            pass

    compact_invariants: List[Any] = []
    for inv in wf.get("invariants") or []:
        if isinstance(inv, dict):
            compact_invariants.append({
                "id": inv.get("id") or "",
                "check": inv.get("check") or "",
                "mutation_hint": inv.get("mutation_hint") or "",
            })
        elif isinstance(inv, str):
            compact_invariants.append(inv)

    # Compact observations: never embed raw details/steps blobs in context payloads.
    observations: List[Dict[str, Any]] = []
    for obs in [o for o in (wf.get("observations") or []) if isinstance(o, dict)][-5:]:
        observations.append({
            "mutation": obs.get("mutation"),
            "verdict": obs.get("verdict"),
            "bypass": obs.get("bypass"),
            "reason": str(obs.get("reason") or "")[:200],
            "evidence_id": obs.get("evidence_id"),
            "finding_id": obs.get("finding_id"),
            "tested_at": obs.get("tested_at"),
        })

    return {
        "workflow_id": wf.get("workflow_id") or "",
        "project": wf.get("project") or "",
        "host": wf.get("host") or "",
        "root_path": wf.get("root_path") or "",
        "name": wf.get("name") or "",
        "confidence": wf.get("confidence") or "MEDIUM",
        "score": int(wf.get("score") or 0),
        "roles": wf.get("roles") or [],
        "entities": wf.get("entities") or [],
        "state_fields": wf.get("state_fields") or [],
        "numeric_fields": wf.get("numeric_fields") or [],
        "owner_fields": wf.get("owner_fields") or [],
        "invariants": compact_invariants,
        "steps": steps,
        "candidates": candidates,
        "observations": observations,
    }


def _normalize_host(value: Any) -> str:
    raw = str(value or "").strip().lower()
    if not raw:
        return ""
    if "://" in raw:
        try:
            return (urllib.parse.urlparse(raw).hostname or "").strip().lower()
        except Exception:
            return ""
    raw = raw.split("/", 1)[0].strip()
    if raw.startswith("["):
        end = raw.find("]")
        if end > 0:
            return raw[1:end].strip().lower()
    if raw.count(":") == 1:
        raw = raw.split(":", 1)[0]
    return raw.strip().lower()


def _extract_target(feature_key: Optional[str], url: Optional[str]) -> Tuple[str, str]:
    """Derives (feature_key, normalized_path) from feature_key/url inputs."""
    fk = _raw_feature_key(feature_key)
    target_path = ""
    if fk:
        if ":" in fk:
            tail = fk.split(":", 1)[1].strip()
            if tail.startswith("/"):
                target_path = normalize_route(tail)
        elif fk.startswith("/"):
            target_path = normalize_route(fk)
    if url:
        raw = str(url).strip()
        parsed = urllib.parse.urlparse(raw)
        path = parsed.path
        if not path and raw.startswith("/"):
            path = raw.split("?", 1)[0].split("#", 1)[0]
        norm = normalize_route(path or "/")
        target_path = norm
        if not fk:
            fk = f"GET:{norm}"
    return fk, target_path


def _select_workflow(
    workflows: List[Dict[str, Any]],
    workflow_id: Optional[str],
    feature_key: Optional[str],
    url: Optional[str],
) -> Tuple[Optional[Dict[str, Any]], str]:
    """Returns (selected workflow, mode) where mode is workflow|feature|ranked."""
    if workflow_id:
        for wf in workflows:
            if str(wf.get("workflow_id") or "") == str(workflow_id):
                return wf, "workflow"
        return None, "workflow"

    if str(feature_key or "").strip() or str(url or "").strip():
        fk, target_path = _extract_target(feature_key, url)
        matches: List[Dict[str, Any]] = []
        for wf in workflows:
            matched = False
            for step in wf.get("steps") or []:
                if not isinstance(step, dict):
                    continue
                sfk = _raw_feature_key(step.get("feature_key"))
                if fk and sfk and sfk.upper() == fk.upper():
                    matched = True
                    break
                spath = normalize_route(step.get("path") or "")
                if target_path and spath and spath == target_path:
                    matched = True
                    break
            if not matched and target_path:
                root = str(wf.get("root_path") or "").strip()
                if root:
                    root_norm = normalize_route(root)
                    if target_path == root_norm or target_path.startswith(root_norm.rstrip("/") + "/"):
                        matched = True
            if matched:
                matches.append(wf)
        if matches:
            matches.sort(key=lambda w: (-int(w.get("score") or 0), str(w.get("workflow_id") or "")))
            return matches[0], "feature"
        # Explicit feature/url lookups never fall through to unrelated ranked workflows.
        return None, "feature"

    if workflows:
        ranked = sorted(workflows, key=lambda w: (-int(w.get("score") or 0), str(w.get("workflow_id") or "")))
        return ranked[0], "ranked"
    return None, "ranked"


def _normalize_inferred_candidate(
    cand: Dict[str, Any],
    workflow: Dict[str, Any],
    workflow_id: str,
    last_step: Dict[str, Any],
) -> Dict[str, Any]:
    """Normalizes an in-memory inferred candidate to the persisted candidate shape."""
    c = dict(cand) if isinstance(cand, dict) else {}
    mutation = str(c.get("mutation") or "")
    steps = c.get("steps")
    if not isinstance(steps, list):
        steps = workflow.get("steps") or []
    target_url = c.get("target_url") or last_step.get("url") or ""
    feature_key = c.get("feature_key") or last_step.get("feature_key") or ""
    try:
        priority = int(c.get("priority") or 0)
    except Exception:
        priority = 0
    try:
        attempts = int(c.get("attempts") or 0)
    except Exception:
        attempts = 0
    c.update({
        "candidate_id": c.get("candidate_id") or f"{workflow_id}:{mutation}",
        "workflow_id": c.get("workflow_id") or workflow_id,
        "host": c.get("host") or workflow.get("host") or "",
        "root_path": c.get("root_path") or workflow.get("root_path") or "",
        "mutation": mutation,
        "reason": c.get("reason") or "",
        "title": c.get("title") or mutation,
        "steps": steps,
        "severity": c.get("severity") or "MEDIUM",
        "priority": priority,
        "status": c.get("status") or "PENDING",
        "verdict": c.get("verdict"),
        "bypass": c.get("bypass"),
        "evidence_id": c.get("evidence_id"),
        "finding_id": c.get("finding_id"),
        "last_tested_at": c.get("last_tested_at"),
        "attempts": attempts,
        "invariant": c.get("invariant") or "",
        "target_url": target_url,
        "feature_key": feature_key,
    })
    return c


def _load_inferred_workflows_read_only(project: str = "default", db=None) -> List[Dict[str, Any]]:
    """Runs in-memory workflow inference and normalizes it to persisted-shape dicts (zero writes)."""
    proj = (project or "default").strip().lower() or "default"
    try:
        from backend.workflow_inferer import infer_workflow_state_machine
        inferred = infer_workflow_state_machine(project=proj, db=db) or {}
    except Exception:
        return []
    if inferred.get("status") != "success":
        return []
    workflows_in = [w for w in (inferred.get("workflows") or []) if isinstance(w, dict)]
    cands_by_wf: Dict[str, List[Dict[str, Any]]] = {}
    for cand in inferred.get("test_candidates") or []:
        if not isinstance(cand, dict):
            continue
        wid = str(cand.get("workflow_id") or "")
        if wid:
            cands_by_wf.setdefault(wid, []).append(cand)
    out: List[Dict[str, Any]] = []
    for wf in workflows_in:
        wf_copy = dict(wf)
        wf_id = str(wf_copy.get("workflow_id") or "")
        steps = [s for s in (wf_copy.get("steps") or []) if isinstance(s, dict)]
        last_step = steps[-1] if steps else {}
        raw_cands = cands_by_wf.get(wf_id)
        if raw_cands is None:
            raw_cands = wf_copy.get("candidates") if isinstance(wf_copy.get("candidates"), list) else []
        wf_copy["candidates"] = [
            _normalize_inferred_candidate(cand, wf_copy, wf_id, last_step)
            for cand in raw_cands
            if isinstance(cand, dict)
        ]
        for key in ("roles", "entities", "state_fields", "numeric_fields", "owner_fields", "invariants"):
            if not isinstance(wf_copy.get(key), list):
                wf_copy[key] = []
        # Persisted-shape defaults so inferred dicts match WorkflowRecord.to_dict().
        wf_copy.setdefault("project", proj)
        if not wf_copy.get("project"):
            wf_copy["project"] = proj
        if not isinstance(wf_copy.get("observations"), list):
            wf_copy["observations"] = []
        if not wf_copy.get("source"):
            wf_copy["source"] = "TRAFFIC"
        if not wf_copy.get("confidence"):
            wf_copy["confidence"] = "MEDIUM"
        if not wf_copy.get("name"):
            wf_copy["name"] = f"{str(wf_copy.get('root_path') or '').strip('/').replace('/', ' ').title() or 'Root'} Workflow"
        wf_copy["created_at"] = wf_copy.get("created_at") or ""
        wf_copy["updated_at"] = wf_copy.get("updated_at") or ""
        out.append(wf_copy)
    return out


def load_workflows_read_only(project: str = "default", db=None) -> List[Dict[str, Any]]:
    """Returns persisted workflows, or read-only in-memory inferred workflows.

    Never writes WorkflowRecord/GraphEdge rows: when no persisted records exist it
    runs ``infer_workflow_state_machine`` purely in memory and attaches grouped,
    normalized candidates to each workflow.
    """
    proj = (project or "default").strip().lower() or "default"
    persisted = list_workflows(proj, db=db) or []
    if persisted:
        return persisted
    return _load_inferred_workflows_read_only(proj, db=db)


def get_workflow_read_only(
    project: str = "default", workflow_id: str = "", db=None
) -> Optional[Dict[str, Any]]:
    """Read-only workflow lookup: persisted record first, else inferred in-memory workflow.

    The inferred lookup runs even when persisted WorkflowRecord rows exist so advertised
    in-memory inferred workflow ids stay resolvable in mixed persisted/inferred state.
    """
    proj = (project or "default").strip().lower() or "default"
    wid = str(workflow_id or "")
    if not wid:
        return None
    try:
        wf = get_workflow(proj, wid, db=db)
    except Exception:
        wf = None
    if wf:
        return wf
    for candidate in _load_inferred_workflows_read_only(proj, db=db):
        if str(candidate.get("workflow_id") or "") == wid:
            return candidate
    return None


def _flatten_candidates(workflows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for wf in workflows:
        if not isinstance(wf, dict):
            continue
        wf_id = str(wf.get("workflow_id") or "")
        wf_score = int(wf.get("score") or 0)
        for cand in wf.get("candidates") or []:
            if not isinstance(cand, dict):
                continue
            item = dict(cand)
            item["workflow_id"] = item.get("workflow_id") or wf_id
            if not item.get("candidate_id"):
                item["candidate_id"] = f"{wf_id}:{item.get('mutation') or ''}"
            out.append({"cand": item, "wf_score": wf_score})
    return out


def _candidate_sort_key(entry: Dict[str, Any]):
    cand = entry["cand"]
    status = str(cand.get("status") or "PENDING").upper()
    return (
        -int(cand.get("priority") or 0),
        -int(entry.get("wf_score") or 0),
        0 if status == "PENDING" else 1,
        str(cand.get("workflow_id") or ""),
        str(cand.get("candidate_id") or ""),
    )


def _next_action_for(cand: Dict[str, Any]) -> Dict[str, Any]:
    target_url = cand.get("target_url") or ""
    return {
        "tool": "proxsynth_audit",
        "arguments": {"target_url": target_url, "vuln_focus": "business_logic"},
    }


def _build_next_actions(
    suggested: List[Dict[str, Any]],
    selected: Optional[Dict[str, Any]],
    project: str,
) -> List[Dict[str, Any]]:
    actions = [dict(sc["next_action"]) for sc in suggested[:3] if sc.get("next_action")]
    if selected and selected.get("workflow_id"):
        wid = str(selected.get("workflow_id"))
        actions.append({
            "tool": "proxsynth_context",
            "arguments": {
                "action": "features",
                "project": project,
                "workflow_id": wid,
                "focus": "business_logic",
            },
            "resource": f"resource://workflow/{wid}",
        })
    return actions


def _trim_one(out: Dict[str, Any]) -> bool:
    """Applies one budget-reduction step to ``out``. Returns True if changed."""
    sw = out.get("selected_workflow")
    # 1. observations (last 5 -> 3 -> 1 -> 0)
    if isinstance(sw, dict):
        obs = sw.get("observations")
        if isinstance(obs, list) and obs:
            if len(obs) > 3:
                sw["observations"] = obs[-3:]
            elif len(obs) > 1:
                sw["observations"] = obs[-1:]
            else:
                sw["observations"] = []
            return True

    # 2. feature neighborhood (balanced node/edge reduction, then drop to 0-count shape)
    nb = out.get("feature_neighborhood")
    if isinstance(nb, dict):
        edges = nb.get("edges")
        nodes = nb.get("nodes")
        changed = False
        for limit in (10, 6, 3):
            if isinstance(edges, list) and len(edges) > limit:
                nb["edges"] = edges[:limit]
                changed = True
                break
            node_cap = max(2, limit - 2)
            if isinstance(nodes, list) and len(nodes) > node_cap:
                nb["nodes"] = nodes[:node_cap]
                changed = True
                break
        if not changed:
            if isinstance(edges, list) and edges:
                nb["edges"] = []
                changed = True
            elif isinstance(nodes, list) and nodes:
                nb["nodes"] = []
                changed = True
        if changed:
            # Trimming nodes must not leave dangling edge endpoints.
            trimmed_nodes = nb.get("nodes")
            if isinstance(trimmed_nodes, list) and isinstance(nb.get("edges"), list):
                keep_ids = {
                    n.get("id") for n in trimmed_nodes
                    if isinstance(n, dict) and n.get("id") is not None
                }
                nb["edges"] = [
                    e for e in nb["edges"]
                    if isinstance(e, dict)
                    and e.get("source") in keep_ids
                    and e.get("target") in keep_ids
                ]
            nb["node_count"] = len(nb.get("nodes") or []) if isinstance(nb.get("nodes"), list) else 0
            nb["edge_count"] = len(nb.get("edges") or []) if isinstance(nb.get("edges"), list) else 0
            return True
        # Emptied neighborhood keeps a stable dict shape with zero counts (never None here).
        if nb.get("node_count") != 0 or nb.get("edge_count") != 0:
            nb["node_count"] = 0
            nb["edge_count"] = 0
            nb["nodes"] = []
            nb["edges"] = []
            return True

    # 3. selected workflow candidates (redundant detail, keep suggested intact)
    if isinstance(sw, dict):
        cands = sw.get("candidates")
        if isinstance(cands, list) and cands:
            if len(cands) > 3:
                sw["candidates"] = cands[:3]
            elif len(cands) > 2:
                sw["candidates"] = cands[:2]
            elif len(cands) > 1:
                sw["candidates"] = cands[:1]
            else:
                sw["candidates"] = []
            return True

    # 4. invariants
    if isinstance(sw, dict):
        invariants = sw.get("invariants")
        if isinstance(invariants, list) and invariants:
            if len(invariants) > 2:
                sw["invariants"] = invariants[:2]
            elif len(invariants) > 1:
                sw["invariants"] = invariants[:1]
            else:
                sw["invariants"] = []
            return True

    # 5. steps
    if isinstance(sw, dict):
        steps = sw.get("steps")
        if isinstance(steps, list) and steps:
            if len(steps) > 2:
                sw["steps"] = steps[:2]
            elif len(steps) > 1:
                sw["steps"] = steps[:1]
            else:
                sw["steps"] = []
            return True

    # 6. business fields / lists on selected workflow
    if isinstance(sw, dict):
        for field in ("state_fields", "numeric_fields", "owner_fields", "roles", "entities"):
            val = sw.get(field)
            if isinstance(val, list) and val:
                if len(val) > 2:
                    sw[field] = val[:2]
                elif len(val) > 1:
                    sw[field] = val[:1]
                else:
                    sw[field] = []
                return True

    # 7. known outcomes
    ko = out.get("known_outcomes")
    if isinstance(ko, list) and ko:
        if len(ko) > 2:
            out["known_outcomes"] = ko[:2]
        elif len(ko) > 1:
            out["known_outcomes"] = ko[:1]
        else:
            out["known_outcomes"] = []
        return True

    # 8. next actions
    na = out.get("next_actions")
    if isinstance(na, list) and na:
        if len(na) > 1:
            out["next_actions"] = na[:1]
        else:
            out["next_actions"] = []
        return True

    # 9. suggested candidates (last content-bearing section to go)
    sc = out.get("suggested_candidates")
    if isinstance(sc, list) and sc:
        if len(sc) > 4:
            out["suggested_candidates"] = sc[:4]
        elif len(sc) > 2:
            out["suggested_candidates"] = sc[:2]
        elif len(sc) > 1:
            out["suggested_candidates"] = sc[:1]
        else:
            out["suggested_candidates"] = []
        remaining = len(out["suggested_candidates"])
        existing = out.get("next_actions") or []
        audit_actions = [a for a in existing if isinstance(a, dict) and a.get("tool") == "proxsynth_audit"]
        hint_actions = [a for a in existing if not (isinstance(a, dict) and a.get("tool") == "proxsynth_audit")]
        out["next_actions"] = audit_actions[: min(3, remaining)] + hint_actions[:1]
        return True

    # 10. reduce selected workflow to minimal identity then drop
    if isinstance(sw, dict) and len(sw) > 2:
        out["selected_workflow"] = {
            "workflow_id": sw.get("workflow_id") or "",
            "score": int(sw.get("score") or 0),
        }
        return True
    if isinstance(sw, dict) and sw:
        out["selected_workflow"] = None
        return True
    return False


_STATE_CHANGING_METHODS = ("POST", "PUT", "PATCH", "DELETE")


def _raw_feature_key(value: Any) -> str:
    val = str(value or "").strip()
    if val.lower().startswith("feature:"):
        val = val.split(":", 1)[1].strip()
    return val


def _feature_neighborhood(
    proj: str,
    feature_key: str,
    workflows: Optional[List[Dict[str, Any]]] = None,
    db=None,
    limit_nodes: int = 12,
    limit_edges: int = 20,
) -> Dict[str, Any]:
    """Builds a read-only neighborhood for a feature node.

    Never rebuilds or writes the unified graph: it reads existing GraphEdge rows
    and projects compact incident edges from persisted workflow records.
    """
    node_key = ""
    try:
        raw_key = _raw_feature_key(feature_key)
        if not raw_key:
            return {
                "node_key": "",
                "nodes": [],
                "edges": [],
                "node_count": 0,
                "edge_count": 0,
            }
        node_key = f"feature:{raw_key}"

        nodes: Dict[str, Dict[str, Any]] = {}
        edges: List[Dict[str, Any]] = []
        seen_edges = set()

        def add_node(key: str, node_type: str = "", label: str = "") -> None:
            if not key or key in nodes:
                return
            ntype = node_type or graph_store.node_type_for_key(key)
            if not label:
                raw = key.split(":", 1)[1] if ":" in key else key
                if ntype == "finding":
                    label = f"finding #{raw}"
                elif ntype == "workflow":
                    label = f"Workflow: {raw}"
                else:
                    label = raw
            nodes[key] = {"id": key, "type": ntype, "label": str(label)[:240]}

        def add_edge(src: str, dst: str, relation: str, confidence: Any = 0.8,
                     metadata: Optional[Dict[str, Any]] = None, evidence_id: str = "") -> None:
            if not src or not dst or src == dst:
                return
            relation = str(relation or graph_store.REL_RELATED_TO).strip().upper()
            sig = (src, dst, relation)
            if sig in seen_edges:
                return
            seen_edges.add(sig)
            add_node(src)
            add_node(dst)
            edges.append({
                "source": src,
                "target": dst,
                "relation": relation,
                "confidence": confidence,
                "metadata": metadata or {},
            })

        add_node(node_key, "feature", raw_key)

        # 1. Read-only inspection of existing persisted GraphEdge rows.
        try:
            existing = graph_store.list_edges(proj, limit=5000, db=db) or []
        except Exception:
            existing = []
        for e in existing:
            src = str(e.get("src_key") or "")
            dst = str(e.get("dst_key") or "")
            if src != node_key and dst != node_key:
                continue
            add_edge(
                src, dst, e.get("relation") or graph_store.REL_RELATED_TO,
                confidence=e.get("confidence"), metadata=e.get("metadata") or {},
                evidence_id=e.get("evidence_id") or "",
            )

        # 2. Derive incident edges from persisted workflow record steps/candidates.
        for wf in workflows or []:
            if not isinstance(wf, dict):
                continue
            wf_id = str(wf.get("workflow_id") or "")
            steps = [s for s in (wf.get("steps") or []) if isinstance(s, dict)]
            step_keys: List[str] = []
            for step in steps:
                fk = _raw_feature_key(step.get("feature_key"))
                step_keys.append(f"feature:{fk}" if fk else "")
            if node_key not in step_keys:
                continue
            idx = step_keys.index(node_key)
            step = steps[idx]
            label = step.get("name") or step.get("step_name") or f"{step.get('method') or 'GET'} {step.get('path') or ''}"
            if nodes.get(node_key) and nodes[node_key].get("label") == raw_key:
                nodes[node_key]["label"] = str(label)[:240]
            wkey = graph_store.workflow_key(wf_id)
            if wkey:
                add_node(wkey, "workflow", f"Workflow: {wf.get('root_path') or wf_id}")
                add_edge(
                    wkey, node_key, graph_store.REL_CONTAINS, confidence=0.9,
                    metadata={
                        "workflow_id": wf_id, "step_index": idx,
                        "name": label, "method": step.get("method") or "GET",
                        "path": step.get("path") or "", "actor": step.get("actor") or "",
                        "status_code": step.get("status_code"),
                        "state_fields": step.get("state_fields") or [],
                        "numeric_fields": step.get("numeric_fields") or [],
                        "owner_fields": step.get("owner_fields") or [],
                    },
                )
            for a_idx, b_idx in ((idx - 1, idx), (idx, idx + 1)):
                if a_idx < 0 or b_idx >= len(steps):
                    continue
                src_k = step_keys[a_idx]
                dst_k = step_keys[b_idx]
                if not src_k or not dst_k or src_k == dst_k:
                    continue
                s_from, s_to = steps[a_idx], steps[b_idx]
                m_from = str(s_from.get("method") or "GET").upper()
                m_to = str(s_to.get("method") or "GET").upper()
                add_edge(
                    src_k, dst_k, graph_store.REL_TRANSITIONS_TO, confidence=0.75,
                    metadata={
                        "workflow_id": wf_id, "from_index": a_idx, "to_index": b_idx,
                        "state_changing": m_from in _STATE_CHANGING_METHODS or m_to in _STATE_CHANGING_METHODS,
                        "method_from": m_from, "method_to": m_to,
                    },
                )
            last_step_fk = _raw_feature_key(steps[-1].get("feature_key")) if steps else ""
            for cand in wf.get("candidates") or []:
                if not isinstance(cand, dict):
                    continue
                cand_fk = _raw_feature_key(cand.get("feature_key")) or last_step_fk
                if not cand_fk or cand_fk != raw_key:
                    continue
                cid = str(cand.get("candidate_id") or f"{wf_id}:{cand.get('mutation')}")
                ckey = graph_store.candidate_key(cid)
                status_val = cand.get("status") or "PENDING"
                add_node(
                    ckey, "candidate",
                    f"{cand.get('title') or cand.get('mutation')} [{status_val}]",
                )
                add_edge(
                    ckey, node_key, graph_store.REL_TARGETS, confidence=0.8,
                    metadata={"workflow_id": wf_id, "mutation": cand.get("mutation") or ""},
                )

        node_list = list(nodes.values())[:limit_nodes]
        keep = {n["id"] for n in node_list}
        edge_list = [
            e for e in edges
            if e["source"] in keep and e["target"] in keep
        ][:limit_edges]
        return {
            "node_key": node_key,
            "nodes": node_list,
            "edges": edge_list,
            "node_count": len(node_list),
            "edge_count": len(edge_list),
        }
    except Exception as ex:
        return {
            "status": "error",
            "error": str(ex),
            "node_key": node_key,
            "nodes": [],
            "edges": [],
            "node_count": 0,
            "edge_count": 0,
        }


def _resolve_budget_limit(budget_tokens: Optional[int]) -> int:
    """Resolves the token budget: None -> 1500 default, otherwise clamped to >= 200."""
    if budget_tokens is None:
        return 1500
    try:
        return max(200, int(budget_tokens))
    except Exception:
        return 1500


def _enforce_context_budget(out: Dict[str, Any], budget_tokens: Optional[int]) -> Dict[str, Any]:
    """Attaches budget metadata and trims ``out`` until it fits within the token budget."""
    limit = _resolve_budget_limit(budget_tokens)
    out["budget"] = {"limit_tokens": limit, "estimated_tokens": 0, "truncated": False}

    def _estimate() -> int:
        return len(_compact_json(out)) // 4

    def _set_estimate() -> int:
        out["budget"]["estimated_tokens"] = 0
        est = _estimate()
        for _ in range(4):
            out["budget"]["estimated_tokens"] = est
            new_est = _estimate()
            if new_est == est:
                return est
            est = new_est
        out["budget"]["estimated_tokens"] = est
        return est

    while True:
        est = _set_estimate()
        if est <= limit:
            break
        if not _trim_one(out):
            out["budget"]["truncated"] = True
            _set_estimate()
            break
        out["budget"]["truncated"] = True

    return out


def build_business_logic_context(
    project: str = "default",
    workflow_id: Optional[str] = None,
    feature_key: Optional[str] = None,
    url: Optional[str] = None,
    budget_tokens: Optional[int] = 1500,
    include_graph: bool = True,
    db=None,
    host: Optional[str] = None,
) -> Dict[str, Any]:
    """Builds the compact read-only business-logic context for a project/workflow/feature."""
    proj = (project or "default").strip().lower() or "default"
    # Read-only: never trigger workflow persistence/sync or graph rebuilds here.
    # Falls back to in-memory workflow inference when no persisted records exist.
    workflows = load_workflows_read_only(proj, db=db)

    if host and not workflow_id:
        host_norm = _normalize_host(host)
        if host_norm:
            workflows = [
                w for w in workflows
                if _normalize_host((w or {}).get("host")) == host_norm
            ]

    selected, mode = _select_workflow(workflows, workflow_id, feature_key, url)
    if workflow_id and selected is None:
        # Exact lookup fallback (covers persisted ids outside the list and
        # read-only inferred ids advertised in mixed persisted/inferred state).
        try:
            selected = get_workflow_read_only(proj, str(workflow_id), db=db)
        except Exception:
            selected = None
    if workflow_id and selected is None:
        out = {
            "status": "not_found",
            "project": proj,
            "mode": "workflow",
            "workflow_id": str(workflow_id),
            "error": f"WORKFLOW_NOT_FOUND: {workflow_id}",
            "summary": {
                "workflow_count": len(workflows),
                "candidate_count": 0,
                "pending_count": 0,
                "confirmed_count": 0,
                "refuted_count": 0,
                "selected_workflow_id": None,
                "selected_score": 0,
            },
            "selected_workflow": None,
            "suggested_candidates": [],
            "known_outcomes": [],
            "next_actions": [],
            "feature_neighborhood": None,
        }
        return _enforce_context_budget(out, budget_tokens)

    if mode == "feature" and selected is None:
        out = {
            "status": "success",
            "project": proj,
            "mode": "feature",
            "summary": {
                "workflow_count": len(workflows),
                "candidate_count": 0,
                "pending_count": 0,
                "confirmed_count": 0,
                "refuted_count": 0,
                "selected_workflow_id": None,
                "selected_score": 0,
            },
            "selected_workflow": None,
            "suggested_candidates": [],
            "known_outcomes": [],
            "next_actions": [],
            "feature_neighborhood": None,
        }
        return _enforce_context_budget(out, budget_tokens)

    source_workflows = [selected] if selected else workflows
    entries = _flatten_candidates(source_workflows)
    all_candidates = [e["cand"] for e in entries]

    confirmed_count = sum(1 for c in all_candidates if str(c.get("status") or "").upper() == _CONFIRMED)
    refuted_count = sum(1 for c in all_candidates if str(c.get("status") or "").upper() == _REFUTED)
    pending_count = len(all_candidates) - confirmed_count - refuted_count

    open_entries = [
        e for e in entries
        if str(e["cand"].get("status") or "PENDING").upper() not in _RESOLVED_STATUSES
    ]
    open_entries.sort(key=_candidate_sort_key)
    suggested_entries = open_entries[:8]
    suggested_candidates: List[Dict[str, Any]] = []
    for e in suggested_entries:
        cand = e["cand"]
        status = cand.get("status") or "PENDING"
        suggested_candidates.append({
            "workflow_id": cand.get("workflow_id") or (selected or {}).get("workflow_id") or "",
            "candidate_id": cand.get("candidate_id") or "",
            "mutation": cand.get("mutation") or "",
            "title": cand.get("title") or "",
            "reason": cand.get("reason") or "",
            "severity": cand.get("severity") or "",
            "priority": int(cand.get("priority") or 0),
            "status": status,
            "invariant": cand.get("invariant") or "",
            "target_url": cand.get("target_url") or "",
            "feature_key": cand.get("feature_key") or "",
            "next_action": _next_action_for(cand),
        })

    known_entries = [
        e for e in entries
        if str(e["cand"].get("status") or "").upper() in _RESOLVED_STATUSES
    ]
    known_entries.sort(key=_candidate_sort_key)
    known_outcomes: List[Dict[str, Any]] = []
    for e in known_entries[:5]:
        cand = e["cand"]
        known_outcomes.append({
            "workflow_id": cand.get("workflow_id") or (selected or {}).get("workflow_id") or "",
            "candidate_id": cand.get("candidate_id") or "",
            "mutation": cand.get("mutation") or "",
            "title": cand.get("title") or "",
            "status": cand.get("status") or "",
            "verdict": cand.get("verdict"),
            "bypass": cand.get("bypass"),
            "evidence_id": cand.get("evidence_id"),
            "finding_id": cand.get("finding_id"),
            "last_tested_at": cand.get("last_tested_at"),
            "target_url": cand.get("target_url") or "",
            "feature_key": cand.get("feature_key") or "",
        })

    selected_compact: Optional[Dict[str, Any]] = None
    if selected:
        selected_compact = summarize_for_context(selected, max_candidates=None)

    out: Dict[str, Any] = {
        "status": "success",
        "project": proj,
        "mode": mode,
        "summary": {
            "workflow_count": len(workflows),
            "candidate_count": len(all_candidates),
            "pending_count": pending_count,
            "confirmed_count": confirmed_count,
            "refuted_count": refuted_count,
            "selected_workflow_id": (selected or {}).get("workflow_id") if selected else None,
            "selected_score": int((selected or {}).get("score") or 0) if selected else 0,
        },
        "selected_workflow": selected_compact,
        "suggested_candidates": suggested_candidates,
        "known_outcomes": known_outcomes,
        "next_actions": _build_next_actions(suggested_candidates, selected, proj),
        "feature_neighborhood": None,
    }

    if include_graph:
        nb_fk = str(feature_key or "").strip()
        if not nb_fk:
            for sc in suggested_candidates:
                if sc.get("feature_key"):
                    nb_fk = str(sc["feature_key"]).strip()
                    break
        if not nb_fk and selected:
            steps = [s for s in (selected.get("steps") or []) if isinstance(s, dict)]
            if steps:
                nb_fk = str(steps[-1].get("feature_key") or "").strip()
        if nb_fk:
            out["feature_neighborhood"] = _feature_neighborhood(
                proj, nb_fk, workflows=workflows, db=db
            )

    return _enforce_context_budget(out, budget_tokens)
