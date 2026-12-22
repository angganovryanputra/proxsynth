"""
Proxsynth - Workflow State-Machine Inference
Infers ordered multi-step business workflows from observed HTTP traffic and
emits candidate state-machine definitions plus logic-flaw test candidates.
"""

import logging
import re
import urllib.parse
from collections import defaultdict
from typing import Any, Dict, List, Optional

from backend.database import SessionLocal, HttpLog, TargetAsset, TargetEndpoint

logger = logging.getLogger("proxsynth.workflow_inferer")

_WORKFLOW_VERB_RE = re.compile(
    r"(approve|approval|submit|confirm|checkout|pay|payment|transfer|withdraw|"
    r"deposit|refund|cancel|order|purchase|publish|activate|finalize|settle|"
    r"fulfil|fulfill|invite|redeem|coupon|cart|basket|book|reserve|apply|claim|create|signup)",
    re.IGNORECASE,
)

_STATE_HINT_VERBS = (
    "create", "add", "submit", "update", "confirm", "approve", "complete",
    "finalize", "cancel", "refund", "pay", "checkout", "activate",
)

# Logic-flaw mutations suggested per detected workflow
_FLaw_PLAYBOOK = [
    {"mutation": "skip_verification", "reason": "Bypass intermediate verification/approval step by calling final transition directly"},
    {"mutation": "tamper_amount", "reason": "Submit negative or inflated numeric fields in business workflow"},
    {"mutation": "replay_final_step", "reason": "Re-play terminal state transition to trigger duplicate fulfillment"},
    {"mutation": "swap_identity", "reason": "Execute a later workflow step under a different role/session"},
    {"mutation": "parallel_state_change", "reason": "Send concurrent requests to exploit race conditions in workflow transitions"},
]


def _normalize_path(path: str) -> str:
    clean = (path or "/").split("?", 1)[0]
    if not clean.startswith("/"):
        clean = "/" + clean
    clean = re.sub(r"/\d+(?=/|$)", "/{id}", clean)
    clean = re.sub(r"/[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}(?=/|$)", "/{id}", clean)
    return clean.rstrip("/") or "/"


def infer_workflow_from_logs(logs: List[Any]) -> Dict[str, Any]:
    """
    Groups observed HTTP log entries into workflow sequences by host and path cluster,
    ordered by request chronology. Returns workflows and test candidates.
    """
    # bucket: (host, root_path) -> ordered list of steps
    buckets: Dict[Any, List[Dict[str, Any]]] = defaultdict(list)
    for log in logs:
        url = getattr(log, "url", "") or ""
        path = _normalize_path(getattr(log, "path", "") or urllib.parse.urlparse(url).path)
        method = (getattr(log, "method", "") or "GET").upper()
        host = (getattr(log, "host", "") or urllib.parse.urlparse(url).netloc).lower()

        segs = [s for s in path.split("/") if s and s != "{id}"]
        if not segs:
            continue
        root = "/" + "/".join(segs[:2])
        key = (host, root)
        buckets[key].append({
            "step_name": f"{method.lower()}_{segs[-1].replace('-', '_')}",
            "url": url or f"https://{host}{path}",
            "method": method,
            "path": path,
            "status_code": getattr(log, "status_code", None),
            "timestamp": getattr(log, "timestamp", None),
        })

    workflows: List[Dict[str, Any]] = []
    test_candidates: List[Dict[str, Any]] = []

    for (host, root), steps in sorted(buckets.items(), key=lambda kv: -len(kv[1])):
        # Keep workflow-like buckets with >= 2 distinct steps
        distinct_names = list(dict.fromkeys([s["step_name"] for s in steps]))
        if len(distinct_names) < 2:
            continue
        # Order steps chronologically while deduplicating consecutive identical names
        ordered: List[Dict[str, Any]] = []
        seen_names: set = set()
        for s in steps:
            if s["step_name"] in seen_names:
                continue
            seen_names.add(s["step_name"])
            ordered.append({
                "name": s["step_name"],
                "url": s["url"],
                "method": s["method"],
                "path": s["path"],
            })

        has_verb = any(_WORKFLOW_VERB_RE.search(s.get("path", "")) for s in ordered)
        has_state_change = any(s.get("method") in ("POST", "PUT", "PATCH", "DELETE") for s in ordered)
        if not (has_verb or has_state_change):
            continue

        wf_id = f"wf_{host}_{root.strip('/').replace('/', '_') or 'root'}"
        workflow = {
            "workflow_id": wf_id,
            "host": host,
            "root_path": root,
            "step_count": len(ordered),
            "steps": ordered,
            "has_state_changing_step": has_state_change,
            "transactional_verbs": sorted({m.group(0).lower() for s in ordered for m in [_WORKFLOW_VERB_RE.search(s.get("path", ""))] if m}),
            "confidence": "HIGH" if (has_state_change and has_verb) else "MEDIUM",
        }
        workflows.append(workflow)

        for flaw in _FLaw_PLAYBOOK:
            test_candidates.append({
                "workflow_id": wf_id,
                "host": host,
                "root_path": root,
                "mutation": flaw["mutation"],
                "reason": flaw["reason"],
                "title": f"{flaw['mutation'].replace('_', ' ').title()} on {root}",
                "steps": ordered,
            })

    workflows.sort(key=lambda w: (-w["step_count"], w["workflow_id"]))
    return {
        "status": "success",
        "workflow_count": len(workflows),
        "workflows": workflows,
        "test_candidates": test_candidates,
    }


def infer_workflow_state_machine(project: str = "default", db=None, limit: int = 1500) -> Dict[str, Any]:
    """Loads project HTTP logs, runs inference, and augments with endpoint-derived workflows."""
    clean_project = (project or "default").strip().lower()
    close_db = False
    if db is None:
        db = SessionLocal()
        close_db = True
    try:
        q = db.query(HttpLog)
        if clean_project not in ("all", "*", "any", "global"):
            q = q.filter(HttpLog.project == clean_project)
        logs = q.order_by(HttpLog.id.asc()).limit(limit).all()

        result = infer_workflow_from_logs(logs)

        # Supplement with endpoint paths grouped by root when traffic is sparse
        ep_q = db.query(TargetEndpoint).join(TargetAsset)
        if clean_project not in ("all", "*", "any", "global"):
            ep_q = ep_q.filter(TargetAsset.project == clean_project)
        endpoints = ep_q.limit(500).all()
        if endpoints:
            seen_ids = {w["workflow_id"] for w in result["workflows"]}
            clusters: Dict[Any, List[Any]] = defaultdict(list)
            for ep in endpoints:
                host = (ep.asset.host if getattr(ep, "asset", None) else "").lower()
                path = _normalize_path(ep.path or urllib.parse.urlparse(ep.url or "").path)
                segs = [s for s in path.split("/") if s and s != "{id}"]
                if not segs:
                    continue
                clusters[(host, "/" + "/".join(segs[:2]))].append((ep, path))
            for (host, root), items in clusters.items():
                if len(items) < 2:
                    continue
                has_verb = any(_WORKFLOW_VERB_RE.search(p) for _, p in items)
                if not has_verb:
                    continue
                wf_id = f"wf_{host}_{root.strip('/').replace('/', '_') or 'root'}"
                if wf_id in seen_ids:
                    continue
                steps = []
                for idx, (ep, path) in enumerate(items):
                    method = (ep.method or "GET").upper()
                    steps.append({
                        "name": f"{method.lower()}_{path.strip('/').split('/')[-1].replace('-', '_') or 'root'}",
                        "url": ep.url or f"https://{host}{path}",
                        "method": method,
                        "path": path,
                    })
                result["workflows"].append({
                    "workflow_id": wf_id,
                    "host": host,
                    "root_path": root,
                    "step_count": len(steps),
                    "steps": steps,
                    "has_state_changing_step": any(s["method"] in ("POST", "PUT", "PATCH", "DELETE") for s in steps),
                    "transactional_verbs": sorted({m.group(0).lower() for s in steps for m in [_WORKFLOW_VERB_RE.search(s.get("path", ""))] if m}),
                    "confidence": "MEDIUM",
                    "source": "ENDPOINT",
                })
                for flaw in _FLaw_PLAYBOOK[:2]:
                    result["test_candidates"].append({
                        "workflow_id": wf_id,
                        "host": host,
                        "root_path": root,
                        "mutation": flaw["mutation"],
                        "reason": flaw["reason"],
                        "title": f"{flaw['mutation'].replace('_', ' ').title()} on {root}",
                        "steps": steps,
                    })
        result["workflow_count"] = len(result["workflows"])
        result["project"] = clean_project
        return result
    except Exception as ex:
        logger.warning(f"Workflow inference failed for {clean_project}: {ex}")
        return {
            "status": "error",
            "project": clean_project,
            "error": str(ex),
            "workflow_count": 0,
            "workflows": [],
            "test_candidates": [],
        }
    finally:
        if close_db:
            db.close()
