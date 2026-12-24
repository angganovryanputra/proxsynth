"""
Proxsynth - Workflow State-Machine Inference
Infers ordered multi-step business workflows from observed HTTP traffic and
emits candidate state-machine definitions plus logic-flaw test candidates.
"""

import json
import logging
import re
import urllib.parse
from collections import defaultdict
from datetime import datetime
from typing import Any, Dict, List, Optional

from backend.database import (
    SessionLocal,
    HttpLog,
    TargetAsset,
    TargetEndpoint,
    FeatureNode,
    WorkflowRecord,
)
from backend.feature_graph_builder import normalize_route, feature_key_for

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

# ---------------------------------------------------------------------------
# Business-field classification tokens
# ---------------------------------------------------------------------------
_STATE_FIELD_TOKENS = (
    "status", "state", "role", "roles", "approved", "approval", "is_admin", "admin",
    "verified", "active", "paid", "shipped", "confirmed", "step", "stage", "level",
    "permission", "privilege", "enabled", "locked", "published",
)
_NUMERIC_FIELD_TOKENS = (
    "amount", "price", "total", "subtotal", "quantity", "qty", "discount", "balance",
    "credit", "cost", "coupon", "tax", "fee", "limit", "refund", "payment",
)
_OWNER_ID_FIELD_TOKENS = (
    "owner_id", "user_id", "account_id", "tenant_id", "org_id", "organization_id",
    "customer_id", "company_id", "order_id", "item_id", "resource_id", "id", "uuid",
)
_GENERIC_ID_FIELDS = {"trace_id", "request_id", "span_id", "correlation_id"}
_ALL_PROJECT_VIEWS = ("all", "*", "any", "global", "")
_APPROVAL_TOKENS = (
    "approve", "approval", "verify", "verification", "confirm", "authorize", "review",
    "checkout", "payment", "pay", "refund", "cancel", "finalize", "settle", "activate",
    "publish", "submit",
)
_TERMINAL_TOKENS = ("pay", "payment", "checkout", "refund", "transfer")
_STATE_CHANGING_METHODS = ("POST", "PUT", "PATCH", "DELETE")
_PARAM_SEGMENTS = ("{id}", "{uuid}")

_ENTITY_SEGMENT_MAP = {
    "orders": "order", "order": "order",
    "users": "user", "user": "user",
    "accounts": "account", "account": "account",
    "payments": "payment", "payment": "payment",
    "carts": "cart", "cart": "cart",
    "coupons": "coupon", "coupon": "coupon",
    "invoices": "invoice", "invoice": "invoice",
    "products": "product", "product": "product",
    "items": "item", "item": "item",
    "tickets": "ticket", "ticket": "ticket",
    "transfers": "transfer", "transfer": "transfer",
    "roles": "role", "role": "role",
    "permissions": "permission", "permission": "permission",
    "tenants": "tenant", "tenant": "tenant",
    "sessions": "session", "session": "session",
}

_AUTH_FIELD_NAMES = {
    "token", "access_token", "refresh_token", "id_token", "api_key", "apikey",
    "jwt", "session", "session_id", "auth", "authorization", "password",
}
_APPROVAL_STATE_HINTS = ("approv", "verif", "confirm", "authoriz", "review")
_REFUTED_VERDICTS = {
    "REFUTED", "NOT_VULNERABLE", "FALSE_POSITIVE", "CLEAN", "SAFE", "NEGATIVE",
}
_INCONCLUSIVE_VERDICTS = {
    "", "NONE", "NULL", "INCONCLUSIVE", "UNKNOWN", "NEEDS_REVIEW",
    "INCONCLUSIVE_VERDICT", "ERROR",
}
_MUTATION_PRIORITY_BONUS = {
    "skip_verification": 10,
    "tamper_amount": 10,
    "swap_identity": 5,
}


def _normalize_path(path: str) -> str:
    clean = (path or "/").split("?", 1)[0]
    if not clean.startswith("/"):
        clean = "/" + clean
    clean = re.sub(r"/\d+(?=/|$)", "/{id}", clean)
    clean = re.sub(r"/[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}(?=/|$)", "/{id}", clean)
    return clean.rstrip("/") or "/"


def _normalize_field_name(name: Any) -> str:
    raw = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(name or "").strip())
    return raw.strip().lower()


def _classify_field_name(name: Any) -> Optional[str]:
    low = _normalize_field_name(name)
    if not low:
        return None
    low = low.replace("-", "_").replace(" ", "_")
    if low in _GENERIC_ID_FIELDS:
        return None
    parts = [p for p in re.split(r"[^a-z0-9]+", low) if p]
    # Endpoint/identifier keys (role_id, permission_id, status_id, order_id, ...)
    # are owner references before they are state tokens; generic tracing ids are ignored.
    if low in _OWNER_ID_FIELD_TOKENS or low.endswith("_id") or low.endswith("_uuid"):
        return "owner"
    if low in _STATE_FIELD_TOKENS or any(p in _STATE_FIELD_TOKENS for p in parts):
        return "state"
    if low in _NUMERIC_FIELD_TOKENS or any(p in _NUMERIC_FIELD_TOKENS for p in parts):
        return "numeric"
    return None


def _classify_fields(field_names: Any) -> Dict[str, List[str]]:
    state: set = set()
    numeric: set = set()
    owner: set = set()
    for name in field_names or []:
        kind = _classify_field_name(name)
        norm = _normalize_field_name(name)
        if not norm:
            continue
        if kind == "state":
            state.add(norm)
        elif kind == "numeric":
            numeric.add(norm)
        elif kind == "owner":
            owner.add(norm)
    return {
        "state_fields": sorted(state),
        "numeric_fields": sorted(numeric),
        "owner_fields": sorted(owner),
    }


def _collect_json_keys(obj: Any, out: set, depth: int = 0) -> None:
    if depth > 6:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = str(k).strip()
            if key:
                out.add(key)
            _collect_json_keys(v, out, depth + 1)
    elif isinstance(obj, list):
        for item in obj[:50]:
            _collect_json_keys(item, out, depth + 1)


def _extract_log_fields(log: Any) -> set:
    """Extracts candidate field names from URL query, request body and JSON response keys."""
    fields: set = set()
    url = getattr(log, "url", "") or ""
    raw_path = getattr(log, "path", "") or ""
    queries = []
    try:
        parsed = urllib.parse.urlparse(str(url))
        if parsed.query:
            queries.append(parsed.query)
    except Exception:
        pass
    if isinstance(raw_path, str) and "?" in raw_path:
        queries.append(raw_path.split("?", 1)[1])
    for qs in queries:
        try:
            fields.update(urllib.parse.parse_qs(qs, keep_blank_values=True).keys())
        except Exception:
            pass

    for attr in ("request_body", "response_body"):
        raw = getattr(log, attr, None)
        if raw is None:
            continue
        if isinstance(raw, dict):
            _collect_json_keys(raw, fields)
            continue
        if isinstance(raw, (bytes, bytearray)):
            try:
                raw = raw.decode("utf-8", errors="ignore")
            except Exception:
                continue
        if not isinstance(raw, str):
            continue
        text = raw.strip()
        if not text:
            continue
        try:
            parsed_body = json.loads(text)
        except Exception:
            parsed_body = None
        if parsed_body is not None:
            _collect_json_keys(parsed_body, fields)
            continue
        # form-urlencoded request bodies
        if attr == "request_body" and "=" in text and not text.startswith("<"):
            try:
                fields.update(urllib.parse.parse_qs(text.lstrip("?"), keep_blank_values=True).keys())
            except Exception:
                pass

    return {str(f).strip() for f in fields if str(f).strip()}


def _extract_endpoint_fields(ep: Any) -> set:
    fields: set = set()
    url = getattr(ep, "url", "") or ""
    try:
        parsed = urllib.parse.urlparse(str(url))
        if parsed.query:
            fields.update(urllib.parse.parse_qs(parsed.query, keep_blank_values=True).keys())
    except Exception:
        pass
    raw_params = getattr(ep, "parameters", None)
    parsed_params = raw_params
    if isinstance(raw_params, str):
        try:
            parsed_params = json.loads(raw_params)
        except Exception:
            parsed_params = [p.strip() for p in raw_params.split(",") if p.strip()]
    if isinstance(parsed_params, dict):
        fields.update(str(k) for k in parsed_params.keys())
    elif isinstance(parsed_params, (list, tuple, set)):
        for p in parsed_params:
            if isinstance(p, dict):
                nm = p.get("name") or p.get("key") or p.get("param")
                if nm:
                    fields.add(str(nm))
            elif p is not None and str(p).strip():
                fields.add(str(p).strip())
    return {str(f).strip() for f in fields if str(f).strip()}


def _headers_have_auth(headers: Any) -> bool:
    auth_header_tokens = ("authorization", "cookie", "x-api-key", "x-auth-token", "token")
    if isinstance(headers, dict):
        for k, v in headers.items():
            kl = str(k).lower()
            if any(t in kl for t in auth_header_tokens):
                return True
            if isinstance(v, str) and ("bearer " in v.lower() or v.lower().startswith("basic ")):
                return True
        return False
    if isinstance(headers, (bytes, bytearray)):
        try:
            headers = headers.decode("utf-8", errors="ignore")
        except Exception:
            return False
    if isinstance(headers, str) and headers.strip() not in ("", "{}"):
        try:
            parsed = json.loads(headers)
        except Exception:
            parsed = None
        if isinstance(parsed, dict):
            return _headers_have_auth(parsed)
        hl = headers.lower()
        if any(t in hl for t in ("authorization", "bearer ", "basic ", "cookie:", "x-api-key")):
            return True
    return False


def _log_has_auth(log: Any, field_names: Optional[set] = None) -> bool:
    if getattr(log, "auth_required", False):
        return True
    if _headers_have_auth(getattr(log, "request_headers", None)):
        return True
    names = field_names if field_names is not None else _extract_log_fields(log)
    for name in names or []:
        if _normalize_field_name(name) in _AUTH_FIELD_NAMES:
            return True
    return False


def _path_words(path: str) -> set:
    return {w for w in re.split(r"[^a-z0-9]+", (path or "").lower()) if w}


def _paths_contain_token(steps: List[Dict[str, Any]], tokens: Any) -> bool:
    token_set = set(tokens or ())
    for step in steps or []:
        if not isinstance(step, dict):
            continue
        if _path_words(step.get("path") or "") & token_set:
            return True
    return False


def _has_approval_state_field(state_fields: Any) -> bool:
    for field in state_fields or []:
        low = _normalize_field_name(field)
        if any(hint in low for hint in _APPROVAL_STATE_HINTS):
            return True
    return False


def _has_approval_signal(steps: List[Dict[str, Any]], state_fields: Any) -> bool:
    return _paths_contain_token(steps, _APPROVAL_TOKENS) or _has_approval_state_field(state_fields)


def _entity_for_path(path: str) -> str:
    raw = (path or "").split("?", 1)[0]
    segments: List[str] = []
    for seg in raw.split("/"):
        low = seg.strip().lower()
        if not low or low in _PARAM_SEGMENTS or (low.startswith("{") and low.endswith("}")):
            continue
        segments.append(low)
    for seg in segments:
        if seg in _ENTITY_SEGMENT_MAP:
            return _ENTITY_SEGMENT_MAP[seg]
    if segments:
        return segments[-1]
    return "resource"


def _build_invariants(steps: List[Dict[str, Any]], state_fields: Any, numeric_fields: Any,
                      owner_fields: Any, approval_signal: bool, state_change_count: int) -> List[Dict[str, Any]]:
    invariants: List[Dict[str, Any]] = []
    has_id_param = any(
        ("{id}" in (s.get("path") or "") or "{uuid}" in (s.get("path") or ""))
        for s in (steps or []) if isinstance(s, dict)
    )
    if approval_signal:
        invariants.append({
            "id": "approval_requires_approver",
            "check": "approval_transition_requires_privileged_approver",
            "description": "Approval/verification transitions must require an authorized approver and cannot be skipped.",
            "mutation_hint": "skip_verification",
        })
    if numeric_fields:
        invariants.append({
            "id": "non_negative_amount",
            "check": "business_numeric_fields_are_server_validated",
            "description": "Business numeric fields (amount, price, quantity) must reject negative or client-tampered values.",
            "mutation_hint": "tamper_amount",
        })
    if owner_fields or has_id_param:
        invariants.append({
            "id": "owner_isolation",
            "check": "object_owner_matches_authenticated_actor",
            "description": "Object identifiers must belong to the authenticated owner or tenant.",
            "mutation_hint": "swap_identity",
        })
    if state_change_count >= 2:
        invariants.append({
            "id": "transition_order",
            "check": "state_transitions_follow_defined_order",
            "description": "State-changing transitions must execute in order and resist concurrent or replayed requests.",
            "mutation_hint": "parallel_state_change",
        })
    if _paths_contain_token(steps, _TERMINAL_TOKENS):
        invariants.append({
            "id": "terminal_idempotency",
            "check": "terminal_transition_is_single_use",
            "description": "Terminal payment/checkout/refund/transfer transitions must be idempotent and reject replays.",
            "mutation_hint": "replay_final_step",
        })
    return invariants


def _compute_score(has_state_change: bool, approval_signal: bool, numeric_fields: Any,
                   owner_signal: bool, actors: Any, roles: Any, auth_required: bool) -> int:
    score = 0
    if has_state_change:
        score += 20
    if approval_signal:
        score += 25
    if numeric_fields:
        score += 20
    if owner_signal:
        score += 15
    if len(actors or []) > 1 or len(roles or []) > 1:
        score += 10
    if auth_required:
        score += 10
    return max(0, min(100, int(score)))


def _build_workflow_dict(workflow_id: str, host: str, root: str, steps: List[Dict[str, Any]],
                         actors: Any, auth_required: bool, source: str,
                         confidence: Optional[str] = None) -> Dict[str, Any]:
    actor_list = sorted({a for a in (actors or []) if a}) or ["primary_agent"]
    state_fields = sorted({f for s in steps for f in (s.get("state_fields") or [])})
    numeric_fields = sorted({f for s in steps for f in (s.get("numeric_fields") or [])})
    owner_fields = sorted({f for s in steps for f in (s.get("owner_fields") or [])})
    entities = sorted({_entity_for_path(s.get("path") or "") for s in steps}) or ["resource"]
    roles = sorted(set(actor_list) | ({"authenticated"} if auth_required else set()))
    state_change_count = sum(
        1 for s in steps if (s.get("method") or "GET").upper() in _STATE_CHANGING_METHODS
    )
    has_state_change = state_change_count > 0
    has_id_param = any(
        ("{id}" in (s.get("path") or "") or "{uuid}" in (s.get("path") or "")) for s in steps
    )
    approval_signal = _has_approval_signal(steps, state_fields)
    invariants = _build_invariants(
        steps, state_fields, numeric_fields, owner_fields, approval_signal, state_change_count
    )
    score = _compute_score(
        has_state_change, approval_signal, numeric_fields,
        bool(owner_fields) or has_id_param, actor_list, roles, auth_required
    )
    has_verb = any(_WORKFLOW_VERB_RE.search(s.get("path") or "") for s in steps)
    if confidence is None:
        confidence = "HIGH" if (has_state_change and has_verb) else "MEDIUM"
    transactional_verbs = sorted({
        m.group(0).lower()
        for s in steps
        for m in [_WORKFLOW_VERB_RE.search(s.get("path") or "")]
        if m
    })
    root_label = root.strip("/").replace("/", " ").title() or "Root"
    return {
        "workflow_id": workflow_id,
        "name": f"{root_label} Workflow",
        "host": host,
        "root_path": root,
        "step_count": len(steps),
        "steps": steps,
        "has_state_changing_step": has_state_change,
        "transactional_verbs": transactional_verbs,
        "confidence": confidence,
        "actors": actor_list,
        "roles": roles,
        "entities": entities,
        "state_fields": state_fields,
        "numeric_fields": numeric_fields,
        "owner_fields": owner_fields,
        "invariants": invariants,
        "score": score,
        "source": source,
    }


def _severity_for_score(score: int) -> str:
    if score >= 85:
        return "CRITICAL"
    if score >= 65:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    return "LOW"


def _build_candidates(workflow: Dict[str, Any], flaws: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    steps = workflow.get("steps") or []
    last_step = steps[-1] if steps else {}
    score = int(workflow.get("score") or 0)
    severity = _severity_for_score(score)
    by_hint: Dict[str, str] = {}
    for inv in workflow.get("invariants") or []:
        if isinstance(inv, dict) and inv.get("mutation_hint") and inv.get("id"):
            by_hint.setdefault(inv["mutation_hint"], inv["id"])
    out: List[Dict[str, Any]] = []
    for flaw in flaws:
        mutation = flaw.get("mutation", "")
        priority = max(0, min(100, score + _MUTATION_PRIORITY_BONUS.get(mutation, 0)))
        out.append({
            "candidate_id": f"{workflow['workflow_id']}:{mutation}",
            "workflow_id": workflow["workflow_id"],
            "host": workflow.get("host", ""),
            "root_path": workflow.get("root_path", ""),
            "mutation": mutation,
            "reason": flaw.get("reason", ""),
            "title": f"{mutation.replace('_', ' ').title()} on {workflow.get('root_path', '')}",
            "steps": steps,
            "severity": severity,
            "priority": priority,
            "status": "PENDING",
            "verdict": None,
            "bypass": None,
            "evidence_id": None,
            "finding_id": None,
            "last_tested_at": None,
            "attempts": 0,
            "invariant": by_hint.get(mutation, ""),
            "target_url": last_step.get("url", ""),
            "feature_key": last_step.get("feature_key", ""),
        })
    return out


def infer_workflow_from_logs(logs: List[Any]) -> Dict[str, Any]:
    """
    Groups observed HTTP log entries into workflow sequences by host, path cluster
    and actor, ordered by request chronology. Returns enriched workflows and test candidates.
    """
    buckets: Dict[Any, List[Dict[str, Any]]] = defaultdict(list)
    actors_by_hr: Dict[Any, List[str]] = defaultdict(list)

    for log in logs or []:
        url = getattr(log, "url", "") or ""
        raw_path = getattr(log, "path", "") or urllib.parse.urlparse(url).path or "/"
        path = normalize_route(raw_path)
        method = (getattr(log, "method", "") or "GET").upper()
        host = (getattr(log, "host", "") or urllib.parse.urlparse(url).netloc).lower()
        actor = getattr(log, "agent_id", None) or "primary_agent"
        actor = str(actor).strip() or "primary_agent"

        segs = [s for s in path.split("/") if s and s not in _PARAM_SEGMENTS]
        if not segs:
            continue
        root = "/" + "/".join(segs[:2])

        field_names = _extract_log_fields(log)
        classified = _classify_fields(field_names)
        auth_flag = _log_has_auth(log, field_names)
        step = {
            "step_name": f"{method.lower()}_{segs[-1].replace('-', '_')}",
            "name": f"{method.lower()}_{segs[-1].replace('-', '_')}",
            "url": url or f"https://{host}{path}",
            "method": method,
            "path": path,
            "feature_key": feature_key_for(method, path),
            "actor": actor,
            "status_code": getattr(log, "status_code", None),
            "state_fields": classified["state_fields"],
            "numeric_fields": classified["numeric_fields"],
            "owner_fields": classified["owner_fields"],
        }
        key = (host, root, actor)
        buckets[key].append({"step": step, "auth": auth_flag})
        if actor not in actors_by_hr[(host, root)]:
            actors_by_hr[(host, root)].append(actor)

    workflows: List[Dict[str, Any]] = []
    test_candidates: List[Dict[str, Any]] = []

    for key in sorted(buckets.keys(), key=lambda k: (-len(buckets[k]), k[0], k[1], k[2])):
        host, root, actor = key
        entries = buckets[key]
        all_steps = [e["step"] for e in entries]
        distinct_names = list(dict.fromkeys(s["name"] for s in all_steps))
        if len(distinct_names) < 2:
            continue

        ordered: List[Dict[str, Any]] = []
        seen_names: set = set()
        auth_required = False
        for entry in entries:
            step = entry["step"]
            auth_required = auth_required or bool(entry["auth"])
            if step["name"] in seen_names:
                continue
            seen_names.add(step["name"])
            ordered.append(dict(step))

        has_verb = any(_WORKFLOW_VERB_RE.search(s.get("path", "")) for s in ordered)
        has_state_change = any(s.get("method") in _STATE_CHANGING_METHODS for s in ordered)
        if not (has_verb or has_state_change):
            continue

        root_slug = root.strip("/").replace("/", "_") or "root"
        wf_id = f"wf_{host}_{root_slug}"
        all_actors = sorted(actors_by_hr[(host, root)])
        if len(all_actors) > 1:
            actor_slug = re.sub(r"[^a-zA-Z0-9_.-]+", "_", actor).strip("_") or "actor"
            wf_id = f"{wf_id}__{actor_slug}"

        workflow = _build_workflow_dict(
            wf_id, host, root, ordered,
            actors=sorted({s["actor"] for s in ordered}),
            auth_required=auth_required,
            source="TRAFFIC",
        )
        workflows.append(workflow)
        test_candidates.extend(_build_candidates(workflow, _FLaw_PLAYBOOK))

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
                path = normalize_route(ep.path or urllib.parse.urlparse(ep.url or "").path or "/")
                segs = [s for s in path.split("/") if s and s not in _PARAM_SEGMENTS]
                if not segs:
                    continue
                clusters[(host, "/" + "/".join(segs[:2]))].append((ep, path))
            for (host, root), items in clusters.items():
                if len(items) < 2:
                    continue
                has_verb = any(_WORKFLOW_VERB_RE.search(p) for _, p in items)
                if not has_verb:
                    continue
                root_slug = root.strip("/").replace("/", "_") or "root"
                wf_id = f"wf_{host}_{root_slug}"
                # Skip exact duplicates and multi-actor traffic variants (base__actor).
                if wf_id in seen_ids or any(
                    str(sid).startswith(wf_id + "__") for sid in seen_ids
                ):
                    continue
                steps = []
                ep_auth = False
                for ep, path in items:
                    method = (ep.method or "GET").upper()
                    ep_auth = ep_auth or bool(getattr(ep, "auth_required", False))
                    classified = _classify_fields(_extract_endpoint_fields(ep))
                    steps.append({
                        "name": f"{method.lower()}_{path.strip('/').split('/')[-1].replace('-', '_') or 'root'}",
                        "url": ep.url or f"https://{host}{path}",
                        "method": method,
                        "path": path,
                        "feature_key": feature_key_for(method, path),
                        "actor": "primary_agent",
                        "status_code": None,
                        "state_fields": classified["state_fields"],
                        "numeric_fields": classified["numeric_fields"],
                        "owner_fields": classified["owner_fields"],
                    })
                workflow = _build_workflow_dict(
                    wf_id, host, root, steps,
                    actors=sorted({s["actor"] for s in steps}),
                    auth_required=ep_auth,
                    source="ENDPOINT",
                    confidence="MEDIUM",
                )
                seen_ids.add(wf_id)
                result["workflows"].append(workflow)
                result["test_candidates"].extend(_build_candidates(workflow, _FLaw_PLAYBOOK[:2]))
        result["workflows"].sort(key=lambda w: (-w.get("step_count", 0), w.get("workflow_id", "")))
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


# ---------------------------------------------------------------------------
# Persistence + queries (WorkflowRecord)
# ---------------------------------------------------------------------------

def _load_json_list(raw: Any) -> List[Any]:
    if isinstance(raw, list):
        return raw
    try:
        val = json.loads(raw) if raw else []
        return val if isinstance(val, list) else []
    except Exception:
        return []


def _normalize_write_project(project: Any) -> str:
    """Normalizes project names for WorkflowRecord writes; all-like views map to default."""
    clean = str(project or "").strip().lower()
    if clean in _ALL_PROJECT_VIEWS:
        return "default"
    return clean or "default"


def _merge_feature_node_metadata(node: FeatureNode, wf_id: str, wf: Dict[str, Any],
                                 inv_ids: List[str], now: datetime) -> bool:
    try:
        meta = json.loads(node.metadata_json) if node.metadata_json else {}
    except Exception:
        meta = {}
    if not isinstance(meta, dict):
        meta = {}

    def _merge_list(key: str, values: Any) -> None:
        existing = meta.get(key)
        if not isinstance(existing, list):
            existing = []
        merged: List[Any] = []
        seen = set()
        for item in list(existing) + list(values or []):
            if item in (None, ""):
                continue
            marker = json.dumps(item, sort_keys=True, default=str) if isinstance(item, (dict, list)) else str(item)
            if marker in seen:
                continue
            seen.add(marker)
            merged.append(item)
        meta[key] = merged

    _merge_list("workflows", [wf_id])
    _merge_list("roles", wf.get("roles") or [])
    _merge_list("state_fields", wf.get("state_fields") or [])
    _merge_list("numeric_fields", wf.get("numeric_fields") or [])
    _merge_list("owner_fields", wf.get("owner_fields") or [])
    _merge_list("business_entities", wf.get("entities") or [])
    _merge_list("invariants", inv_ids or [])
    new_metadata_json = json.dumps(meta, default=str)
    if new_metadata_json == (node.metadata_json or ""):
        return False
    node.metadata_json = new_metadata_json
    node.updated_at = now
    return True


def sync_workflows(project: str = "default", db=None, limit: int = 1500) -> Dict[str, Any]:
    """Runs inference and upserts persisted WorkflowRecord rows for the project."""
    clean_project = _normalize_write_project(project)
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        inferred = infer_workflow_state_machine(project=clean_project, db=db, limit=limit)
        if inferred.get("status") != "success":
            return {
                "status": inferred.get("status", "error"),
                "project": clean_project,
                "error": inferred.get("error", ""),
                "workflow_count": 0,
                "candidate_count": 0,
                "created": 0,
                "updated": 0,
                "removed": 0,
                "workflows": [],
            }
        workflows = inferred.get("workflows") or []
        all_candidates = inferred.get("test_candidates") or []
        candidates_by_wf: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for cand in all_candidates:
            if isinstance(cand, dict) and cand.get("workflow_id"):
                candidates_by_wf[cand["workflow_id"]].append(cand)

        existing_records = {
            rec.workflow_id: rec
            for rec in db.query(WorkflowRecord).filter(WorkflowRecord.project == clean_project).all()
        }
        now = datetime.now()
        created = 0
        updated = 0
        removed = 0
        seen_ids = set()

        for wf in workflows:
            wf_id = str(wf.get("workflow_id") or "")
            if not wf_id:
                continue
            seen_ids.add(wf_id)
            new_candidates = [dict(c) for c in candidates_by_wf.get(wf_id, [])]
            existing = existing_records.get(wf_id)
            observations_json = "[]"
            if existing is not None:
                observations_json = existing.observations_json or "[]"
                old_by_cid: Dict[str, Dict[str, Any]] = {}
                old_by_mut: Dict[str, Dict[str, Any]] = {}
                for old in _load_json_list(existing.candidates_json):
                    if not isinstance(old, dict):
                        continue
                    if old.get("candidate_id"):
                        old_by_cid[old["candidate_id"]] = old
                    if old.get("mutation"):
                        old_by_mut.setdefault(old["mutation"], old)
                for cand in new_candidates:
                    old = old_by_cid.get(cand.get("candidate_id")) or old_by_mut.get(cand.get("mutation"))
                    if not old:
                        continue
                    for field in ("status", "verdict", "bypass", "evidence_id", "finding_id", "last_tested_at", "attempts"):
                        if field in old:
                            cand[field] = old[field]
            payload = {
                "host": wf.get("host", "") or "",
                "root_path": wf.get("root_path", "") or "",
                "name": wf.get("name", "") or "",
                "steps_json": json.dumps(wf.get("steps") or [], default=str),
                "roles_json": json.dumps(wf.get("roles") or [], default=str),
                "entities_json": json.dumps(wf.get("entities") or [], default=str),
                "state_fields_json": json.dumps(wf.get("state_fields") or [], default=str),
                "numeric_fields_json": json.dumps(wf.get("numeric_fields") or [], default=str),
                "owner_fields_json": json.dumps(wf.get("owner_fields") or [], default=str),
                "invariants_json": json.dumps(wf.get("invariants") or [], default=str),
                "candidates_json": json.dumps(new_candidates, default=str),
                "observations_json": observations_json,
                "confidence": wf.get("confidence", "MEDIUM") or "MEDIUM",
                "source": wf.get("source", "TRAFFIC") or "TRAFFIC",
                "score": int(wf.get("score") or 0),
                "updated_at": now,
            }
            if existing is None:
                rec = WorkflowRecord(project=clean_project, workflow_id=wf_id, **payload)
                db.add(rec)
                existing_records[wf_id] = rec
                created += 1
            else:
                rec = existing
                for k, v in payload.items():
                    setattr(rec, k, v)
                updated += 1
        db.flush()

        # Delete stale records whose workflow no longer appears and have no observations
        for wf_id, rec in list(existing_records.items()):
            if wf_id in seen_ids:
                continue
            if not _load_json_list(rec.observations_json):
                db.delete(rec)
                removed += 1
        db.flush()

        # Enrich matching FeatureNode rows with workflow business context.
        # Preload nodes once per sync (avoid per-step repeated queries).
        feature_nodes_by_key: Dict[str, List[FeatureNode]] = defaultdict(list)
        for fnode in db.query(FeatureNode).filter(FeatureNode.project == clean_project).all():
            if fnode.feature_key:
                feature_nodes_by_key[fnode.feature_key].append(fnode)
        for wf in workflows:
            wf_id = str(wf.get("workflow_id") or "")
            if not wf_id:
                continue
            inv_ids = [
                inv.get("id") for inv in (wf.get("invariants") or [])
                if isinstance(inv, dict) and inv.get("id")
            ]
            for step in wf.get("steps") or []:
                if not isinstance(step, dict):
                    continue
                fkey = step.get("feature_key")
                if not fkey:
                    method = (step.get("method") or "GET").upper()
                    path = normalize_route(step.get("path") or "")
                    fkey = feature_key_for(method, path)
                if not fkey:
                    continue
                for node in feature_nodes_by_key.get(fkey, []):
                    _merge_feature_node_metadata(node, wf_id, wf, inv_ids, now)
        db.commit()

        wf_by_id = {str(w.get("workflow_id")): w for w in workflows}
        recs = (
            db.query(WorkflowRecord)
            .filter(WorkflowRecord.project == clean_project)
            .order_by(WorkflowRecord.score.desc(), WorkflowRecord.workflow_id.asc())
            .all()
        )
        response_workflows: List[Dict[str, Any]] = []
        for rec in recs:
            if rec.workflow_id not in seen_ids:
                continue
            out = rec.to_dict()
            src = wf_by_id.get(rec.workflow_id, {})
            steps = out.get("steps") or []
            out["actors"] = src.get("actors") or sorted({
                s.get("actor") for s in steps
                if isinstance(s, dict) and s.get("actor")
            })
            out["step_count"] = len(steps)
            out["has_state_changing_step"] = bool(src.get(
                "has_state_changing_step",
                any(isinstance(s, dict) and (s.get("method") or "").upper() in _STATE_CHANGING_METHODS for s in steps),
            ))
            out["transactional_verbs"] = src.get("transactional_verbs", [])
            response_workflows.append(out)

        candidate_count = sum(len(w.get("candidates") or []) for w in response_workflows)
        return {
            "status": "success",
            "project": clean_project,
            "workflow_count": len(response_workflows),
            "candidate_count": candidate_count,
            "created": created,
            "updated": updated,
            "removed": removed,
            "workflows": response_workflows,
        }
    except Exception as ex:
        try:
            db.rollback()
        except Exception:
            pass
        logger.warning(f"Workflow sync failed for {clean_project}: {ex}")
        return {
            "status": "error",
            "project": clean_project,
            "error": str(ex),
            "workflow_count": 0,
            "candidate_count": 0,
            "created": 0,
            "updated": 0,
            "removed": 0,
            "workflows": [],
        }
    finally:
        if close_db:
            db.close()


def list_workflows(project: str = "default", db=None) -> List[Dict[str, Any]]:
    """Lists persisted workflows for a project ordered by score desc, workflow_id asc."""
    clean_project = (project or "default").strip().lower()
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        rows = (
            db.query(WorkflowRecord)
            .filter(WorkflowRecord.project == clean_project)
            .order_by(WorkflowRecord.score.desc(), WorkflowRecord.workflow_id.asc())
            .all()
        )
        return [r.to_dict() for r in rows]
    finally:
        if close_db:
            db.close()


def get_workflow(project: str, workflow_id: str, db=None) -> Optional[Dict[str, Any]]:
    """Returns a single persisted workflow dict or None."""
    clean_project = (project or "default").strip().lower()
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        rec = (
            db.query(WorkflowRecord)
            .filter(
                WorkflowRecord.project == clean_project,
                WorkflowRecord.workflow_id == workflow_id,
            )
            .first()
        )
        return rec.to_dict() if rec else None
    finally:
        if close_db:
            db.close()


def ensure_workflows(project: str = "default", db=None) -> int:
    """Ensures workflow records exist for a project with traffic/endpoints; returns count."""
    clean_project = _normalize_write_project(project)
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        count = db.query(WorkflowRecord).filter(WorkflowRecord.project == clean_project).count()
        if count > 0:
            return count
        has_logs = db.query(HttpLog.id).filter(HttpLog.project == clean_project).first() is not None
        has_endpoints = False
        if not has_logs:
            has_endpoints = (
                db.query(TargetEndpoint.id)
                .join(TargetAsset)
                .filter(TargetAsset.project == clean_project)
                .first()
                is not None
            )
        if has_logs or has_endpoints:
            sync_workflows(project=clean_project, db=db)
            count = db.query(WorkflowRecord).filter(WorkflowRecord.project == clean_project).count()
        return count
    finally:
        if close_db:
            db.close()


def record_workflow_observation(project: str, workflow_id: str, mutation: str,
                                outcome: Dict[str, Any], db=None) -> Optional[Dict[str, Any]]:
    """Records a test outcome against a workflow candidate and appends an observation."""
    clean_project = _normalize_write_project(project)
    outcome = outcome if isinstance(outcome, dict) else {}
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        rec = (
            db.query(WorkflowRecord)
            .filter(
                WorkflowRecord.project == clean_project,
                WorkflowRecord.workflow_id == workflow_id,
            )
            .first()
        )
        if rec is None:
            return None

        now = datetime.now()
        now_iso = now.isoformat()
        candidates = _load_json_list(rec.candidates_json)
        mutation_arg = str(mutation or "")
        target_cid = mutation_arg if ":" in mutation_arg else f"{workflow_id}:{mutation_arg}"
        matched: Optional[Dict[str, Any]] = None
        for cand in candidates:
            if not isinstance(cand, dict):
                continue
            cid = str(cand.get("candidate_id") or "")
            mut = str(cand.get("mutation") or "")
            if cid == mutation_arg or cid == target_cid or (mut and mut == mutation_arg):
                matched = cand
                break

        verdict = outcome.get("verdict")
        bypass = outcome.get("bypass")
        verdict_upper = str(verdict).strip().upper() if verdict is not None else ""
        if bypass is True or verdict_upper in ("BYPASS_CONFIRMED", "CONFIRMED", "VERIFIED"):
            new_status = "CONFIRMED"
        elif verdict_upper == "PENDING_APPROVAL":
            new_status = "PENDING_APPROVAL"
        elif verdict_upper in _REFUTED_VERDICTS or (
            bypass is False
            and verdict_upper
            and verdict_upper not in _INCONCLUSIVE_VERDICTS
            and not verdict_upper.startswith("SKIPPED")
        ):
            new_status = "REFUTED"
        else:
            new_status = "NEEDS_REVIEW"

        if matched is not None:
            matched["verdict"] = verdict
            matched["bypass"] = bypass
            matched["evidence_id"] = outcome.get("evidence_id")
            matched["finding_id"] = outcome.get("finding_id")
            matched["last_tested_at"] = now_iso
            try:
                matched["attempts"] = int(matched.get("attempts") or 0) + 1
            except Exception:
                matched["attempts"] = 1
            matched["status"] = new_status

        observations = _load_json_list(rec.observations_json)
        inv_checked = outcome.get("invariants_checked")
        if inv_checked is None:
            inv_checked = []
            if matched is not None and matched.get("invariant"):
                inv_checked = [matched["invariant"]]
        details = outcome.get("details")
        if details is None:
            details = {}
        observation = {
            "mutation": outcome.get("mutation") or (matched.get("mutation") if matched else mutation_arg),
            "verdict": verdict,
            "bypass": bypass,
            "reason": outcome.get("reason", ""),
            "evidence_id": outcome.get("evidence_id"),
            "finding_id": outcome.get("finding_id"),
            "campaign_id": outcome.get("campaign_id"),
            "tested_at": now_iso,
            "invariants_checked": inv_checked,
            "details": details,
        }
        observations.append(observation)
        rec.candidates_json = json.dumps(candidates, default=str)
        rec.observations_json = json.dumps(observations, default=str)
        rec.updated_at = now
        db.commit()
        return rec.to_dict()
    except Exception as ex:
        try:
            db.rollback()
        except Exception:
            pass
        logger.warning(f"Workflow observation failed for {clean_project}/{workflow_id}: {ex}")
        return None
    finally:
        if close_db:
            db.close()
