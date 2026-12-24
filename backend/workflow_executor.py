"""
Proxsynth - Closed-Loop Business-Logic Workflow Executor.

Evaluates workflow mutation candidates deterministically (pure evaluator), executes
them through the workflow engine (fixture or live path), persists hash-verified
evidence + findings, records workflow observations, and plans bizlogic worker tasks.
"""

from __future__ import annotations

import asyncio
import copy
import json
import logging
import re
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

from backend.database import ActiveSession, HttpLog, SessionLocal
from backend.evidence_store import store_blob
from backend.finding_store import record_finding
from backend.workflow_inferer import (
    get_workflow,
    list_workflows,
    record_workflow_observation,
)

logger = logging.getLogger("proxsynth.workflow_executor")

_PLAYBOOK_MUTATIONS = (
    "skip_verification",
    "tamper_amount",
    "replay_final_step",
    "swap_identity",
    "parallel_state_change",
)

_MUTATION_FAMILY_TOKENS = (
    ("skip", ("skip_verification", "skip_step", "skipsteps", "skip_steps", "skip")),
    ("tamper", ("tamper_amount", "numeric_tamper", "tamper")),
    ("swap", ("swap_identity", "role_swap", "swap")),
    ("replay", ("replay_final_step", "replay")),
    ("parallel", ("parallel_state_change", "race", "parallel")),
)

_INVARIANT_PREFS = {
    "skip": ["approval_requires_approver", "transition_order"],
    "tamper": ["non_negative_amount"],
    "swap": ["owner_isolation", "approval_requires_approver"],
    "replay": ["terminal_idempotency"],
    "parallel": ["transition_order", "terminal_idempotency"],
}

_NUMERIC_KEY_RE = re.compile(
    r"(amount|price|total|quantity|qty|discount|cost|fee|balance|credit|tax|limit)",
    re.IGNORECASE,
)
_SKIPABLE_INTERMEDIATE_RE = re.compile(
    r"(approve|approval|verify|verification|confirm|validate|validation|checkout)",
    re.IGNORECASE,
)
_NUMBER_RE = re.compile(r"^-?\d+(?:\.\d+)?$")
# Mirrors backend/workflow_engine.VARIABLE_PATTERN: {{var}} only, no inner whitespace
# (spaced placeholders like "{{ amount }}" are not substituted by the engine).
_PLACEHOLDER_RE = re.compile(r"\{\{([a-zA-Z0-9_\-\.]+)\}\}")


# ---------------------------------------------------------------------------
# Pure evaluator helpers
# ---------------------------------------------------------------------------
def _mutation_family(mutation: Any) -> str:
    low = str(mutation or "").strip().lower()
    if not low:
        return ""
    for family, tokens in _MUTATION_FAMILY_TOKENS:
        if any(tok in low for tok in tokens):
            return family
    return ""


def _is_skipped(step: Dict[str, Any]) -> bool:
    status = str(step.get("status") or "").upper()
    return "SKIPPED" in status or bool(step.get("skipped"))


def _status_code(step: Dict[str, Any]) -> Optional[int]:
    sc = step.get("status_code")
    if isinstance(sc, bool) or sc is None:
        return None
    if isinstance(sc, int):
        return sc
    try:
        return int(sc)
    except Exception:
        return None


def _step_ok(step: Any) -> bool:
    if not isinstance(step, dict):
        return False
    if _is_skipped(step):
        return False
    if "ok" in step:
        return bool(step.get("ok"))
    code = _status_code(step)
    return code is not None and 200 <= code < 400


def _is_4xx(step: Any) -> bool:
    if not isinstance(step, dict):
        return False
    code = _status_code(step)
    return code is not None and 400 <= code <= 499


def _normalize_steps(result: Any) -> List[Dict[str, Any]]:
    if not isinstance(result, dict):
        return []
    raw = result.get("steps")
    if not isinstance(raw, list):
        raw = result.get("results") if isinstance(result.get("results"), list) else []
    skipped_names = result.get("skipped_steps")
    skipped_lower = set()
    if isinstance(skipped_names, (list, tuple, set)):
        skipped_lower = {str(x).strip().lower() for x in skipped_names if str(x or "").strip()}
    out: List[Dict[str, Any]] = []
    for idx, item in enumerate(raw):
        if not isinstance(item, dict):
            continue
        step = dict(item)
        name = step.get("name") or step.get("step_name") or step.get("step") or f"step_{idx + 1}"
        step["name"] = str(name)
        if step.get("status") is not None:
            step["status"] = str(step.get("status"))
        if step["name"].strip().lower() in skipped_lower and not _is_skipped(step):
            step["status"] = "SKIPPED_BY_MUTATION"
        out.append(step)
    return out


def _base_ok(base: Dict[str, Any]) -> bool:
    if not isinstance(base, dict):
        return False
    if isinstance(base.get("all_ok"), bool):
        return base["all_ok"]
    steps = _normalize_steps(base)
    return bool(steps) and all(_step_ok(s) for s in steps)


def _compact_steps(steps: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for s in steps or []:
        item: Dict[str, Any] = {"name": s.get("name")}
        code = _status_code(s)
        if code is not None:
            item["status_code"] = code
        if s.get("status"):
            item["status"] = s.get("status")
        if "ok" in s:
            item["ok"] = bool(s.get("ok"))
        out.append(item)
    return out


def _workflow_invariants(workflow: Optional[Dict[str, Any]]) -> Tuple[List[str], Dict[str, str]]:
    raw = (workflow or {}).get("invariants") if isinstance(workflow, dict) else []
    ids: List[str] = []
    by_hint: Dict[str, str] = {}
    for inv in raw or []:
        if isinstance(inv, dict):
            iid = str(inv.get("id") or "").strip()
            if iid:
                ids.append(iid)
            hint = str(inv.get("mutation_hint") or "").strip()
            if iid and hint:
                by_hint.setdefault(hint.lower(), iid)
                fam = _mutation_family(hint)
                if fam:
                    by_hint.setdefault(f"fam:{fam}", iid)
        else:
            val = str(inv or "").strip()
            if val:
                ids.append(val)
    return ids, by_hint


def _invariant_matches(mutation: Any, workflow: Optional[Dict[str, Any]]) -> Tuple[str, List[str]]:
    family = _mutation_family(mutation)
    ids, by_hint = _workflow_invariants(workflow)
    present = set(ids)
    matched = [i for i in _INVARIANT_PREFS.get(family, []) if i in present]
    if matched:
        return matched[0], matched
    if family and f"fam:{family}" in by_hint:
        iid = by_hint[f"fam:{family}"]
        return iid, [iid]
    low = str(mutation or "").strip().lower()
    for hint, iid in by_hint.items():
        if hint.startswith("fam:") or not hint:
            continue
        if hint in low or low in hint:
            return iid, [iid]
    if ids:
        return ids[0], [ids[0]]
    return "", []


def invariant_match(mutation: Any, workflow: Optional[Dict[str, Any]]) -> str:
    """Returns the primary workflow invariant id matching a mutation (or '')."""
    return _invariant_matches(mutation, workflow)[0]


_invariant_match = invariant_match


def _has_bypass_anomaly(mutated: Dict[str, Any]) -> bool:
    anomalies = mutated.get("anomalies")
    if not isinstance(anomalies, list):
        return False
    for a in anomalies:
        if isinstance(a, dict) and str(a.get("type") or "").upper() == "BUSINESS_LOGIC_BYPASS_CONFIRMED":
            return True
    return False


_REFUTED_VERDICT_VOCAB = {
    "REFUTED", "NOT_VULNERABLE", "FALSE_POSITIVE", "CLEAN", "SAFE", "NEGATIVE",
}
_INCONCLUSIVE_VERDICT_VOCAB = {
    "", "INCONCLUSIVE", "NEEDS_REVIEW", "ERROR", "UNKNOWN", "NONE", "NULL",
}
_CONFIRMED_VERDICT_VOCAB = {
    "BYPASS_CONFIRMED", "CONFIRMED", "VERIFIED", "TRUE_POSITIVE",
}


def _classify_explicit_verdict(value: Any) -> str:
    """Classifies an explicit verdict string using the shared vocabulary.

    Returns "REFUTED", "INCONCLUSIVE", "CONFIRMED", or "" for unknown/empty.
    Explicit verdict vocabulary is checked before reason-text heuristics.
    """
    raw = str(value).strip().upper() if value is not None else ""
    if not raw:
        return ""
    if raw in _REFUTED_VERDICT_VOCAB:
        return "REFUTED"
    if raw in _INCONCLUSIVE_VERDICT_VOCAB or raw.startswith("SKIPPED"):
        return "INCONCLUSIVE"
    if raw in _CONFIRMED_VERDICT_VOCAB:
        return "CONFIRMED"
    return ""


def _refuted_or_inconclusive(reason: str) -> Tuple[str, bool]:
    low = str(reason or "").lower()
    if any(tok in low for tok in ("reject", "refut", "not")):
        return "REFUTED", False
    return "INCONCLUSIVE", False


def evaluate_workflow_mutation(
    mutation: str,
    base_result: Dict[str, Any],
    mutated_result: Dict[str, Any],
    workflow: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Pure deterministic evaluator for a workflow mutation outcome."""
    mutation_str = str(mutation or "")
    base = base_result if isinstance(base_result, dict) else {}
    mutated = mutated_result if isinstance(mutated_result, dict) else {}
    wf = workflow if isinstance(workflow, dict) else {}

    family = _mutation_family(mutation_str)
    base_ok = _base_ok(base)
    base_steps = _normalize_steps(base)
    mutated_steps = _normalize_steps(mutated)
    non_skipped = [s for s in mutated_steps if not _is_skipped(s)]
    invariant, invariants_checked = _invariant_matches(mutation_str, wf)

    if isinstance(mutated.get("all_ok"), bool):
        mutated_ok = bool(mutated.get("all_ok"))
    elif non_skipped:
        mutated_ok = _step_ok(non_skipped[-1])
    else:
        mutated_ok = False

    verdict = "INCONCLUSIVE"
    bypass = False
    reason = ""

    explicit_bypass = mutated.get("bypass")
    explicit_verdict = mutated.get("verdict")
    override_reason = str(mutated.get("reason") or "")

    if isinstance(explicit_bypass, bool):
        if explicit_bypass:
            verdict, bypass = "BYPASS_CONFIRMED", True
            reason = override_reason or "BYPASS_CONFIRMED"
        else:
            ev_upper = str(explicit_verdict).strip().upper() if explicit_verdict is not None else ""
            ev_kind = _classify_explicit_verdict(explicit_verdict)
            if ev_kind == "REFUTED":
                verdict, bypass = "REFUTED", False
                reason = override_reason or "REFUTED"
            elif ev_kind == "INCONCLUSIVE":
                verdict, bypass = "INCONCLUSIVE", False
                reason = override_reason or ev_upper or "INCONCLUSIVE"
            else:
                verdict, bypass = _refuted_or_inconclusive(override_reason)
                reason = override_reason or ("REFUTED" if verdict == "REFUTED" else "INCONCLUSIVE")
    elif explicit_verdict is not None and str(explicit_verdict).strip():
        ev_upper = str(explicit_verdict).strip().upper()
        ev_kind = _classify_explicit_verdict(explicit_verdict)
        if ev_kind == "CONFIRMED":
            verdict, bypass = "BYPASS_CONFIRMED", True
            reason = override_reason or "BYPASS_CONFIRMED"
        elif ev_kind == "REFUTED":
            verdict, bypass = "REFUTED", False
            reason = override_reason or "REFUTED"
        elif ev_kind == "INCONCLUSIVE":
            verdict, bypass = "INCONCLUSIVE", False
            reason = override_reason or ev_upper
        else:
            verdict, bypass = _refuted_or_inconclusive(override_reason)
            reason = override_reason or verdict
    elif _has_bypass_anomaly(mutated):
        if base_ok:
            verdict, bypass = "BYPASS_CONFIRMED", True
            reason = override_reason or "BUSINESS_LOGIC_BYPASS_CONFIRMED"
        else:
            verdict, bypass = "INCONCLUSIVE", False
            reason = "BASE_SEQUENCE_FAILED"
    elif family == "skip":
        if not base_ok:
            reason = "BASE_SEQUENCE_FAILED"
        else:
            skipped = [s for s in mutated_steps if _is_skipped(s)]
            if skipped:
                if non_skipped and _step_ok(non_skipped[-1]):
                    verdict, bypass = "BYPASS_CONFIRMED", True
                    reason = "FINAL_TRANSITION_ACCEPTED_WITH_SKIPPED_STEP"
                elif any(_is_4xx(s) for s in non_skipped):
                    verdict, bypass = "REFUTED", False
                    reason = "SKIPPED_STEP_REQUIRED_ENFORCED"
                else:
                    reason = "SKIPPED_STEP_RESULT_INDETERMINATE"
            elif any(_is_4xx(s) for s in non_skipped):
                verdict, bypass = "REFUTED", False
                reason = "STEP_REJECTED"
            else:
                reason = "NO_SKIPPED_STEP_OBSERVED"
    elif family == "tamper":
        if not base_ok:
            reason = "BASE_SEQUENCE_FAILED"
        elif not mutated_steps:
            reason = "NO_MUTATED_STEPS"
        else:
            target_steps = non_skipped or mutated_steps
            state_changing = [
                s for s in target_steps
                if str(s.get("method") or "").upper() in ("POST", "PUT", "PATCH", "DELETE")
            ]
            target = state_changing[-1] if state_changing else target_steps[-1]
            if _step_ok(target):
                verdict, bypass = "BYPASS_CONFIRMED", True
                reason = "TAMPERED_VALUE_ACCEPTED"
            elif _is_4xx(target) or any(_is_4xx(s) for s in target_steps):
                verdict, bypass = "REFUTED", False
                reason = "TAMPERED_VALUE_REJECTED"
            else:
                reason = "TAMPER_RESULT_INDETERMINATE"
    elif family == "swap":
        if not base_ok:
            reason = "BASE_SEQUENCE_FAILED"
        elif not mutated_steps:
            reason = "NO_MUTATED_STEPS"
        else:
            target = mutated_steps[-1]
            if _step_ok(target):
                verdict, bypass = "BYPASS_CONFIRMED", True
                reason = "IDENTITY_SWAP_ACCEPTED"
            elif _is_4xx(target):
                verdict, bypass = "REFUTED", False
                reason = "IDENTITY_SWAP_REJECTED"
            else:
                reason = "IDENTITY_SWAP_INDETERMINATE"
    elif family == "replay":
        if not base_ok:
            reason = "BASE_SEQUENCE_FAILED"
        elif mutated.get("duplicate_detected") is True:
            verdict, bypass = "REFUTED", False
            reason = "DUPLICATE_REJECTED"
        else:
            if "replay_steps" in mutated:
                replay_raw = mutated.get("replay_steps")
                replay_steps = _normalize_steps({
                    "steps": replay_raw if isinstance(replay_raw, list) else [],
                    "skipped_steps": mutated.get("skipped_steps"),
                })
            else:
                replay_steps = mutated_steps
            if not replay_steps:
                reason = "NO_REPLAY_STEPS"
            elif any(_step_ok(s) for s in replay_steps):
                verdict, bypass = "BYPASS_CONFIRMED", True
                reason = "REPLAY_ACCEPTED_DUPLICATE_STATE_CHANGE"
            elif any(_is_4xx(s) for s in replay_steps):
                verdict, bypass = "REFUTED", False
                reason = "REPLAY_REJECTED"
            else:
                reason = "REPLAY_INDETERMINATE"
    elif family == "parallel":
        if not base_ok:
            reason = "BASE_SEQUENCE_FAILED"
        else:
            if "parallel_results" in mutated:
                raw_parallel = mutated.get("parallel_results")
                par_steps = _normalize_steps({
                    "steps": raw_parallel if isinstance(raw_parallel, list) else [],
                })
            else:
                par_steps = mutated_steps[-2:] if len(mutated_steps) >= 2 else []
            if len(par_steps) < 2:
                reason = "INSUFFICIENT_PARALLEL_STEPS"
            elif sum(1 for s in par_steps if _step_ok(s)) >= 2:
                verdict, bypass = "BYPASS_CONFIRMED", True
                reason = "PARALLEL_TRANSITIONS_ACCEPTED"
            elif any(_is_4xx(s) for s in par_steps):
                verdict, bypass = "REFUTED", False
                reason = "PARALLEL_TRANSITION_REJECTED"
            else:
                reason = "PARALLEL_RESULT_INDETERMINATE"
    else:
        reason = "UNKNOWN_MUTATION"

    details = {
        "base_statuses": _compact_steps(base_steps),
        "mutated_statuses": _compact_steps(mutated_steps),
        "skipped_steps": [s.get("name") for s in mutated_steps if _is_skipped(s)],
        "duplicate_detected": bool(mutated.get("duplicate_detected") is True),
        "parallel_count": len(mutated.get("parallel_results"))
        if isinstance(mutated.get("parallel_results"), list) else 0,
    }

    return {
        "mutation": mutation_str,
        "verdict": verdict,
        "bypass": bool(bypass),
        "reason": reason,
        "invariant": invariant,
        "invariants_checked": invariants_checked,
        "base_ok": bool(base_ok),
        "mutated_ok": bool(mutated_ok),
        "details": details,
    }


# ---------------------------------------------------------------------------
# Fixture / live result synthesis helpers
# ---------------------------------------------------------------------------
def _safe_token(value: Any) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", str(value or "")).strip("._") or "workflow"


def _step_url(step: Dict[str, Any], workflow: Dict[str, Any]) -> str:
    url = str(step.get("url") or "").strip()
    if url:
        return url
    host = str((workflow or {}).get("host") or "").strip()
    path = str(step.get("path") or "/")
    if host:
        return f"https://{host}{path}" if path.startswith("/") else f"https://{host}/{path}"
    return ""


def _is_valid_http_url(url: Any) -> bool:
    raw = str(url or "").strip()
    if not raw:
        return False
    try:
        parsed = urllib.parse.urlparse(raw)
    except Exception:
        return False
    if (parsed.scheme or "").lower() not in ("http", "https"):
        return False
    return bool((parsed.hostname or "").strip())


def _step_label(step: Any, idx: int) -> str:
    if isinstance(step, dict):
        name = step.get("name") or step.get("step_name") or ""
        if str(name).strip():
            return str(name).strip()
    return f"step_{idx + 1}"


def _first_invalid_step_url(steps: List[Dict[str, Any]], workflow: Dict[str, Any]) -> Optional[str]:
    """Returns the label of the first step with an invalid/non-http(s) URL, else None."""
    for idx, step in enumerate(steps or []):
        if not isinstance(step, dict):
            return f"step_{idx + 1}"
        if not _is_valid_http_url(_step_url(step, workflow)):
            return _step_label(step, idx)
    return None


def _fill_default_step_status(steps: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Fixture steps lacking status_code/ok/status default to status_code 200."""
    for step in steps or []:
        if not isinstance(step, dict):
            continue
        if not any(k in step for k in ("status_code", "ok", "status")):
            step["status_code"] = 200
    return steps


def _default_steps(step_refs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for i, ref in enumerate(step_refs or []):
        out.append({
            "name": ref.get("name") or f"step_{i + 1}",
            "status_code": 200,
            "feature_key": ref.get("feature_key") or "",
        })
    return out


def _copy_steps(steps: Any) -> List[Dict[str, Any]]:
    if not isinstance(steps, list):
        return []
    return [dict(s) for s in steps if isinstance(s, dict)]


def _coerce_steps(raw: Any, fallback_steps: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    if not isinstance(raw, list) or not raw:
        return _copy_steps(fallback_steps)
    out: List[Dict[str, Any]] = []
    for i, item in enumerate(raw):
        if isinstance(item, dict):
            d = dict(item)
        elif isinstance(item, str):
            d = {"name": item}
        else:
            continue
        if not d.get("name"):
            if i < len(fallback_steps) and fallback_steps[i].get("name"):
                d["name"] = fallback_steps[i]["name"]
            else:
                d["name"] = f"step_{i + 1}"
        out.append(d)
    return out or _copy_steps(fallback_steps)


def _apply_statuses(steps: List[Dict[str, Any]], statuses: Any) -> List[Dict[str, Any]]:
    if statuses is None:
        return steps

    def _assign(step: Dict[str, Any], val: Any) -> None:
        if val is None:
            return
        if isinstance(val, str) and not _NUMBER_RE.match(val.strip()):
            step["status"] = val
            step.pop("status_code", None)
            return
        try:
            step["status_code"] = int(val)
        except Exception:
            step["status"] = str(val)

    if isinstance(statuses, (list, tuple)):
        for i, step in enumerate(steps):
            if i >= len(statuses):
                break
            _assign(step, statuses[i])
    else:
        for step in steps:
            _assign(step, statuses)
    return steps


def _build_fixture_results(
    workflow: Dict[str, Any],
    step_refs: List[Dict[str, Any]],
    fixture: Any,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    fix = fixture if isinstance(fixture, dict) else {}
    base_defaults = _default_steps(step_refs)

    base_fixture = fix.get("base") if isinstance(fix.get("base"), dict) else None
    if base_fixture is not None:
        base_result = dict(base_fixture)
        if base_result.get("steps"):
            base_result["steps"] = _copy_steps(base_result["steps"])
        else:
            base_result["steps"] = _copy_steps(base_defaults)
    else:
        base_result = {"steps": _copy_steps(base_defaults)}
    _fill_default_step_status(base_result["steps"])

    mutated_fixture = fix.get("mutated") if isinstance(fix.get("mutated"), dict) else None
    if mutated_fixture is not None:
        mutated_result = dict(mutated_fixture)
        if mutated_result.get("steps"):
            mutated_result["steps"] = _copy_steps(mutated_result["steps"])
        else:
            top_statuses = fix.get("mutated_statuses")
            if top_statuses is None:
                top_statuses = fix.get("statuses")
            if top_statuses is not None:
                mutated_result["steps"] = _apply_statuses(
                    _copy_steps(base_result.get("steps") or base_defaults), top_statuses
                )
            else:
                mutated_result["steps"] = _copy_steps(base_result.get("steps") or base_defaults)
        _fill_default_step_status(mutated_result["steps"])
        for key in ("skipped_steps", "duplicate_detected", "reason", "anomalies", "replay_steps", "parallel_results"):
            if key not in mutated_result and key in fix:
                mutated_result[key] = fix[key]
        # Explicit top-level bypass/verdict override always wins, even with base/mutated dicts.
        if isinstance(fix.get("bypass"), bool):
            mutated_result["bypass"] = fix["bypass"]
        if fix.get("verdict") is not None and str(fix.get("verdict")).strip():
            mutated_result["verdict"] = fix["verdict"]
        return base_result, mutated_result

    statuses = fix.get("mutated_statuses")
    if statuses is None:
        statuses = fix.get("statuses")

    has_top_override = isinstance(fix.get("bypass"), bool) or bool(str(fix.get("verdict") or "").strip())
    mutated_result: Dict[str, Any] = {
        "steps": _copy_steps(base_result.get("steps") or base_defaults),
        "anomalies": fix.get("anomalies") if isinstance(fix.get("anomalies"), list) else [],
    }
    if fix.get("reason") is not None:
        mutated_result["reason"] = fix.get("reason")
    if has_top_override:
        if isinstance(fix.get("bypass"), bool):
            mutated_result["bypass"] = fix.get("bypass")
        if fix.get("verdict") is not None:
            mutated_result["verdict"] = fix.get("verdict")

    raw_mutated_steps = fix.get("mutated_steps")
    if raw_mutated_steps:
        mutated_result["steps"] = _coerce_steps(
            raw_mutated_steps, base_result.get("steps") or base_defaults
        )
    if statuses is not None:
        _apply_statuses(mutated_result["steps"], statuses)
    _fill_default_step_status(mutated_result["steps"])
    for key in ("skipped_steps", "duplicate_detected", "replay_steps", "parallel_results"):
        if key in fix and key not in mutated_result:
            mutated_result[key] = fix[key]
    return base_result, mutated_result


# ---------------------------------------------------------------------------
# Live execution path
# ---------------------------------------------------------------------------
def _hydrate_steps(project: str, steps: List[Dict[str, Any]], workflow: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Hydrates workflow steps with headers/body from the latest matching HttpLog."""
    from backend.feature_graph_builder import normalize_route

    host = str((workflow or {}).get("host") or "").strip().lower()
    db = SessionLocal()
    try:
        hydrated: List[Dict[str, Any]] = []
        for idx, step in enumerate(steps or []):
            if not isinstance(step, dict):
                continue
            name = str(step.get("name") or step.get("step_name") or f"step_{idx + 1}")
            method = str(step.get("method") or "GET").upper()
            path = str(step.get("path") or "")
            url = str(step.get("url") or "")
            if not url and host:
                url = f"https://{host}{path}" if path.startswith("/") else f"https://{host}/{path}"
            norm_path = ""
            try:
                if path:
                    norm_path = normalize_route(path)
            except Exception:
                norm_path = ""
            headers: Dict[str, str] = {}
            body = ""
            try:
                q = db.query(HttpLog).filter(HttpLog.project == project, HttpLog.method == method)
                if host:
                    q = q.filter(HttpLog.host == host)
                logs = q.order_by(HttpLog.id.desc()).limit(100).all()

                def _path_match(row: Any) -> bool:
                    lp = str(getattr(row, "path", "") or "")
                    if not lp:
                        try:
                            lp = urllib.parse.urlparse(getattr(row, "url", "") or "").path
                        except Exception:
                            lp = ""
                    if lp and lp == path:
                        return True
                    if norm_path and lp:
                        try:
                            return normalize_route(lp) == norm_path
                        except Exception:
                            return False
                    return False

                match = next((row for row in logs if _path_match(row)), None)
                if match is not None:
                    try:
                        parsed_headers = json.loads(match.request_headers or "{}")
                        if isinstance(parsed_headers, dict):
                            headers = {str(k): str(v) for k, v in parsed_headers.items()}
                    except Exception:
                        headers = {}
                    body = match.request_body or ""
                    if not url and getattr(match, "url", ""):
                        url = str(match.url)
            except Exception:
                pass
            hydrated.append({
                "name": name,
                "method": method,
                "path": path,
                "url": url,
                "feature_key": step.get("feature_key") or "",
                "headers": headers,
                "body": body,
            })
        return hydrated
    finally:
        db.close()


def _normalize_runner_result(raw: Any) -> Dict[str, Any]:
    if not isinstance(raw, dict):
        return {"steps": [], "anomalies": [{"type": "ERROR", "message": str(raw)}], "context_state": {}}
    rows = raw.get("results")
    if not isinstance(rows, list):
        rows = raw.get("steps") if isinstance(raw.get("steps"), list) else []
    steps: List[Dict[str, Any]] = []
    for idx, row in enumerate(rows):
        if not isinstance(row, dict):
            continue
        name = row.get("name") or row.get("step") or row.get("step_name") or f"step_{idx + 1}"
        item: Dict[str, Any] = {"name": str(name)}
        raw_code = row.get("status_code")
        if isinstance(raw_code, int) and not isinstance(raw_code, bool):
            item["status_code"] = raw_code
        elif raw_code is not None:
            try:
                item["status_code"] = int(raw_code)
            except Exception:
                pass
        raw_status = row.get("status")
        if isinstance(raw_status, str) and not raw_status.strip().isdigit():
            item["status"] = raw_status
        if row.get("error"):
            item["error"] = str(row.get("error"))
        steps.append(item)
    return {
        "steps": steps,
        "anomalies": raw.get("anomalies") if isinstance(raw.get("anomalies"), list) else [],
        "context_state": raw.get("context_state") if isinstance(raw.get("context_state"), dict) else {},
    }


def _choose_skip_step(steps: List[Dict[str, Any]]) -> str:
    n = len(steps or [])
    if n == 0:
        return ""
    for idx in range(1, max(1, n - 1)):
        step = steps[idx]
        hay = f"{step.get('name', '')} {step.get('path', '')}"
        if _SKIPABLE_INTERMEDIATE_RE.search(hay):
            return str(step.get("name") or f"step_{idx + 1}")
    idx = min(1, n - 2) if n >= 3 else 0
    idx = max(0, min(idx, n - 1))
    return str(steps[idx].get("name") or f"step_{idx + 1}")


def _is_numberish(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, (int, float)):
        return True
    if isinstance(value, str):
        return bool(_NUMBER_RE.match(value.strip()))
    return False


def _mutate_json_value(obj: Any) -> bool:
    changed = False
    if isinstance(obj, dict):
        for key in list(obj.keys()):
            val = obj[key]
            if _NUMERIC_KEY_RE.search(str(key)) and _is_numberish(val):
                if isinstance(val, (int, float)) and not isinstance(val, bool):
                    obj[key] = -1
                else:
                    obj[key] = "-1"
                changed = True
            elif isinstance(val, (dict, list)):
                if _mutate_json_value(val):
                    changed = True
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, (dict, list)):
                if _mutate_json_value(item):
                    changed = True
    return changed


def _mutate_form_body(body: Any) -> Tuple[Any, bool]:
    if not isinstance(body, str) or "=" not in body or body.lstrip().startswith(("{", "[", "<")):
        return body, False
    try:
        pairs = urllib.parse.parse_qsl(body, keep_blank_values=True)
    except Exception:
        return body, False
    changed = False
    out: List[Tuple[str, str]] = []
    for key, val in pairs:
        if _NUMERIC_KEY_RE.search(str(key)) and _is_numberish(val):
            out.append((key, "-1"))
            changed = True
        else:
            out.append((key, val))
    if not changed:
        return body, False
    return urllib.parse.urlencode(out), True


def _mutate_url_query(url: Any) -> Tuple[Any, bool]:
    if not isinstance(url, str) or not url:
        return url, False
    try:
        parsed = urllib.parse.urlsplit(url)
    except Exception:
        return url, False
    if not parsed.query:
        return url, False
    try:
        pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    except Exception:
        return url, False
    changed = False
    out: List[Tuple[str, str]] = []
    for key, val in pairs:
        if _NUMERIC_KEY_RE.search(str(key)) and _is_numberish(val):
            out.append((key, "-1"))
            changed = True
        else:
            out.append((key, val))
    if not changed:
        return url, False
    new_url = urllib.parse.urlunsplit((
        parsed.scheme, parsed.netloc, parsed.path, urllib.parse.urlencode(out), parsed.fragment,
    ))
    return new_url, True


def _numeric_placeholder_overrides(step: Dict[str, Any]) -> Dict[str, str]:
    overrides: Dict[str, str] = {}
    for field in ("url", "body"):
        val = step.get(field)
        if not isinstance(val, str):
            continue
        for match in _PLACEHOLDER_RE.finditer(val):
            var = match.group(1)
            if _NUMERIC_KEY_RE.search(var):
                overrides[var] = "-1"
    return overrides


def _tamper_one(step: Dict[str, Any]) -> Tuple[Dict[str, Any], bool, Dict[str, str]]:
    new_step = dict(step)
    new_step["headers"] = dict(step.get("headers") or {})
    changed = False
    body = new_step.get("body")
    if isinstance(body, (dict, list)):
        copied = copy.deepcopy(body)
        if _mutate_json_value(copied):
            new_step["body"] = json.dumps(copied)
            changed = True
    elif isinstance(body, str) and body.strip():
        text = body.strip()
        parsed_json = None
        if text.startswith("{") or text.startswith("["):
            try:
                parsed_json = json.loads(text)
            except Exception:
                parsed_json = None
        if parsed_json is not None:
            if _mutate_json_value(parsed_json):
                new_step["body"] = json.dumps(parsed_json)
                changed = True
        else:
            new_body, ch = _mutate_form_body(body)
            if ch:
                new_step["body"] = new_body
                changed = True
    new_url, ch = _mutate_url_query(new_step.get("url"))
    if ch:
        new_step["url"] = new_url
        changed = True
    placeholder_overrides = _numeric_placeholder_overrides(step)
    if placeholder_overrides:
        changed = True
    return new_step, changed, placeholder_overrides


def _load_active_sessions(project: str) -> List[Any]:
    db = SessionLocal()
    try:
        rows = (
            db.query(ActiveSession)
            .filter(ActiveSession.project == project, ActiveSession.is_active == True)  # noqa: E712
            .order_by(ActiveSession.id.asc())
            .all()
        )
        if not rows:
            rows = (
                db.query(ActiveSession)
                .filter(ActiveSession.project == project)
                .order_by(ActiveSession.id.asc())
                .all()
            )
        return rows
    except Exception:
        return []
    finally:
        db.close()


async def _execute_live_mutation(
    project: str,
    steps: List[Dict[str, Any]],
    workflow: Dict[str, Any],
    mutation: str,
    log: Any = None,
) -> Dict[str, Any]:
    from backend.workflow_engine import run_workflow_sequence

    log_obj = log or logger
    family = _mutation_family(mutation)
    forced_reason = ""
    try:
        hydrated = _hydrate_steps(project, steps, workflow)
        if not hydrated:
            return evaluate_workflow_mutation(mutation, {"steps": []}, {"steps": []}, workflow=workflow)
        for idx, hstep in enumerate(hydrated):
            if not _is_valid_http_url(hstep.get("url")):
                return {
                    "status": "DONE",
                    "verdict": "SKIPPED_OUT_OF_SCOPE",
                    "bypass": False,
                    "reason": f"INVALID_STEP_URL:{_step_label(hstep, idx)}",
                    "evidence_id": "",
                    "finding_id": None,
                    "observation_recorded": False,
                }
        tampered_steps: Optional[List[Dict[str, Any]]] = None
        placeholder_overrides: Dict[str, str] = {}
        if family == "tamper":
            tampered_steps = []
            any_changed = False
            for step in hydrated:
                new_step, ch, ph_overrides = _tamper_one(step)
                tampered_steps.append(new_step)
                any_changed = any_changed or ch
                placeholder_overrides.update(ph_overrides)
            if not any_changed:
                # Never re-run an unchanged request as a "tamper" (would fabricate bypass).
                ev = evaluate_workflow_mutation(
                    mutation,
                    {"steps": []},
                    {"steps": [], "anomalies": [{"type": "INCONCLUSIVE", "message": "NO_TAMPERABLE_FIELD"}]},
                    workflow=workflow,
                )
                ev["verdict"] = "INCONCLUSIVE"
                ev["bypass"] = False
                ev["reason"] = "NO_TAMPERABLE_FIELD"
                return ev
        base_raw = await run_workflow_sequence(
            hydrated, mutations={"override_vars": {}}, project=project
        )
        base_result = _normalize_runner_result(base_raw)
        base_context = dict(base_result.get("context_state") or {})
        mutated_result: Dict[str, Any] = {"steps": [], "anomalies": []}

        if family == "skip":
            skip_name = _choose_skip_step(hydrated)
            raw = await run_workflow_sequence(
                hydrated,
                mutations={"skip_steps": [skip_name], "override_vars": base_context},
                project=project,
            )
            mutated_result = _normalize_runner_result(raw)
            log_obj.info(
                "workflow_audit skip mutation workflow=%s skipped=%s",
                workflow.get("workflow_id"), skip_name,
            )
        elif family == "tamper":
            override = dict(base_context)
            override.update(placeholder_overrides)
            raw = await run_workflow_sequence(
                tampered_steps or hydrated, mutations={"override_vars": override}, project=project
            )
            mutated_result = _normalize_runner_result(raw)
        elif family == "swap":
            sessions = _load_active_sessions(project)
            chosen = None
            if len(sessions) >= 2:
                first_role = str(getattr(sessions[0], "identity_role", "") or "primary").lower()
                for row in sessions[1:]:
                    role = str(getattr(row, "identity_role", "") or "").lower()
                    if role not in ("primary", "", first_role):
                        chosen = row
                        break
                if chosen is None:
                    chosen = sessions[1]
            elif len(sessions) == 1:
                role = str(getattr(sessions[0], "identity_role", "") or "").lower()
                if role not in ("primary", ""):
                    chosen = sessions[0]
            swap_headers: Dict[str, str] = {}
            identity_label = "anonymous"
            if chosen is not None:
                identity_label = str(getattr(chosen, "identity_role", "") or "secondary")
                try:
                    state = chosen.get_decrypted_state() or {}
                    cookies = state.get("cookies") or []
                    pairs: List[str] = []
                    for cookie in cookies:
                        if isinstance(cookie, dict) and cookie.get("name") is not None and cookie.get("value") is not None:
                            pairs.append(f"{cookie.get('name')}={cookie.get('value')}")
                    if pairs:
                        swap_headers["Cookie"] = "; ".join(pairs)
                    bearer = state.get("bearer_token")
                    auth_headers = state.get("auth_headers")
                    if not bearer and isinstance(auth_headers, dict):
                        bearer = auth_headers.get("Authorization") or auth_headers.get("authorization")
                    if bearer:
                        swap_headers["Authorization"] = str(bearer)
                except Exception:
                    swap_headers = {}
            if swap_headers:
                swapped_steps: List[Dict[str, Any]] = []
                for step in hydrated:
                    new_step = dict(step)
                    hdrs = dict(step.get("headers") or {})
                    for key in list(hdrs.keys()):
                        if str(key).lower() in ("authorization", "cookie"):
                            hdrs.pop(key, None)
                    hdrs.update(swap_headers)
                    new_step["headers"] = hdrs
                    swapped_steps.append(new_step)
                raw = await run_workflow_sequence(
                    swapped_steps, mutations={"override_vars": base_context}, project=project
                )
                mutated_result = _normalize_runner_result(raw)
                log_obj.info(
                    "workflow_audit swap mutation workflow=%s identity=%s",
                    workflow.get("workflow_id"), _safe_token(identity_label),
                )
            elif chosen is not None:
                # A chosen session with no cookies/bearer must not silently fall back to
                # anonymous stripping; fail closed with an explicit inconclusive marker.
                forced_reason = "NO_SESSION_CREDENTIALS"
                mutated_result = {
                    "steps": [],
                    "anomalies": [{"type": "INCONCLUSIVE", "message": "NO_SESSION_CREDENTIALS"}],
                }
                log_obj.info(
                    "workflow_audit swap mutation workflow=%s identity=%s inconclusive=NO_SESSION_CREDENTIALS",
                    workflow.get("workflow_id"), _safe_token(identity_label),
                )
            else:
                anonymous_steps: List[Dict[str, Any]] = []
                stripped_any = False
                for step in hydrated:
                    new_step = dict(step)
                    hdrs = dict(step.get("headers") or {})
                    filtered = {
                        k: v for k, v in hdrs.items()
                        if str(k).lower() not in ("authorization", "cookie")
                    }
                    if len(filtered) != len(hdrs):
                        stripped_any = True
                    new_step["headers"] = filtered
                    anonymous_steps.append(new_step)
                if stripped_any:
                    raw = await run_workflow_sequence(
                        anonymous_steps, mutations={"override_vars": base_context}, project=project
                    )
                    mutated_result = _normalize_runner_result(raw)
                else:
                    mutated_result = {
                        "steps": [],
                        "anomalies": [{"type": "INCONCLUSIVE", "message": "NO_ALTERNATE_IDENTITY"}],
                    }
        elif family == "replay":
            last_step = hydrated[-1]
            raw = await run_workflow_sequence(
                [last_step], mutations={"override_vars": base_context}, project=project
            )
            replay_norm = _normalize_runner_result(raw)
            replay_steps_payload = list(replay_norm.get("steps") or [])
            mutated_result = {
                "steps": replay_steps_payload,
                "replay_steps": replay_steps_payload,
                "anomalies": list(replay_norm.get("anomalies") or []),
                "context_state": replay_norm.get("context_state") or {},
            }
        elif family == "parallel":
            last_step = hydrated[-1]

            async def _run_parallel() -> Dict[str, Any]:
                try:
                    r = await run_workflow_sequence(
                        [last_step], mutations={"override_vars": base_context}, project=project
                    )
                    return _normalize_runner_result(r)
                except Exception as ex:
                    return {"steps": [], "anomalies": [{"type": "ERROR", "message": str(ex)}], "context_state": {}}

            r1, r2 = await asyncio.gather(_run_parallel(), _run_parallel())
            parallel_steps = list(r1.get("steps") or []) + list(r2.get("steps") or [])
            mutated_result = {
                "steps": parallel_steps,
                "parallel_results": parallel_steps,
                "anomalies": list(r1.get("anomalies") or []) + list(r2.get("anomalies") or []),
                "context_state": base_context,
            }
        else:
            mutated_result = {
                "steps": [],
                "anomalies": [{"type": "ERROR", "message": f"UNSUPPORTED_MUTATION:{mutation}"}],
            }
        ev = evaluate_workflow_mutation(mutation, base_result, mutated_result, workflow=workflow)
        if forced_reason and str(ev.get("reason") or "") == "NO_MUTATED_STEPS":
            ev["verdict"] = "INCONCLUSIVE"
            ev["bypass"] = False
            ev["reason"] = forced_reason
        return ev
    except Exception as ex:
        log_obj.warning(
            "workflow_executor live mutation failed for %s: %s",
            workflow.get("workflow_id"), ex,
        )
        err = {"steps": [], "anomalies": [{"type": "ERROR", "message": str(ex)}]}
        return evaluate_workflow_mutation(mutation, err, err, workflow=workflow)


# ---------------------------------------------------------------------------
# Async executor
# ---------------------------------------------------------------------------
def _find_candidate(workflow: Dict[str, Any], mutation: str) -> Optional[Dict[str, Any]]:
    cands = [c for c in ((workflow or {}).get("candidates") or []) if isinstance(c, dict)]
    target = str(mutation or "")
    low = target.lower()
    wf_id = str((workflow or {}).get("workflow_id") or "")
    for cand in cands:
        cid = str(cand.get("candidate_id") or "")
        mut = str(cand.get("mutation") or "")
        if cid == target or cid == f"{wf_id}:{target}" or mut.lower() == low:
            return cand
    family = _mutation_family(target)
    if family:
        for cand in cands:
            if _mutation_family(cand.get("mutation")) == family:
                return cand
    return None


def _compact_feature_steps(steps: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for step in steps or []:
        out.append({
            "feature_key": step.get("feature_key"),
            "name": step.get("name"),
            "method": step.get("method"),
            "path": step.get("path"),
        })
    return out


async def run_workflow_audit(
    project: str,
    workflow_id: str,
    mutation: str,
    campaign_id: str = "",
    fixture: Optional[Dict[str, Any]] = None,
    max_steps: int = 12,
) -> Dict[str, Any]:
    clean_proj = (project or "default").strip().lower() or "default"
    workflow = get_workflow(clean_proj, workflow_id)
    if not workflow:
        return {
            "status": "ERROR",
            "error": "WORKFLOW_NOT_FOUND",
            "workflow_id": workflow_id,
            "mutation": mutation,
        }

    try:
        max_n = max(1, int(max_steps or 12))
    except Exception:
        max_n = 12
    steps = [s for s in (workflow.get("steps") or []) if isinstance(s, dict)][:max_n]
    step_refs = [
        {
            "name": s.get("name") or s.get("step_name") or "",
            "method": s.get("method") or "",
            "path": s.get("path") or "",
            "feature_key": s.get("feature_key") or "",
            "url": s.get("url") or "",
        }
        for s in steps
    ]
    candidate = _find_candidate(workflow, mutation)
    severity = str((candidate or {}).get("severity") or "HIGH").upper()

    # Fail closed on empty/relative/unparseable step URLs before scope/HITL/execution.
    invalid_step = _first_invalid_step_url(steps, workflow)
    if invalid_step:
        return {
            "status": "DONE",
            "workflow_id": workflow_id,
            "mutation": mutation,
            "verdict": "SKIPPED_OUT_OF_SCOPE",
            "bypass": False,
            "reason": f"INVALID_STEP_URL:{invalid_step}",
            "evidence_id": "",
            "finding_id": None,
            "observation_recorded": False,
        }

    # Scope guard: every step URL must be authorized before any action/observation.
    from backend import scope_policy
    for step in steps:
        url = _step_url(step, workflow)
        port = None
        try:
            port = urllib.parse.urlparse(url).port
        except Exception:
            port = None
        decision = scope_policy.check(clean_proj, url, "workflow_audit", port=port)
        if not decision.get("allowed"):
            return {
                "status": "DONE",
                "workflow_id": workflow_id,
                "mutation": mutation,
                "verdict": "SKIPPED_OUT_OF_SCOPE",
                "bypass": False,
                "reason": decision.get("reason") or "OUT_OF_SCOPE",
                "evidence_id": "",
                "finding_id": None,
                "observation_recorded": False,
            }

    target_host = str(workflow.get("host") or "").strip().lower()
    if not target_host:
        for step in steps:
            url = _step_url(step, workflow)
            try:
                target_host = (urllib.parse.urlparse(url).hostname or "").lower()
            except Exception:
                target_host = ""
            if target_host:
                break

    # HITL gate (live path only; fixture runs are deterministic/offline).
    if fixture is None:
        from backend import hitl
        gate_details = {
            "workflow_id": workflow_id,
            "mutation": mutation,
            "steps": [[s.get("method"), s.get("path")] for s in steps],
        }
        try:
            gate_res = hitl.gate(
                clean_proj,
                "workflow_audit",
                target_host,
                gate_details,
                campaign_id=campaign_id,
                risk_level="HIGH",
                fixture=False,
            )
        except Exception as ex:
            gate_res = {"approved": False, "reason": f"HITL_GATE_ERROR: {ex}", "status": "PENDING_APPROVAL", "request_id": ""}
        if not gate_res.get("approved"):
            reason = str(gate_res.get("reason") or "HITL_APPROVAL_REQUIRED")
            hitl_request_id = str(gate_res.get("request_id") or "")
            gate_status = str(gate_res.get("status") or "PENDING_APPROVAL")
            compact_steps = _compact_feature_steps(steps)
            outcome = {
                "verdict": "PENDING_APPROVAL",
                "bypass": False,
                "reason": reason,
                "evidence_id": "",
                "finding_id": "",
                "campaign_id": campaign_id,
                "steps": compact_steps,
                "details": {
                    "hitl_request_id": hitl_request_id,
                    "status": gate_status,
                    "steps": compact_steps,
                },
            }
            updated = record_workflow_observation(clean_proj, workflow_id, mutation, outcome)
            return {
                "status": "DONE",
                "workflow_id": workflow_id,
                "mutation": mutation,
                "verdict": "PENDING_APPROVAL",
                "bypass": False,
                "reason": reason,
                "invariant": str((candidate or {}).get("invariant") or ""),
                "evidence_id": "",
                "finding_id": None,
                "observation_recorded": bool(updated),
                "hitl_request_id": hitl_request_id,
                "severity": severity,
            }

    # Evaluate fixture or live mutation.
    if fixture is not None:
        base_result, mutated_result = _build_fixture_results(workflow, step_refs, fixture)
        eval_result = evaluate_workflow_mutation(
            mutation, base_result, mutated_result, workflow=workflow
        )
    else:
        live_result = await _execute_live_mutation(clean_proj, steps, workflow, mutation, logger)
        if (
            isinstance(live_result, dict)
            and str(live_result.get("verdict") or "").upper() == "SKIPPED_OUT_OF_SCOPE"
        ):
            return {
                "status": "DONE",
                "workflow_id": workflow_id,
                "mutation": mutation,
                "verdict": "SKIPPED_OUT_OF_SCOPE",
                "bypass": False,
                "reason": str(live_result.get("reason") or "INVALID_STEP_URL"),
                "evidence_id": "",
                "finding_id": None,
                "observation_recorded": False,
            }
        if isinstance(live_result, dict) and "verdict" in live_result and "details" in live_result:
            eval_result = live_result
        elif isinstance(live_result, dict) and ("base" in live_result or "mutated" in live_result):
            eval_result = evaluate_workflow_mutation(
                mutation, live_result.get("base") or {}, live_result.get("mutated") or {},
                workflow=workflow,
            )
        elif isinstance(live_result, dict):
            eval_result = live_result
        else:
            eval_result = evaluate_workflow_mutation(mutation, {}, {}, workflow=workflow)

    verdict = str(eval_result.get("verdict") or "INCONCLUSIVE").upper()
    if verdict not in ("BYPASS_CONFIRMED", "REFUTED", "INCONCLUSIVE"):
        verdict = "INCONCLUSIVE"
    bypass = bool(eval_result.get("bypass"))
    if verdict != "BYPASS_CONFIRMED":
        bypass = False
    reason = str(eval_result.get("reason") or "")
    invariant = str(eval_result.get("invariant") or (candidate or {}).get("invariant") or "")
    invariants_checked = eval_result.get("invariants_checked")
    if not isinstance(invariants_checked, list):
        invariants_checked = [invariant] if invariant else []
    details = eval_result.get("details") if isinstance(eval_result.get("details"), dict) else {}

    host = str(workflow.get("host") or "")
    root_path = str(workflow.get("root_path") or "")
    candidate = _find_candidate(workflow, mutation) or candidate
    severity = str((candidate or {}).get("severity") or severity or "HIGH").upper()

    # Redacted evidence artifact (no secrets/cookies/headers).
    payload = {
        "workflow_id": workflow_id,
        "project": clean_proj,
        "mutation": mutation,
        "verdict": verdict,
        "bypass": bool(bypass),
        "reason": reason,
        "invariant": invariant,
        "host": host,
        "root_path": root_path,
        "step_refs": step_refs,
        "base_statuses": details.get("base_statuses") or [],
        "mutated_statuses": details.get("mutated_statuses") or [],
        "details": details,
    }
    summary = {
        "verified": bool(bypass),
        "vulnerable": bool(bypass),
        "verdict": "VERIFIED" if bypass else ("REFUTED" if verdict == "REFUTED" else "INCONCLUSIVE"),
        "bypass": bool(bypass),
        "mutation": mutation,
        "workflow_id": workflow_id,
        "reason": reason,
        "category": "BUSINESS_LOGIC",
    }
    ev_id = ""
    try:
        ev = store_blob(
            clean_proj,
            kind="TOOL_OUTPUT",
            content=json.dumps(payload, default=str),
            filename=f"workflow_{_safe_token(workflow_id)}_{_safe_token(mutation)}.json",
            campaign_id=campaign_id or "",
            platform="WEB",
            target_ref=host or workflow_id,
            summary=summary,
            raw_excerpt=json.dumps(details, default=str)[:4000],
            tool="workflow_auditor",
            tool_version="1.0",
            created_by="workflow_executor",
        )
        ev_id = str((ev or {}).get("evidence_id") or "")
    except Exception as ex:
        logger.warning("workflow_executor evidence store failed: %s", ex)

    if not ev_id:
        # Fail closed: never create an unbacked finding / confirmed candidate.
        logger.error(
            "workflow_executor evidence storage failed for %s/%s; failing closed",
            workflow_id, mutation,
        )
        return {
            "status": "ERROR",
            "error": "EVIDENCE_STORE_FAILED",
            "workflow_id": workflow_id,
            "mutation": mutation,
            "verdict": "INCONCLUSIVE",
            "bypass": False,
            "reason": "EVIDENCE_STORE_FAILED",
            "invariant": invariant,
            "evidence_id": "",
            "finding_id": None,
            "observation_recorded": False,
            "severity": severity,
        }

    finding_id: Optional[int] = None
    if verdict == "BYPASS_CONFIRMED" and bypass:
        try:
            rec = record_finding(
                clean_proj,
                title=(
                    f"Business logic flaw: {mutation.replace('_', ' ')} on "
                    f"{root_path or host or workflow_id}"
                ),
                severity=severity or "HIGH",
                category="BUSINESS_LOGIC",
                platform="WEB",
                evidence_id=ev_id,
                evidence_text=f"Business logic bypass confirmed via {mutation}: {reason}",
                description=(
                    f"Workflow {workflow_id} ({host}{root_path}) invariant {invariant} "
                    f"violated by mutation {mutation}."
                ),
                remediation=(
                    "Enforce server-side state machine transitions, authorization/role checks, "
                    "value invariants, and idempotency on terminal actions."
                ),
                control_ref="CWE-840",
            )
            if isinstance(rec, dict):
                if rec.get("status") == "created" and isinstance(rec.get("finding"), dict):
                    finding_id = rec["finding"].get("id")
                elif isinstance(rec.get("finding"), dict):
                    finding_id = rec["finding"].get("id")
            if finding_id is not None:
                try:
                    from backend.oracles.registry import verify_finding
                    verify_finding(finding_id=finding_id)
                except Exception as ex:
                    logger.warning("workflow_executor finding verification failed: %s", ex)
        except Exception as ex:
            logger.warning("workflow_executor finding record failed: %s", ex)

    obs_steps = _compact_feature_steps(steps)
    obs_details = dict(details)
    obs_details["steps"] = obs_steps
    outcome = {
        "verdict": verdict,
        "bypass": bypass,
        "reason": reason,
        "evidence_id": ev_id,
        "finding_id": finding_id or "",
        "campaign_id": campaign_id,
        "invariants_checked": invariants_checked,
        "steps": obs_steps,
        "details": obs_details,
    }
    try:
        updated_record = record_workflow_observation(clean_proj, workflow_id, mutation, outcome)
    except Exception as ex:
        logger.warning("workflow_executor observation record failed: %s", ex)
        updated_record = None

    return {
        "status": "DONE",
        "workflow_id": workflow_id,
        "mutation": mutation,
        "verdict": verdict,
        "bypass": bool(bypass),
        "reason": reason,
        "invariant": invariant,
        "evidence_id": ev_id,
        "finding_id": finding_id or None,
        "observation_recorded": bool(updated_record),
        "severity": severity,
    }


# ---------------------------------------------------------------------------
# Planner helper
# ---------------------------------------------------------------------------
def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except Exception:
        return default


def plan_bizlogic_task_specs(project: str, max_candidates: int = 8) -> List[Dict[str, Any]]:
    """Builds dedupe-safe bizlogic task specs from persisted pending workflow candidates."""
    try:
        limit = max(0, int(max_candidates))
    except Exception:
        limit = 8
    if limit <= 0:
        return []
    clean_proj = (project or "default").strip().lower() or "default"
    try:
        workflows = list_workflows(clean_proj) or []
    except Exception:
        return []
    workflows = [w for w in workflows if isinstance(w, dict)]
    workflows.sort(key=lambda w: (-_safe_int(w.get("score")), str(w.get("workflow_id") or "")))
    valid = set(_PLAYBOOK_MUTATIONS)
    entries: List[Tuple[Dict[str, Any], Dict[str, Any], int, str]] = []
    for wf in workflows:
        wf_id = str(wf.get("workflow_id") or "")
        score = _safe_int(wf.get("score"))
        for cand in wf.get("candidates") or []:
            if not isinstance(cand, dict):
                continue
            status = str(cand.get("status") or "PENDING").strip().upper()
            if status in ("CONFIRMED", "REFUTED"):
                continue
            mutation = str(cand.get("mutation") or "").strip()
            if mutation not in valid:
                continue
            entries.append((wf, cand, score, wf_id))
    entries.sort(
        key=lambda e: (
            -e[2],
            -_safe_int(e[1].get("priority")),
            e[3],
            str(e[1].get("candidate_id") or ""),
        )
    )
    specs: List[Dict[str, Any]] = []
    for wf, cand, score, wf_id in entries[:limit]:
        mutation = str(cand.get("mutation") or "").strip()
        host = str(cand.get("host") or wf.get("host") or "")
        root_path = str(cand.get("root_path") or wf.get("root_path") or "")
        cid = str(cand.get("candidate_id") or f"{wf_id}:{mutation}")
        reason = str(cand.get("reason") or "")
        invariant = str(cand.get("invariant") or "")
        severity = str(cand.get("severity") or "HIGH")
        target_url = str(cand.get("target_url") or "")
        feature_key = str(cand.get("feature_key") or "")
        priority = int(min(95, 55 + _safe_int(cand.get("priority")) // 4 + (10 if score >= 65 else 0)))
        objective = (
            f"Test {mutation.replace('_', ' ')} business-logic mutation against workflow {wf_id} "
            f"on {host}{root_path}: {reason or 'validate workflow invariant'}."
        )
        specs.append({
            "role": f"bizlogic:{mutation}",
            "objective": objective,
            "dedupe_key": f"bizlogic:{wf_id}:{mutation}",
            "priority": priority,
            "inputs": {
                "kind": "bizlogic",
                "workflow_id": wf_id,
                "mutation": mutation,
                "candidate_id": cid,
                "host": host,
                "root_path": root_path,
                "reason": reason,
                "invariant": invariant,
                "severity": severity,
                "target_url": target_url,
                "feature_key": feature_key,
            },
        })
    return specs
