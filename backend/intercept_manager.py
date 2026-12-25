"""
Proxsynth MCP - Intercept & Scope Guardrail Manager
Manages real-time request traps (breakpoints) and out-of-scope domain boundaries.
"""

import os
import re
import json
import uuid
import asyncio
import fnmatch
import urllib.parse
from datetime import datetime, timezone
from typing import Dict, Any, Optional, Tuple

from sqlalchemy.orm import Session
from backend.database import Project
from backend.security_utils import (
    check_ssrf_safety,
    async_check_ssrf_safety,
    is_loopback_or_unspecified_host,
)

# ==============================================================================
# Intercept Trap State
# ==============================================================================

_intercept_enabled: bool = False
_pending_intercepts: Dict[str, Dict[str, Any]] = {}


def is_intercept_enabled() -> bool:
    return _intercept_enabled


def set_intercept_mode(enabled: bool) -> bool:
    global _intercept_enabled
    _intercept_enabled = enabled
    return _intercept_enabled


def get_intercept_status() -> Dict[str, Any]:
    pending_list = []
    for i_id, item in list(_pending_intercepts.items()):
        req = item["request_data"]
        project = req.get("project", "default") or "default"
        req_headers = req.get("headers", {}) or {}
        req_body = req.get("body", "")
        try:
            from backend.custom_headers import redact_headers, redact_secret_values
            req_headers = redact_headers(project, req_headers)
            req_body = redact_secret_values(project, req_body)
        except Exception:
            pass
        pending_list.append({
            "id": i_id,
            "project": project,
            "method": req.get("method", "GET"),
            "url": req.get("url", ""),
            "headers": req_headers,
            "body": req_body,
            "reasoning": req.get("reasoning", ""),
            "timestamp": item.get("created_at", "")
        })
    return {
        "enabled": _intercept_enabled,
        "pending_count": len(pending_list),
        "pending": pending_list
    }


_REDACTION_SENTINEL = "***"


def _secret_values_for_project(project: str):
    try:
        from backend.custom_headers import _secret_values_for_project as _vals
        return list(_vals(project) or [])
    except Exception:
        return []


def _restore_redacted_placeholders(original_text: str, edited_text: str, secret_values) -> str:
    """Restores ``***`` placeholders in edited text from secret values in original text."""
    if not isinstance(edited_text, str) or _REDACTION_SENTINEL not in edited_text:
        return edited_text
    if not isinstance(original_text, str) or not original_text or not secret_values:
        return edited_text
    try:
        pattern = re.compile("|".join(re.escape(v) for v in secret_values))
        occurrences = [m.group(0) for m in pattern.finditer(original_text)]
    except Exception:
        occurrences = []
    if not occurrences:
        return edited_text
    count = edited_text.count(_REDACTION_SENTINEL)
    if count == len(occurrences):
        parts = edited_text.split(_REDACTION_SENTINEL)
        out = parts[0]
        for val, tail in zip(occurrences, parts[1:]):
            out += val + tail
        return out
    if len(set(occurrences)) == 1:
        return edited_text.replace(_REDACTION_SENTINEL, occurrences[0])
    return edited_text


def reconcile_intercept_modified_data(
    project: str,
    original_request_data: Optional[Dict[str, Any]],
    modified_data: Optional[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    """Reconciles operator edits against the original unredacted trap data.

    The UI receives redacted headers/body via ``/api/intercept/status``. Operators
    may post back the full displayed projection (with ``***`` sentinels) or a
    partial edit. This function treats original unredacted pending data as source
    of truth: redacted projections/sentinels are restored to original values,
    genuine edits override them, edited secrets are honored, and literal redaction
    sentinels are never allowed to reach upstream forwarding.
    """
    if not isinstance(modified_data, dict) or not modified_data:
        return None
    orig = original_request_data if isinstance(original_request_data, dict) else {}
    proj = (project or orig.get("project") or "default").strip().lower() or "default"
    orig_method = str(orig.get("method") or "GET")
    orig_url = str(orig.get("url") or "")
    orig_headers = orig.get("headers") if isinstance(orig.get("headers"), dict) else {}
    orig_body = orig.get("body")
    if orig_body is None:
        orig_body = ""
    elif not isinstance(orig_body, str):
        orig_body = str(orig_body)

    mod_url = str(modified_data.get("url") or orig_url)
    mod_method = str(modified_data.get("method") or orig_method)
    secret_values = _secret_values_for_project(proj)

    try:
        from backend.custom_headers import redact_headers, redact_secret_values, rehydrate_headers
    except Exception:
        redact_headers = None
        redact_secret_values = None
        rehydrate_headers = None

    try:
        redacted_orig_headers = redact_headers(proj, orig_headers, orig_url) if redact_headers else {}
    except Exception:
        redacted_orig_headers = {}
    redacted_low = {str(k).lower(): v for k, v in (redacted_orig_headers or {}).items()}
    orig_low = {str(k).lower(): (k, v) for k, v in orig_headers.items()}

    incoming_headers = modified_data.get("headers", None)
    if not isinstance(incoming_headers, dict):
        result_headers = dict(orig_headers)
    elif not incoming_headers:
        result_headers = {}
    else:
        inc_low = {str(k).lower() for k in incoming_headers.keys()}
        # Frontend sends the full displayed header list (headers_full=True). For
        # API callers without that hint, overlapping names imply a full projection
        # (omitted originals may be intentional removals); disjoint names are
        # treated as additive/partial edits merged over original headers.
        full_projection = bool(modified_data.get("headers_full")) or bool(inc_low & set(orig_low))
        result_headers = {} if full_projection else dict(orig_headers)
        for k, v in incoming_headers.items():
            key = str(k)
            kl = key.lower()
            orig_pair = orig_low.get(kl)
            orig_val = orig_pair[1] if orig_pair is not None else None
            red_display = redacted_low.get(kl, orig_val)
            new_val = v
            if isinstance(v, str) and orig_pair is not None:
                if v == _REDACTION_SENTINEL or (isinstance(red_display, str) and v == red_display):
                    new_val = orig_val
                elif _REDACTION_SENTINEL in v:
                    restored = _restore_redacted_placeholders(str(orig_val), v, secret_values)
                    new_val = orig_val if _REDACTION_SENTINEL in restored else restored
            for old_key in [ek for ek in list(result_headers.keys()) if str(ek).lower() == kl]:
                result_headers.pop(old_key, None)
            result_headers[key] = new_val

    # Rehydrate any remaining project secret sentinel for enabled matching headers
    # (e.g. new secret header line supplied as "***") and drop unresolved sentinels.
    if rehydrate_headers is not None:
        try:
            result_headers = rehydrate_headers(result_headers, proj, mod_url)
        except Exception:
            pass
    final_headers: Dict[str, Any] = {}
    for hk, hv in result_headers.items():
        hk_s = str(hk)
        hv_s = hv if isinstance(hv, str) else str(hv)
        if _REDACTION_SENTINEL in hv_s:
            orig_pair = orig_low.get(hk_s.lower())
            orig_val = orig_pair[1] if orig_pair is not None else None
            if isinstance(orig_val, str) and _REDACTION_SENTINEL not in orig_val:
                final_headers[hk_s] = orig_val
                continue
            # Never forward a literal redaction sentinel upstream.
            continue
        final_headers[hk_s] = hv_s
    result_headers = final_headers

    if "body" not in modified_data or modified_data.get("body") is None:
        result_body = orig_body
    else:
        incoming_body = modified_data.get("body")
        if not isinstance(incoming_body, str):
            incoming_body = str(incoming_body)
        try:
            redacted_orig_body = redact_secret_values(proj, orig_body) if redact_secret_values else orig_body
        except Exception:
            redacted_orig_body = orig_body
        if incoming_body == orig_body or incoming_body == redacted_orig_body:
            result_body = orig_body
        elif _REDACTION_SENTINEL in incoming_body:
            restored = _restore_redacted_placeholders(orig_body, incoming_body, secret_values)
            result_body = orig_body if _REDACTION_SENTINEL in restored else restored
        else:
            result_body = incoming_body

    result = dict(modified_data)
    result["method"] = mod_method
    result["url"] = mod_url
    result["headers"] = result_headers
    result["body"] = result_body
    result.pop("headers_full", None)
    if "project" not in result and orig.get("project"):
        result["project"] = orig.get("project")
    return result


def create_intercept_trap(request_data: Dict[str, Any]) -> Tuple[str, asyncio.Event]:
    """Registers an intercepted request and provides an asyncio.Event to wait on."""
    intercept_id = str(uuid.uuid4())[:8]
    event = asyncio.Event()
    _pending_intercepts[intercept_id] = {
        "event": event,
        "request_data": request_data,
        "decision": "pending",  # "forward", "drop"
        "modified_data": None,
        "created_at": datetime.now().isoformat()
    }
    return intercept_id, event


def resolve_intercept_trap(
    intercept_id: str,
    action: str,
    modified_data: Optional[Dict[str, Any]] = None
) -> bool:
    """Releases a waiting intercept trap with operator decision."""
    if intercept_id not in _pending_intercepts:
        return False

    item = _pending_intercepts[intercept_id]
    act = (action or "").lower()
    item["decision"] = act
    if act == "drop":
        item["modified_data"] = None
    else:
        original = item.get("request_data") if isinstance(item.get("request_data"), dict) else {}
        try:
            item["modified_data"] = reconcile_intercept_modified_data(
                original.get("project") or "default", original, modified_data
            )
        except Exception:
            # Fail safe: forward the original unredacted request rather than risk
            # leaking redaction sentinels upstream.
            item["modified_data"] = None
    item["event"].set()
    return True


def pop_intercept_result(intercept_id: str) -> Optional[Dict[str, Any]]:
    return _pending_intercepts.pop(intercept_id, None)


# ==============================================================================
# Scope & Guardrail Engine
# ==============================================================================

# Curated blacklist of destructive or session-invalidating routes
DANGEROUS_ROUTE_PATTERNS = [
    r"/(?:auth/)?logout(?:\b|/|\?)",
    r"/(?:auth/)?signout(?:\b|/|\?)",
    r"/(?:delete|terminate)[-_](?:account|user)(?:\b|/|\?)",
    r"/reset[-_](?:password|db)(?:\b|/|\?)",
    r"/destroy(?:\b|/|\?)",
    r"/purge(?:\b|/|\?)",
    r"/deactivate(?:\b|/|\?)"
]

def is_dangerous_route(url: str) -> Tuple[bool, Optional[str]]:
    """Checks if a URL targets a destructive or session-terminating route."""
    try:
        parsed = urllib.parse.urlparse(url)
        path = parsed.path or "/"
        for pattern in DANGEROUS_ROUTE_PATTERNS:
            if re.search(pattern, path, re.IGNORECASE):
                return True, f"Dangerous route detected: '{path}' matches blacklist pattern '{pattern}'"
    except Exception:
        pass
    return False, None


def evaluate_scope_url(url: str, scope_data: Optional[Dict[str, Any]]) -> Tuple[bool, Optional[str]]:
    """Evaluates a URL against provided scope rules dict (unit testable without DB)."""
    return _evaluate_scope_rules("test_scope", url, scope_data)


# In-memory TTL cache for project scope rules (5-second cache to prevent DB churn during high-volume fuzzing/agent runs)
_SCOPE_CACHE: Dict[str, Tuple[float, Optional[Dict[str, Any]]]] = {}

def invalidate_scope_cache(project_name: Optional[str] = None):
    if project_name:
        _SCOPE_CACHE.pop(project_name.lower(), None)
    else:
        _SCOPE_CACHE.clear()


def _get_project_scope_data(project_name: str, db: Session) -> Optional[Dict[str, Any]]:
    import time
    now = time.time()
    cache_entry = _SCOPE_CACHE.get(project_name.lower())
    if cache_entry and (now - cache_entry[0] < 5.0):
        return cache_entry[1]

    project = db.query(Project).filter(Project.name == project_name.lower()).first()
    if not project:
        scope_data = None
    else:
        try:
            blocked_list = json.loads(project.blocked_patterns) if project.blocked_patterns else []
        except Exception:
            blocked_list = []
        try:
            allowed_list = json.loads(project.allowed_hosts) if project.allowed_hosts else ["*"]
        except Exception:
            allowed_list = ["*"]
        scope_data = {
            "scope_enabled": bool(project.scope_enabled),
            "allow_internal_networks": bool(getattr(project, "allow_internal_networks", False)),
            "block_dangerous_routes": bool(getattr(project, "block_dangerous_routes", True)),
            "blocked_patterns": blocked_list,
            "allowed_hosts": allowed_list
        }
    _SCOPE_CACHE[project_name.lower()] = (now, scope_data)
    return scope_data


def _is_self_loop(url: str) -> Tuple[bool, Optional[str]]:
    """Prevents recursive infinite proxy loops directed at Proxsynth's own service ports."""
    try:
        parsed = urllib.parse.urlparse(url)
        clean_path = (parsed.path or "").rstrip("/")
        if clean_path in ["/api/health", "/health", "/healthz", "/api/healthz", "/api/info"]:
            return False, None
        hostname = (parsed.hostname or "").strip().strip("[]").rstrip(".").lower()
        if is_loopback_or_unspecified_host(hostname):
            try:
                port = parsed.port or (443 if parsed.scheme == "https" else 80)
            except ValueError:
                port = 443 if parsed.scheme == "https" else 80
            current_proxy_port = int(os.getenv("PROXSYNTH_PROXY_PORT", "8088"))
            backend_url_env = os.getenv("PROXSYNTH_BACKEND_URL", "")
            current_backend_port = int(os.getenv("PROXSYNTH_PORT", "8000"))
            if backend_url_env:
                try:
                    b_parsed = urllib.parse.urlparse(backend_url_env)
                    if b_parsed.port:
                        current_backend_port = b_parsed.port
                except Exception:
                    pass
            if port in [current_proxy_port, current_backend_port]:
                return True, f"Recursive proxy loop blocked: Target points to Proxsynth's own service port ({port})."
    except Exception:
        pass
    return False, None


def _evaluate_scope_rules(project_name: str, url: str, scope_data: Optional[Dict[str, Any]]) -> Tuple[bool, Optional[str]]:
    # If project not found or scope guardrail disabled, permit request immediately
    if not scope_data or not scope_data.get("scope_enabled"):
        return True, None

    try:
        parsed = urllib.parse.urlparse(url)
        host = (parsed.hostname or "").strip().strip("[]").rstrip(".").lower()
        if not host:
            return False, "Malformed target URL: missing hostname"
        full_path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
    except Exception as ex:
        return False, f"Malformed target URL: {str(ex)}"

    # 0. Check Dangerous Route Blacklist (Destructive / Account deletion / Purge routes)
    if scope_data.get("block_dangerous_routes", True):
        is_danger, danger_reason = is_dangerous_route(url)
        if is_danger:
            return False, f"Blocked by guardrail: {danger_reason}"

    # 1. Check Blocked Regex Patterns (Anti-destructive / Out-of-bounds keywords)
    # Host+path canonical URL (no explicit port/userinfo/trailing dot) lets host/path
    # block patterns match even when the request spells a default/explicit port.
    canonical_url = f"{parsed.scheme}://{host}{full_path}" if parsed.scheme else f"{host}{full_path}"
    for pattern in scope_data.get("blocked_patterns", []):
        if not pattern:
            continue
        try:
            regex = re.compile(pattern, re.IGNORECASE)
            if (
                regex.search(full_path)
                or regex.search(url)
                or (canonical_url and regex.search(canonical_url))
            ):
                return False, f"Blocked by guardrail: URL or path matches restricted pattern '{pattern}'"
        except Exception:
            if pattern.lower() in url.lower() or pattern.lower() in canonical_url.lower():
                return False, f"Blocked by guardrail: URL contains restricted keyword '{pattern}'"

    # 2. Check Allowed Hosts (Domain Boundaries)
    raw_allowed = scope_data.get("allowed_hosts", [])
    allowed_list = [h.strip().lower() for h in raw_allowed if h and h.strip()]

    # If allowed_hosts contains "*" or "all", or is empty, all hosts are permitted
    if not allowed_list or "*" in allowed_list or "all" in allowed_list:
        return True, None

    host_allowed = False
    for allowed_pattern in allowed_list:
        if fnmatch.fnmatch(host, allowed_pattern):
            host_allowed = True
            break

    if not host_allowed:
        return False, f"Out of Scope: Host '{host}' is not in allowed target domains {allowed_list} for project '{project_name}'"

    return True, None


def _engagement_scope_gate(project_name: str, url: str) -> Tuple[bool, Optional[str]]:
    """Enforces the unified EngagementScope policy (fail-closed on evaluation errors)."""
    clean_project = (project_name or "default").strip().lower()
    if clean_project in ("", "all", "*", "any", "global"):
        clean_project = "default"
    try:
        from backend.scope_policy import check as _engagement_scope_check
        res = _engagement_scope_check(clean_project, url, "web")
        if not res.get("allowed"):
            return False, res.get("reason") or "Blocked by EngagementScope policy."
    except Exception as ex:
        return False, f"EngagementScope evaluation error: {ex}"
    return True, None


def check_scope(project_name: str, url: str, db: Session) -> Tuple[bool, Optional[str]]:
    """
    Validates whether a URL is within authorized scope (Synchronous).
    - Anti-self-loopback to Proxsynth's own proxy/backend port is always enforced first.
    - Unified EngagementScope (allowed/denied domains, CIDRs, ports, packages, strict mode)
      is enforced for every project regardless of legacy scope_enabled.
    - Legacy project guardrails (scope_enabled, allowed_hosts, blocked_patterns, SSRF) apply
      after the EngagementScope check exactly as before.
    """
    is_loop, loop_reason = _is_self_loop(url)
    if is_loop:
        return False, loop_reason

    es_allowed, es_reason = _engagement_scope_gate(project_name, url)
    if not es_allowed:
        return False, es_reason

    scope_data = _get_project_scope_data(project_name, db)
    # Default: Guardrails OFF unless manually enabled
    if not scope_data or not scope_data.get("scope_enabled", False):
        return True, None

    # Manually enabled scope guardrails
    allow_internal = scope_data.get("allow_internal_networks", True)
    is_safe_ssrf, ssrf_reason = check_ssrf_safety(url, allow_internal=allow_internal)
    if not is_safe_ssrf:
        return False, ssrf_reason

    return _evaluate_scope_rules(project_name, url, scope_data)


async def async_check_scope(project_name: str, url: str, db: Session) -> Tuple[bool, Optional[str]]:
    """
    Asynchronously validates whether a URL is within authorized scope.
    - Anti-self-loopback to Proxsynth's own proxy/backend port is always enforced first.
    - Unified EngagementScope (allowed/denied domains, CIDRs, ports, packages, strict mode)
      is enforced for every project regardless of legacy scope_enabled.
    - Legacy project guardrails (scope_enabled, allowed_hosts, blocked_patterns, SSRF) apply
      after the EngagementScope check exactly as before.
    """
    is_loop, loop_reason = _is_self_loop(url)
    if is_loop:
        return False, loop_reason

    es_allowed, es_reason = _engagement_scope_gate(project_name, url)
    if not es_allowed:
        return False, es_reason

    scope_data = _get_project_scope_data(project_name, db)
    # Default: Guardrails OFF unless manually enabled
    if not scope_data or not scope_data.get("scope_enabled", False):
        return True, None

    # Manually enabled scope guardrails
    allow_internal = scope_data.get("allow_internal_networks", True)
    is_safe_ssrf, ssrf_reason = await async_check_ssrf_safety(url, allow_internal=allow_internal)
    if not is_safe_ssrf:
        return False, ssrf_reason

    return _evaluate_scope_rules(project_name, url, scope_data)

