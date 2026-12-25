"""
PROXSYNTH — Autonomous Vulnerability Verification Gate (Zero-False-Positive Filter)
Acts as a unified deterministic gatekeeper. Automatically verifies suspected
vulnerabilities using specialized oracles (Headless Chromium DOM sandbox,
3-Point Differential Timing/Boolean Oracle, OAST Event Poller, and Role Shadow Replay)
before marking them as confirmed in the findings ledger.

Truthfulness contract:
  * A bare HTTP 200 is never proof of exploitability.
  * Each vulnerability class dispatches to a dedicated oracle that either observes
    concrete exploitation evidence or returns FALSE_POSITIVE / MANUAL_REVIEW_REQUIRED.
  * Structured verification context (parameter, payload, request snapshot, raw oracle
    metadata) is persisted on the Finding row for auditability/replay.
"""

import json
import logging
import re
import urllib.parse
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple
import httpx

from backend.database import SessionLocal, Finding, HttpLog
from backend.scoped_http import assert_probe_allowed, ScopeBlockedError

logger = logging.getLogger("proxynth.verification_gate")

_DEFAULT_XSS_PAYLOAD = "<script>alert(1)</script>"


# ==============================================================================
# Small parsing / normalization helpers
# ==============================================================================

def _safe_json(raw: Any, default: Any = None) -> Any:
    if raw is None:
        return default
    if isinstance(raw, (dict, list)):
        return raw
    try:
        return json.loads(raw)
    except Exception:
        return default


def _parse_request_headers(log: Optional[HttpLog]) -> Dict[str, str]:
    if not log or not log.request_headers:
        return {}
    data = _safe_json(log.request_headers, {})
    if isinstance(data, dict):
        hdrs = {str(k): str(v) for k, v in data.items()}
        try:
            from backend.custom_headers import apply_custom_headers
            proj = getattr(log, "project", "") or "default"
            url = getattr(log, "url", "") or ""
            hdrs = {str(k): str(v) for k, v in apply_custom_headers(hdrs, proj, url).items()}
        except Exception:
            pass
        return hdrs
    return {}


def _first_query_param(url: str) -> Optional[str]:
    try:
        parsed = urllib.parse.urlparse(url or "")
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        for key in qs:
            return key
    except Exception:
        pass
    return None


def _first_body_param(log: Optional[HttpLog]) -> Tuple[Optional[str], str]:
    """Returns (param_name, param_type) for the first field in the request body."""
    if not log or not log.request_body or not log.request_body.strip():
        return None, "query"
    body = log.request_body
    headers = _parse_request_headers(log)
    ct = (headers.get("Content-Type") or headers.get("content-type") or "").lower()
    stripped = body.strip()
    if "json" in ct or stripped.startswith("{") or stripped.startswith("["):
        data = _safe_json(body, None)
        if isinstance(data, dict):
            for key in data:
                return str(key), "json"
    if "form" in ct or "=" in body:
        pairs = urllib.parse.parse_qsl(body, keep_blank_values=True)
        if pairs:
            return pairs[0][0], "form"
    return None, "query"


def _extract_param(finding: Optional[Finding], log: Optional[HttpLog], evidence: str) -> Optional[str]:
    if finding is not None and finding.parameter:
        return finding.parameter
    ev = evidence or ""
    for pattern in (
        r"[Pp]arameter\s+['\"`]([^'\"`]+)['\"`]",
        r"[Pp]aram(?:eter)?\s*[:=]\s*['\"]?([A-Za-z0-9_\-\[\]\.]+)",
    ):
        m = re.search(pattern, ev)
        if m:
            return m.group(1)
    if log is not None:
        qp = _first_query_param(log.url)
        if qp:
            return qp
        bp, _ = _first_body_param(log)
        if bp:
            return bp
    return None


def _param_type(url: str, log: Optional[HttpLog], param: Optional[str]) -> str:
    if not param:
        return "query"
    try:
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(url or "").query, keep_blank_values=True)
        if param in qs:
            return "query"
    except Exception:
        pass
    if log is not None:
        bp, btype = _first_body_param(log)
        if bp == param:
            return btype
    return "query"


def _extract_payload_from_evidence(evidence: str) -> Optional[str]:
    ev = evidence or ""
    patterns = (
        r"<script[^>]*>.*?</script>",
        r"<[a-zA-Z][^>]*\bon\w+\s*=\s*['\"][^'\"]+['\"][^>]*>",
        r"javascript:[^\s'\"<>]+",
        r"\{\{[^}]+\}\}",
    )
    for pat in patterns:
        m = re.search(pat, ev, re.IGNORECASE | re.DOTALL)
        if m:
            return m.group(0)[:500]
    return None


def _inject_into_body(method: str, body: str, param: str, payload: str) -> str:
    body = body or ""
    stripped = body.strip()
    if stripped.startswith("{"):
        data = _safe_json(stripped, None)
        if isinstance(data, dict):
            mutated = dict(data)
            mutated[param] = payload
            return json.dumps(mutated)
    pairs = urllib.parse.parse_qsl(body, keep_blank_values=True)
    if pairs:
        data = dict(pairs)
        data[param] = payload
        return urllib.parse.urlencode(data)
    return urllib.parse.urlencode({param: payload})


def _status_for_verdict(verdict: str) -> str:
    if verdict == "VERIFIED_EXPLOITABLE":
        return "VERIFIED_BY_ORACLE"
    if verdict == "FALSE_POSITIVE":
        return "FALSE_POSITIVE"
    if verdict == "MANUAL_REVIEW_REQUIRED":
        return "MANUAL_REVIEW_REQUIRED"
    return "UNVERIFIED"


def _request_snapshot(log: Optional[HttpLog], finding: Optional[Finding], url: str) -> Dict[str, Any]:
    if log is not None:
        return {
            "method": log.method or "GET",
            "url": log.url or url,
            "headers": _parse_request_headers(log),
            "body": log.request_body or "",
            "status_code": log.status_code,
        }
    if finding is not None and finding.request_snapshot:
        snap = _safe_json(finding.request_snapshot, None)
        if isinstance(snap, dict):
            return snap
    return {"method": "GET", "url": url, "headers": {}, "body": ""}


def _extract_res_id(url: str, body: str) -> str:
    try:
        from backend.bola_matrix import (
            _RESOURCE_ID_PATH_REGEX,
            _RESOURCE_ID_PARAM_REGEX,
            _extract_json_body_id,
        )
    except Exception:
        return ""
    parsed = urllib.parse.urlparse(url or "")
    m = _RESOURCE_ID_PATH_REGEX.search(parsed.path or "")
    if m:
        return m.group(2)
    if parsed.query:
        m = _RESOURCE_ID_PARAM_REGEX.search(parsed.query)
        if m:
            return m.group(2)
    if body:
        try:
            return _extract_json_body_id(body) or ""
        except Exception:
            return ""
    return ""


def _auth_context_available(db, project: str, url: str, headers: Dict[str, str]) -> bool:
    for key in headers:
        if key.lower() in ("cookie", "authorization", "x-auth-token"):
            if str(headers[key]).strip():
                return True
    domain = (urllib.parse.urlparse(url).hostname or "").lower()
    if not domain:
        return False
    try:
        from backend.database import ActiveSession
        from backend.security_utils import domain_matches
        sessions = db.query(ActiveSession).filter(ActiveSession.project == project).all()
        for s in sessions:
            if not domain_matches(domain, s.domain or ""):
                continue
            state = s.get_decrypted_state()
            if state.get("cookies") or state.get("bearer_token") or state.get("auth_headers") or state.get("headers"):
                return True
    except Exception:
        pass
    return False


def _extract_bearer_token(db, project: str, url: str, headers: Dict[str, str]) -> Optional[str]:
    for key, val in headers.items():
        if key.lower() in ("authorization", "x-auth-token") and val:
            cleaned = str(val)
            if cleaned.lower().startswith("bearer "):
                cleaned = cleaned[7:].strip()
            if cleaned.count(".") == 2:
                return cleaned.strip()
    # Query parameter token fallback
    try:
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(url or "").query)
        for k, vals in qs.items():
            if k.lower() in ("token", "jwt", "access_token") and vals and vals[0].count(".") == 2:
                return vals[0]
    except Exception:
        pass
    domain = (urllib.parse.urlparse(url).hostname or "").lower()
    try:
        from backend.database import ActiveSession
        from backend.security_utils import domain_matches
        for s in db.query(ActiveSession).filter(ActiveSession.project == project).all():
            if domain and domain_matches(domain, s.domain or ""):
                state = s.get_decrypted_state()
                tok = state.get("bearer_token")
                if isinstance(tok, str) and tok.count(".") == 2:
                    return tok.strip()
    except Exception:
        pass
    return None


def interpret_dom_oracle_result(res: Dict[str, Any]) -> Dict[str, Any]:
    """
    Pure mapping from a browser_oracle.verify_dom_execution() result dict to a
    gate verdict. Returns {verdict, confidence, verification_evidence}.
    """
    res = res or {}
    oracle_verdict = res.get("verdict")

    if res.get("execution_confirmed") or oracle_verdict == "CONFIRMED_VULNERABLE_DOM_EXECUTION":
        detail = res.get("evidence")
        if not detail:
            events = res.get("dialog_events") or []
            detail = f"dialog events: {events}" if events else "execution signal observed"
        return {
            "verdict": "VERIFIED_EXPLOITABLE",
            "confidence": 1.0,
            "verification_evidence": f"Deterministic DOM execution confirmed in Chromium sandbox. {detail}",
        }

    if oracle_verdict == "NO_DOM_EXECUTION":
        return {
            "verdict": "FALSE_POSITIVE",
            "confidence": 0.1,
            "verification_evidence": "Payload reflected as benign text without executing in Chromium DOM sandbox.",
        }

    if oracle_verdict == "EXECUTION_BLOCKED_BY_CSP":
        return {
            "verdict": "MITIGATED_BY_CSP",
            "confidence": 0.4,
            "verification_evidence": res.get("evidence")
            or "Payload reached the DOM but execution was blocked by Content Security Policy.",
        }

    # Error verdicts (NAVIGATION_ERROR / SANDBOX_ERROR) or anything unrecognised
    err = res.get("error") or res.get("evidence") or f"Unrecognised oracle verdict: {oracle_verdict!r}"
    return {
        "verdict": "UNCONFIRMED",
        "confidence": 0.5,
        "verification_evidence": f"Browser oracle could not conclude: {err}",
    }


# ==============================================================================
# Per-category deterministic oracles
# Each returns: {verdict, confidence, evidence, meta, payload?, parameter?}
# ==============================================================================

async def _oracle_xss(target_url, finding, log, headers, param, payload, method, body, db=None, project="default"):
    from backend.browser_oracle import verify_dom_execution

    evidence = (finding.evidence if finding else "") or ""
    used_payload = (
        (finding.payload if finding and finding.payload else None)
        or payload
        or _extract_payload_from_evidence(evidence)
        or _DEFAULT_XSS_PAYLOAD
    )
    param_name = param
    oracle_method = (method or "GET").upper()
    inject_body = None

    if oracle_method != "GET":
        if param_name:
            inject_body = _inject_into_body(oracle_method, body or "", param_name, used_payload)
        elif body:
            inject_body = body
        else:
            return {
                "verdict": "UNCONFIRMED",
                "confidence": 0.4,
                "evidence": f"No injectable parameter or request body available to place XSS payload '{used_payload[:60]}'.",
                "meta": {"payload": used_payload, "parameter": param_name},
                "payload": used_payload,
                "parameter": param_name,
            }
        res = await verify_dom_execution(
            target_url,
            payload=None,
            param_name=None,
            method=oracle_method,
            body=inject_body,
        )
    else:
        res = await verify_dom_execution(target_url, payload=used_payload, param_name=param_name)

    interp = interpret_dom_oracle_result(res)
    meta = {
        "payload": used_payload,
        "parameter": param_name,
        "method": oracle_method,
        "oracle_verdict": res.get("verdict"),
        "dialog_events": res.get("dialog_events"),
        "canary_fired": res.get("canary_fired"),
        "beacon_fired": res.get("beacon_fired"),
        "csp_violations": res.get("csp_violations"),
        "screenshot_path": res.get("screenshot_path"),
        "error": res.get("error"),
    }
    return {
        "verdict": interp["verdict"],
        "confidence": interp["confidence"],
        "evidence": interp["verification_evidence"],
        "meta": meta,
        "payload": used_payload,
        "parameter": param_name,
    }


async def _oracle_injection(target_url, finding, log, headers, param, method, body, project):
    if not param:
        return {
            "verdict": "UNCONFIRMED",
            "confidence": 0.4,
            "evidence": "No injectable parameter could be resolved for the differential oracle.",
            "meta": {},
        }
    from backend.differential_oracle import audit_differential_injection

    ptype = _param_type(target_url, log, param)
    try:
        res = await audit_differential_injection(
            url=target_url,
            param_name=param,
            method=(method or "GET").upper(),
            param_type=ptype,
            base_headers=headers or None,
            base_body=(body if (method or "GET").upper() != "GET" else None),
            project=project,
            log_id=log.id if log else None,
        )
    except Exception as e:
        return {
            "verdict": "UNCONFIRMED",
            "confidence": 0.3,
            "evidence": f"Differential oracle error: {str(e)}",
            "meta": {"param_name": param, "param_type": ptype},
        }

    if res.get("status") != "completed":
        return {
            "verdict": "UNCONFIRMED",
            "confidence": 0.3,
            "evidence": f"Differential oracle did not complete: {res.get('message') or res.get('status')}",
            "meta": {"param_name": param, "param_type": ptype, "oracle_result": res},
        }

    findings = res.get("findings") or []
    count = int(res.get("findings_count") or len(findings) or 0)
    meta = {
        "param_name": param,
        "param_type": ptype,
        "findings_count": count,
        "findings": findings[:5],
    }
    if count > 0 or findings:
        f0 = findings[0] if findings and isinstance(findings[0], dict) else {}
        detail = (
            f"Differential Semantic Oracle confirmed divergence on parameter '{param}' "
            f"({count} finding(s))"
        )
        if f0.get("title"):
            detail += f": {f0.get('title')}"
        if f0.get("evidence"):
            detail += f" — {str(f0.get('evidence'))[:300]}"
        return {
            "verdict": "VERIFIED_EXPLOITABLE",
            "confidence": 0.98,
            "evidence": detail,
            "meta": meta,
        }
    return {
        "verdict": "FALSE_POSITIVE",
        "confidence": 0.1,
        "evidence": f"Differential TRUE/FALSE probes on parameter '{param}' produced no semantic or timing divergence.",
        "meta": meta,
    }


async def _oracle_oast(target_url, finding, log, param, project, db):
    from backend.oast_engine import OastEvent

    corpus_parts: List[str] = []
    if finding is not None:
        corpus_parts.extend([
            finding.payload or "",
            finding.parameter or "",
            finding.evidence or "",
            finding.request_snapshot or "",
        ])
    if log is not None:
        corpus_parts.extend([
            log.url or "",
            log.request_body or "",
            log.request_headers or "",
        ])
    corpus = "\n".join(p for p in corpus_parts if p)

    # Locate tokens referenced by this finding. Token shape is provider-specific,
    # so we match every persisted event token against the finding corpus.
    events = (
        db.query(OastEvent)
        .filter(OastEvent.project == project)
        .order_by(OastEvent.id.desc())
        .limit(500)
        .all()
    )

    cutoff = log.timestamp if (log is not None and log.timestamp) else None
    referenced_tokens = []
    matched = None
    for ev in events:
        tok = (ev.token or "").strip()
        if not tok:
            continue
        if tok in corpus:
            if tok not in referenced_tokens:
                referenced_tokens.append(tok)
            if cutoff is not None and ev.timestamp is not None and ev.timestamp < cutoff:
                continue
            matched = ev
            break

    meta = {
        "referenced_tokens": referenced_tokens,
        "events_in_project": len(events),
        "matched_event_id": matched.id if matched else None,
        "cutoff": cutoff.isoformat() if cutoff else None,
    }

    if matched is not None:
        return {
            "verdict": "VERIFIED_EXPLOITABLE",
            "confidence": 1.0,
            "evidence": (
                f"Out-of-band interaction confirmed by token correlation: protocol {matched.protocol} "
                f"from client {matched.client_ip} at {matched.timestamp} (token {matched.token})."
            ),
            "meta": meta,
        }

    if referenced_tokens:
        return {
            "verdict": "PENDING_CALLBACK",
            "confidence": 0.4,
            "evidence": (
                "OAST token(s) " + ", ".join(referenced_tokens[:3]) +
                " were referenced by the finding but no post-finding callback matched yet; unrelated events ignored."
            ),
            "meta": meta,
        }

    if events:
        return {
            "verdict": "NO_CALLBACK",
            "confidence": 0.2,
            "evidence": "OAST events exist for the project, but none match this finding's token — no correlated callback.",
            "meta": meta,
        }
    return {
        "verdict": "NO_CALLBACK",
        "confidence": 0.2,
        "evidence": "No out-of-band interactions recorded for this project.",
        "meta": meta,
    }


async def _oracle_access_control(target_url, finding, log, headers, param, method, body, db=None, project="default"):
    from backend.bola_matrix import _bola_access_verdict
    from backend.diff_engine import detect_soft_errors

    unauth_headers = {"User-Agent": "ProxsynthVerification/1.0"}
    orig_ct = None
    for k, v in (headers or {}).items():
        if k.lower() == "content-type":
            orig_ct = v
            break
    if orig_ct:
        unauth_headers["Content-Type"] = orig_ct

    req_method = (method or "GET").upper()
    try:
        await assert_probe_allowed(project, target_url, require_observed=False)
    except ScopeBlockedError as ex:
        return {
            "verdict": "UNCONFIRMED",
            "confidence": 0.2,
            "evidence": f"Access-control replay blocked by scope/route guard: {ex.reason}",
            "meta": {"blocked": True, "reason": ex.reason},
        }
    try:
        async with httpx.AsyncClient(verify=False, follow_redirects=False, timeout=httpx.Timeout(5.0, connect=1.5)) as client:
            unauth = await client.request(
                method=req_method,
                url=target_url,
                headers=unauth_headers,
                content=(body.encode("utf-8") if (body and req_method != "GET") else None),
            )
    except Exception as e:
        return {
            "verdict": "UNCONFIRMED",
            "confidence": 0.3,
            "evidence": f"Access control replay error: {str(e)}",
            "meta": {},
        }

    status = unauth.status_code
    unauth_body = unauth.text or ""
    base = {
        "unauth_status": status,
        "unauth_body_length": len(unauth_body),
    }

    if status in (401, 403):
        return {
            "verdict": "PROTECTED_CONFIRMED",
            "confidence": 0.1,
            "evidence": f"Endpoint protected against unauthenticated access (HTTP {status}).",
            "meta": base,
        }

    if not (200 <= status < 300):
        return {
            "verdict": "UNCONFIRMED",
            "confidence": 0.3,
            "evidence": f"Shadow probe returned HTTP {status}; no access-control bypass signal.",
            "meta": base,
        }

    orig_body = (log.response_body or "") if log is not None else ""
    if not orig_body.strip():
        soft = detect_soft_errors(status, unauth_body)
        if soft.get("is_soft_403") or soft.get("is_soft_404") or "login" in unauth_body.lower()[:300]:
            return {
                "verdict": "PROTECTED_CONFIRMED",
                "confidence": 0.15,
                "evidence": "Unauthenticated probe returned a soft-denial/login/empty payload; no private data leak.",
                "meta": base,
            }
        return {
            "verdict": "MANUAL_REVIEW_REQUIRED",
            "confidence": 0.4,
            "evidence": (
                f"Unauthenticated replay returned HTTP {status} ({len(unauth_body)} bytes) but no authenticated "
                "baseline body is stored for similarity comparison; HTTP 200 alone is not proof of BOLA."
            ),
            "meta": base,
        }

    res_id = _extract_res_id(target_url, (log.request_body if log is not None else "") or "")
    verdict_obj = _bola_access_verdict(orig_body, unauth_body, res_id, status)
    meta = {**base, "bola_verdict": verdict_obj, "res_id": res_id}

    if verdict_obj.get("is_bola"):
        return {
            "verdict": "VERIFIED_EXPLOITABLE",
            "confidence": float(verdict_obj.get("confidence") or 0.9),
            "evidence": f"Broken Access Control confirmed: {verdict_obj.get('reason')}",
            "meta": meta,
        }

    reason = str(verdict_obj.get("reason") or "")
    if "soft-denial" in reason.lower() or "access-denial" in reason.lower():
        return {
            "verdict": "PROTECTED_CONFIRMED",
            "confidence": 0.15,
            "evidence": f"Unauthenticated response is a soft denial: {reason}",
            "meta": meta,
        }
    return {
        "verdict": "PUBLIC_RESOURCE",
        "confidence": 0.2,
        "evidence": (
            "Unauthenticated HTTP 2xx response did not match the owner's object data: "
            f"{reason or 'content is public/own data, not the private resource.'}"
        ),
        "meta": meta,
    }


async def _oracle_lfi(target_url, finding, log, headers, param, payload, method, body, project):
    from backend.autonomous_engine import _probe_lfi

    params = {param: ""} if param else {}
    try:
        hit = await _probe_lfi(target_url, (method or "GET").upper(), params, headers or {}, log, project=project)
    except Exception as e:
        return {
            "verdict": "UNCONFIRMED",
            "confidence": 0.3,
            "evidence": f"LFI probe error: {str(e)}",
            "meta": {},
        }
    if hit:
        return {
            "verdict": "VERIFIED_EXPLOITABLE",
            "confidence": 0.98,
            "evidence": hit.get("evidence") or "LFI payload returned a file-content signature.",
            "meta": hit,
            "parameter": hit.get("parameter") or param,
            "payload": hit.get("payload") or payload,
        }
    return {
        "verdict": "FALSE_POSITIVE",
        "confidence": 0.15,
        "evidence": (
            f"LFI/path-traversal payload probes on '{param or 'default params'}' returned no file-content "
            "signature (a plain HTTP 2xx page is not file disclosure)."
        ),
        "meta": {"parameter": param},
    }


async def _oracle_csrf(target_url, finding, log, headers, param, method, body, db, project):
    req_method = (method or "POST").upper()
    if req_method not in ("POST", "PUT", "PATCH", "DELETE"):
        return {
            "verdict": "FALSE_POSITIVE",
            "confidence": 0.15,
            "evidence": f"CSRF is not applicable to safe HTTP method {req_method}.",
            "meta": {},
        }
    if not _auth_context_available(db, project, target_url, headers or {}):
        return {
            "verdict": "MANUAL_REVIEW_REQUIRED",
            "confidence": 0.4,
            "evidence": (
                "No authenticated session cookie/Authorization header is available for this target. "
                "An anonymous HTTP 2xx response does not establish CSRF."
            ),
            "meta": {"method": req_method},
        }
    from backend.csrf_auditor import audit_csrf_indepth_engine
    try:
        res = await audit_csrf_indepth_engine(
            url=target_url,
            method=req_method,
            test_body=(body or None),
            project=project,
        )
    except Exception as e:
        return {
            "verdict": "UNCONFIRMED",
            "confidence": 0.3,
            "evidence": f"CSRF audit engine error: {str(e)}",
            "meta": {},
        }
    if res.get("status") == "ERROR":
        return {
            "verdict": "UNCONFIRMED",
            "confidence": 0.3,
            "evidence": f"CSRF audit engine could not reach the target: {res.get('error')}",
            "meta": {"audit": res},
        }
    vulns = res.get("vulnerabilities") or []
    if vulns or res.get("verdict") == "VULNERABLE":
        v0 = vulns[0] if vulns and isinstance(vulns[0], dict) else {}
        return {
            "verdict": "VERIFIED_EXPLOITABLE",
            "confidence": 0.9,
            "evidence": v0.get("evidence") or "State-changing request accepted without anti-CSRF token or origin validation.",
            "meta": {"verdict": res.get("verdict"), "vulnerabilities": vulns[:5], "tests_executed": (res.get("tests_executed") or [])[:10]},
        }
    return {
        "verdict": "FALSE_POSITIVE",
        "confidence": 0.15,
        "evidence": "CSRF engine observed token/origin enforcement on the state-changing request.",
        "meta": {"verdict": res.get("verdict"), "tests_executed": (res.get("tests_executed") or [])[:10]},
    }


async def _oracle_cors(target_url, finding, headers, method, project):
    from backend.autonomous_engine import _probe_cors
    hit = await _probe_cors(target_url, (method or "GET").upper(), headers or {}, project=project)
    if hit:
        return {
            "verdict": "VERIFIED_EXPLOITABLE",
            "confidence": 0.95,
            "evidence": hit.get("evidence") or "Arbitrary Origin reflected in Access-Control-Allow-Origin.",
            "meta": hit,
        }
    return {
        "verdict": "FALSE_POSITIVE",
        "confidence": 0.2,
        "evidence": "Origin probe did not receive a reflected or null Access-Control-Allow-Origin header.",
        "meta": {},
    }


async def _oracle_open_redirect(target_url, finding, headers, method, param, payload, project):
    from backend.autonomous_engine import _probe_open_redirect
    hit = await _probe_open_redirect(target_url, (method or "GET").upper(), headers or {}, project=project)
    if hit:
        return {
            "verdict": "VERIFIED_EXPLOITABLE",
            "confidence": 0.95,
            "evidence": hit.get("evidence") or "Redirect parameter accepted attacker-controlled location.",
            "meta": hit,
            "parameter": hit.get("parameter") or param,
            "payload": hit.get("location") or payload,
        }
    return {
        "verdict": "FALSE_POSITIVE",
        "confidence": 0.2,
        "evidence": "Open-redirect probes observed no 3xx Location header pointing at the attacker canary.",
        "meta": {"parameter": param},
    }


async def _oracle_xxe(target_url, finding, headers, method, project):
    from backend.autonomous_engine import _probe_xxe
    probe_method = (method or "POST").upper()
    if probe_method not in ("POST", "PUT", "PATCH"):
        probe_method = "POST"
    try:
        hit = await _probe_xxe(target_url, probe_method, headers or {}, project=project)
    except Exception as e:
        return {
            "verdict": "UNCONFIRMED",
            "confidence": 0.3,
            "evidence": f"XXE probe error: {str(e)}",
            "meta": {},
        }
    if hit:
        return {
            "verdict": "VERIFIED_EXPLOITABLE",
            "confidence": 0.95,
            "evidence": hit.get("evidence") or "XML external entity expansion confirmed.",
            "meta": hit,
        }
    return {
        "verdict": "FALSE_POSITIVE",
        "confidence": 0.2,
        "evidence": "XXE external-entity probes returned no local file signature and no correlated OAST callback.",
        "meta": {},
    }


async def _oracle_smuggling(target_url, finding, headers, project):
    from backend.autonomous_engine import _probe_request_smuggling
    try:
        hit = await _probe_request_smuggling(target_url, headers or {}, project=project)
    except Exception as e:
        return {
            "verdict": "UNCONFIRMED",
            "confidence": 0.3,
            "evidence": f"Smuggling probe error: {str(e)}",
            "meta": {},
        }
    if hit:
        return {
            "verdict": "VERIFIED_EXPLOITABLE",
            "confidence": 0.9,
            "evidence": hit.get("evidence") or "Request smuggling desync indicator observed.",
            "meta": hit,
        }
    return {
        "verdict": "FALSE_POSITIVE",
        "confidence": 0.2,
        "evidence": "CL.TE / TE.CL probes produced no differential desync anomaly versus the normal baseline.",
        "meta": {},
    }


async def _oracle_race(target_url, finding, headers, method, body, project):
    from backend.race_engine import run_race_attack
    req_method = (method or "POST").upper()
    if req_method not in ("POST", "PUT", "PATCH", "DELETE"):
        return {
            "verdict": "FALSE_POSITIVE",
            "confidence": 0.15,
            "evidence": f"Race-condition testing requires a state-changing method; got {req_method}.",
            "meta": {},
        }
    try:
        res = await run_race_attack(
            url=target_url,
            method=req_method,
            headers=headers or {},
            body=body or "",
            concurrency=10,
            project=project,
        )
    except Exception as e:
        return {
            "verdict": "UNCONFIRMED",
            "confidence": 0.3,
            "evidence": f"Race engine error: {str(e)}",
            "meta": {},
        }
    if res.get("verdict") == "POTENTIAL_RACE_CONDITION":
        anomalies = res.get("anomalies") or []
        detail = anomalies[0].get("description") if anomalies and isinstance(anomalies[0], dict) else None
        return {
            "verdict": "VERIFIED_EXPLOITABLE",
            "confidence": 0.85,
            "evidence": detail or "Concurrent burst produced divergent successful state transitions.",
            "meta": {"verdict": res.get("verdict"), "anomalies": anomalies[:5], "status_distribution": res.get("status_distribution")},
        }
    return {
        "verdict": "FALSE_POSITIVE",
        "confidence": 0.2,
        "evidence": "Concurrent burst responses were consistent; no race anomaly observed.",
        "meta": {"verdict": res.get("verdict"), "status_distribution": res.get("status_distribution")},
    }


async def _oracle_cache(target_url, finding, headers, project, param):
    from backend.cache_auditor import audit_cache_poisoning_engine
    try:
        res = await audit_cache_poisoning_engine(url=target_url, param=param, headers=headers or None, project=project)
    except Exception as e:
        return {
            "verdict": "UNCONFIRMED",
            "confidence": 0.3,
            "evidence": f"Cache poisoning engine error: {str(e)}",
            "meta": {},
        }
    if res.get("status") == "ERROR":
        return {
            "verdict": "UNCONFIRMED",
            "confidence": 0.3,
            "evidence": f"Cache poisoning probe failed: {res.get('error')}",
            "meta": {"audit": res},
        }
    vulns = res.get("vulnerabilities") or []
    if vulns or res.get("verdict") == "VULNERABLE":
        v0 = vulns[0] if vulns and isinstance(vulns[0], dict) else {}
        return {
            "verdict": "VERIFIED_EXPLOITABLE",
            "confidence": 0.9,
            "evidence": v0.get("evidence") or "Cache layer served attacker-influenced poisoned content.",
            "meta": {"verdict": res.get("verdict"), "vulnerabilities": vulns[:5]},
        }
    return {
        "verdict": "FALSE_POSITIVE",
        "confidence": 0.2,
        "evidence": "Cache poisoning/deception probes observed no attacker-influenced cached response.",
        "meta": {"verdict": res.get("verdict"), "caching_detected": res.get("is_caching_detected")},
    }


async def _oracle_upload(target_url, finding, log, project):
    from backend.upload_auditor import audit_file_upload_engine
    target_arg = str(log.id) if (log is not None and log.id) else target_url
    try:
        res = await audit_file_upload_engine(
            url_or_log_id=target_arg,
            field_name="file",
            project=project,
            allow_exploit=False,
        )
    except Exception as e:
        return {
            "verdict": "UNCONFIRMED",
            "confidence": 0.3,
            "evidence": f"Upload auditor error: {str(e)}",
            "meta": {},
        }
    if res.get("status") == "ERROR":
        return {
            "verdict": "UNCONFIRMED",
            "confidence": 0.3,
            "evidence": f"Upload probe failed: {res.get('error')}",
            "meta": {"audit": res},
        }
    vulns = res.get("vulnerabilities") or []
    if vulns:
        v0 = vulns[0] if isinstance(vulns[0], dict) else {}
        return {
            "verdict": "VERIFIED_EXPLOITABLE",
            "confidence": 0.9,
            "evidence": v0.get("evidence") or "Upload handler accepted a dangerous file type with a concrete acceptance signal.",
            "meta": {"verdict": res.get("verdict"), "vulnerabilities": vulns[:5], "tests_executed": (res.get("tests_executed") or [])[:10]},
        }
    return {
        "verdict": "FALSE_POSITIVE",
        "confidence": 0.2,
        "evidence": "Upload probe observed no concrete acceptance (echoed filename/upload location) of a dangerous file.",
        "meta": {"verdict": res.get("verdict"), "tests_executed": (res.get("tests_executed") or [])[:10]},
    }


async def _oracle_mass_assignment(target_url, finding, log, project):
    if log is None or not log.id:
        return {
            "verdict": "UNCONFIRMED",
            "confidence": 0.3,
            "evidence": "No backing HttpLog available for mass-assignment re-probe.",
            "meta": {},
        }
    from backend.mass_assignment_engine import audit_mass_assignment
    try:
        res = await audit_mass_assignment(log_id=log.id, project=project)
    except Exception as e:
        return {
            "verdict": "UNCONFIRMED",
            "confidence": 0.3,
            "evidence": f"Mass-assignment engine error: {str(e)}",
            "meta": {},
        }
    if res.get("status") == "completed":
        count = int(res.get("findings_count") or len(res.get("findings") or []) or 0)
        if count > 0:
            f0 = (res.get("findings") or [{}])[0]
            detail = f0.get("evidence") if isinstance(f0, dict) else None
            return {
                "verdict": "VERIFIED_EXPLOITABLE",
                "confidence": 0.9,
                "evidence": detail or f"Mass assignment confirmed: {count} elevated attribute(s) persisted/reflected.",
                "meta": {"findings_count": count, "findings": (res.get("findings") or [])[:5]},
            }
        return {
            "verdict": "FALSE_POSITIVE",
            "confidence": 0.2,
            "evidence": "Injected privileged attributes were not reflected or persisted by the endpoint.",
            "meta": {"findings_count": 0},
        }
    if res.get("status") == "skipped":
        return {
            "verdict": "FALSE_POSITIVE",
            "confidence": 0.15,
            "evidence": res.get("message") or "Endpoint method is not a mutation endpoint.",
            "meta": {"status": res.get("status")},
        }
    return {
        "verdict": "UNCONFIRMED",
        "confidence": 0.3,
        "evidence": f"Mass-assignment engine inconclusive: {res.get('status') or res.get('message')}",
        "meta": {"result": res},
    }


async def _oracle_business_logic(target_url, finding, log, project):
    if log is None or not log.id:
        return {
            "verdict": "UNCONFIRMED",
            "confidence": 0.3,
            "evidence": "No backing HttpLog available for numeric business-logic re-probe.",
            "meta": {},
        }
    from backend.logic_fuzzer import audit_numeric_business_logic
    try:
        res = await audit_numeric_business_logic(log_id=log.id, project=project)
    except Exception as e:
        return {
            "verdict": "UNCONFIRMED",
            "confidence": 0.3,
            "evidence": f"Business-logic engine error: {str(e)}",
            "meta": {},
        }
    if res.get("status") == "completed":
        findings = res.get("findings") or []
        count = int(res.get("findings_detected") or len(findings) or 0)
        if count > 0:
            f0 = findings[0] if findings and isinstance(findings[0], dict) else {}
            return {
                "verdict": "VERIFIED_EXPLOITABLE",
                "confidence": 0.88,
                "evidence": f0.get("evidence") or f"Numeric business-logic boundary bypass confirmed ({count} finding(s)).",
                "meta": {"findings_detected": count, "findings": findings[:5]},
            }
        return {
            "verdict": "FALSE_POSITIVE",
            "confidence": 0.2,
            "evidence": "Numeric mutation probes produced no business-logic boundary bypass.",
            "meta": {"findings_detected": 0},
        }
    return {
        "verdict": "UNCONFIRMED",
        "confidence": 0.3,
        "evidence": f"Business-logic engine inconclusive: {res.get('status') or res.get('message')}",
        "meta": {"result": res},
    }


async def _oracle_jwt(target_url, finding, log, headers, method, project, db):
    token = _extract_bearer_token(db, project, target_url, headers or {})
    if not token:
        return {
            "verdict": "MANUAL_REVIEW_REQUIRED",
            "confidence": 0.4,
            "evidence": "No JWT bearer token available from the request/auth session; JWT weakness cannot be replayed.",
            "meta": {},
        }
    from backend.jwt_tester import audit_jwt_security
    filtered = {k: v for k, v in (headers or {}).items() if k.lower() not in ("authorization", "x-auth-token")}
    try:
        res = await audit_jwt_security(
            token=token,
            test_url=target_url,
            method=(method or "GET").upper(),
            headers=filtered or None,
            project=project,
        )
    except Exception as e:
        return {
            "verdict": "UNCONFIRMED",
            "confidence": 0.3,
            "evidence": f"JWT audit engine error: {str(e)}",
            "meta": {},
        }
    findings = [f for f in (res.get("findings") or []) if isinstance(f, dict)]
    meta = {
        "token_metadata": res.get("token_metadata"),
        "weak_secret_cracked": bool(res.get("weak_secret_cracked")),
        "findings": findings[:5],
        "live_replay_results": (res.get("live_replay_results") or [])[:5],
    }
    if findings or res.get("weak_secret_cracked"):
        f0 = findings[0] if findings else {}
        return {
            "verdict": "VERIFIED_EXPLOITABLE",
            "confidence": 0.9,
            "evidence": f0.get("evidence") or f0.get("title") or "JWT weakness confirmed by offline/live replay.",
            "meta": meta,
        }
    return {
        "verdict": "FALSE_POSITIVE",
        "confidence": 0.2,
        "evidence": "JWT variants (alg none / weak secret / claim tampering) were rejected during replay.",
        "meta": meta,
    }


async def _dispatch_oracle(target_category, target_url, finding, log, headers, param, payload, method, body, project, db):
    cat = (target_category or "").upper()

    # 1. XSS / DOM
    if "XSS" in cat or "DOM" in cat:
        return "CHROMIUM_HEADLESS_DOM_ORACLE", await _oracle_xss(
            target_url, finding, log, headers, param, payload, method, body
        )

    # 2. SQLi / SSTI / generic injection
    if any(k in cat for k in ("SQL", "INJECTION", "SSTI")):
        return "DIFFERENTIAL_SEMANTIC_ORACLE", await _oracle_injection(
            target_url, finding, log, headers, param, method, body, project
        )

    # 3. XXE / deserialization (dedicated before OAST)
    if "XXE" in cat or "DESERIALIZE" in cat:
        return "XXE_ENTITY_EXPANSION_ORACLE", await _oracle_xxe(target_url, finding, headers, method, project)

    # 4. OAST / blind callbacks
    if any(k in cat for k in ("SSRF", "OAST", "RCE", "LOG4J", "BLIND")):
        return "OAST_EVENT_CORRELATION_ORACLE", await _oracle_oast(target_url, finding, log, param, project, db)

    # 5. Access control
    if any(k in cat for k in ("BOLA", "IDOR", "BFLA", "ACCESS_CONTROL", "ACCESS CONTROL")):
        return "SHADOW_ROLE_REPLAY_ORACLE", await _oracle_access_control(
            target_url, finding, log, headers, param, method, body, db, project
        )

    # 6. LFI / path traversal
    if "LFI" in cat or "PATH_TRAVERSAL" in cat or "PATH TRAVERSAL" in cat or "LOCAL_FILE" in cat:
        return "LFI_FILE_DISCLOSURE_ORACLE", await _oracle_lfi(
            target_url, finding, log, headers, param, payload, method, body, project
        )

    # 7. CSRF
    if "CSRF" in cat:
        return "CSRF_TOKEN_ORIGIN_ORACLE", await _oracle_csrf(
            target_url, finding, log, headers, param, method, body, db, project
        )

    # 8. CORS
    if "CORS" in cat:
        return "CORS_ORIGIN_REFLECTION_ORACLE", await _oracle_cors(target_url, finding, headers, method, project)

    # 9. Open redirect
    if "OPEN_REDIRECT" in cat or "OPEN REDIRECT" in cat:
        return "OPEN_REDIRECT_LOCATION_ORACLE", await _oracle_open_redirect(
            target_url, finding, headers, method, param, payload, project
        )

    # 10. Request smuggling
    if "SMUGGLING" in cat:
        return "REQUEST_SMUGGLING_DIFF_ORACLE", await _oracle_smuggling(target_url, finding, headers, project)

    # 11. Race condition
    if "RACE" in cat:
        return "CONCURRENCY_STATE_ORACLE", await _oracle_race(target_url, finding, headers, method, body, project)

    # 12. Cache poisoning
    if "CACHE" in cat:
        return "CACHE_POISONING_DIFF_ORACLE", await _oracle_cache(target_url, finding, headers, project, param)

    # 13. File upload
    if "UPLOAD" in cat:
        return "FILE_UPLOAD_ACCEPTANCE_ORACLE", await _oracle_upload(target_url, finding, log, project)

    # 14. Mass assignment
    if "MASS_ASSIGN" in cat or "MASS ASSIGN" in cat:
        return "MASS_ASSIGNMENT_STRUCTURAL_ORACLE", await _oracle_mass_assignment(target_url, finding, log, project)

    # 15. Business logic
    if "BUSINESS_LOGIC" in cat or "BUSINESS LOGIC" in cat or "LOGIC" in cat:
        return "BUSINESS_LOGIC_MUTATION_ORACLE", await _oracle_business_logic(target_url, finding, log, project)

    # 16. JWT / token security
    if "JWT" in cat or "AUTH_JWT" in cat:
        return "JWT_REPLAY_ORACLE", await _oracle_jwt(target_url, finding, log, headers, method, project, db)

    # Unknown / unsupported category — never confirm on HTTP status alone.
    status = log.status_code if log is not None else "N/A"
    return "NO_DETERMINISTIC_ORACLE", {
        "verdict": "MANUAL_REVIEW_REQUIRED",
        "confidence": 0.5,
        "evidence": (
            f"No deterministic oracle is mapped for vulnerability category '{target_category}'. "
            f"Observed HTTP {status} is not proof of exploitability; manual review required."
        ),
        "meta": {"category": target_category, "status_code": status},
    }


async def verify_vulnerability_candidate(
    finding_id: Optional[int] = None,
    log_id: Optional[int] = None,
    vuln_type: Optional[str] = None,
    project: str = "default"
) -> Dict[str, Any]:
    """
    Deterministically verifies whether a suspected vulnerability is genuinely exploitable
    or a harmless false positive using specialized oracles.
    """
    db = SessionLocal()
    try:
        finding = None
        log = None

        if finding_id:
            finding = db.query(Finding).filter(Finding.id == finding_id).first()
            if finding and finding.log_id:
                log = db.query(HttpLog).filter(HttpLog.id == finding.log_id).first()
        elif log_id:
            log = db.query(HttpLog).filter(HttpLog.id == log_id).first()
            if log:
                finding = db.query(Finding).filter(Finding.log_id == log.id).first()

        if not log and not finding:
            return {
                "status": "error",
                "message": "Neither Finding nor HttpLog found for the specified ID"
            }

        # Enforce project ownership on raw ID lookups (prevent cross-project oracle mutation/probing).
        requested_project = (project or "").strip().lower()
        if requested_project and requested_project not in ("all", "*", "any", "global"):
            from backend.finding_store import resolve_finding_project
            if log is not None and (log.project or "").strip().lower() not in ("", requested_project):
                return {
                    "status": "error",
                    "blocked": True,
                    "message": f"OUT_OF_SCOPE: HttpLog #{log.id} does not belong to project '{requested_project}'",
                }
            if finding is not None:
                fp = (resolve_finding_project(db, finding) or "").strip().lower()
                if fp not in ("", requested_project):
                    return {
                        "status": "error",
                        "blocked": True,
                        "message": f"OUT_OF_SCOPE: Finding #{finding.id} does not belong to project '{requested_project}'",
                    }

        target_url = log.url if log is not None else (getattr(finding, "url", "") or "")
        target_category = (vuln_type or (finding.category if finding is not None else "GENERIC") or "GENERIC").upper()
        target_method = (log.method if log is not None else "GET") or "GET"
        headers = _parse_request_headers(log)
        body = (log.request_body or "") if log is not None else ""
        evidence_in = (finding.evidence if finding is not None else "") or ""

        param = _extract_param(finding, log, evidence_in)
        payload = None
        if finding is not None and finding.payload:
            payload = finding.payload
        else:
            payload = _extract_payload_from_evidence(evidence_in)

        # Resolve "all"-style read scopes to the log's concrete project for OAST/DB oracles.
        effective_project = project
        if effective_project in (None, "", "all", "*") and log is not None and log.project:
            effective_project = log.project
        effective_project = (effective_project or "default").strip().lower()

        try:
            oracle_used, verdict_obj = await _dispatch_oracle(
                target_category, target_url, finding, log, headers, param, payload,
                target_method, body, effective_project, db
            )
        except Exception as e:
            logger.debug(f"Verification oracle crashed: {e}")
            oracle_used = "ORACLE_ERROR"
            verdict_obj = {
                "verdict": "UNCONFIRMED",
                "confidence": 0.3,
                "evidence": f"Oracle execution failed: {str(e)}",
                "meta": {"error": str(e)},
            }

        verdict = verdict_obj.get("verdict", "UNCONFIRMED")
        confidence = float(verdict_obj.get("confidence", 0.5) or 0.5)
        verification_evidence = str(verdict_obj.get("evidence", "") or "")
        oracle_meta = verdict_obj.get("meta") or {}
        used_payload = verdict_obj.get("payload") or payload
        used_param = verdict_obj.get("parameter") or param

        snapshot = _request_snapshot(log, finding, target_url)

        if finding is not None:
            if log is not None:
                log.flag_status = (
                    "CONFIRMED" if verdict == "VERIFIED_EXPLOITABLE"
                    else ("FALSE_POSITIVE" if verdict == "FALSE_POSITIVE" else "POTENTIAL")
                )
            new_status = _status_for_verdict(verdict)
            finding.verification_status = new_status
            finding.oracle_name = oracle_used
            finding.oracle_verdict = verdict
            finding.verified_at = datetime.now()
            finding.request_snapshot = json.dumps(snapshot, default=str)[:8000]
            finding.oracle_meta = json.dumps(oracle_meta, default=str)[:16000]
            if used_param and not finding.parameter:
                finding.parameter = str(used_param)[:255]
            if used_payload and not finding.payload:
                finding.payload = str(used_payload)[:4000]

            # Idempotent verdict stamp: strip any previous oracle line before appending.
            prior_lines = [
                ln for ln in (finding.evidence or "").splitlines()
                if not ln.strip().startswith("[ORACLE VERDICT:")
            ]
            prior = "\n".join(prior_lines).strip()
            finding.evidence = f"{prior}\n[ORACLE VERDICT: {verdict}] {verification_evidence}".strip()
            db.commit()

        verification_status = (
            finding.verification_status if finding is not None else _status_for_verdict(verdict)
        )

        return {
            "status": "completed",
            "verdict": verdict,
            "verification_status": verification_status,
            "is_confirmed": verdict == "VERIFIED_EXPLOITABLE",
            "oracle_engine": oracle_used,
            "oracle_name": oracle_used,
            "oracle_verdict": verdict,
            "confidence_score": confidence,
            "confidence": confidence,
            "target_url": target_url,
            "target_category": target_category,
            "parameter": used_param,
            "payload": used_payload,
            "evidence": verification_evidence,
            "verification_evidence": verification_evidence,
            "oracle_meta": oracle_meta,
            "finding_id": finding.id if finding is not None else None,
            "log_id": log.id if log is not None else None
        }

    finally:
        db.close()
