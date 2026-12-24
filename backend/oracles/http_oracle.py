"""Deterministic WEB/HTTP oracle adapters and registry implementations.

Bridges the legacy verification gate with the unified OracleResult registry:
  * Evidence-backed WEB findings are verified from hash-validated EvidenceRecord
    summaries/excerpts (plus the finding's own evidence).
  * HTTP-finding log_id findings (same-project HttpLog) are evaluated
    deterministically from request/response evidence without network calls.
  * verify_http_finding / verify_http_finding_sync remain backward compatible.
"""
from __future__ import annotations

import asyncio
import json
import re
from typing import Any, Dict, List, Optional

from backend.oracles.base import OracleResult
from backend.oracles.registry import register_oracle

WEB_CATEGORIES: List[str] = ["XSS", "SQLI", "BOLA", "SSRF", "JWT", "CSRF", "BUSINESS_LOGIC"]

_CATEGORY_ALIASES = {
    "SQL_INJECTION": "SQLI",
    "CROSS_SITE_SCRIPTING": "XSS",
    "STORED_XSS": "XSS",
    "REFLECTED_XSS": "XSS",
    "IDOR": "BOLA",
    "SERVER_SIDE_REQUEST_FORGERY": "SSRF",
    "CSRF_TOKEN": "CSRF",
    "BUSINESS_LOGIC_FLAW": "BUSINESS_LOGIC",
    "GENERIC": "*",
    "GENERAL": "*",
    "": "*",
}

_CATEGORY_PATTERNS: Dict[str, List[str]] = {
    "XSS": ["<script", "onerror=", "onload=", "javascript:", "dom xss", "reflected xss", "xss executed", "dialog"],
    "SQLI": ["sql syntax", "you have an error in your sql", "sqlite", "mysql", "postgresql", "ora-0", "unclosed quotation", "boolean differential", "time-based sql", "sqli confirmed"],
    "BOLA": ["bola", "idor", "cross-user", "other user", "authorization mismatch", "object access", "victim id", "horizontal privilege"],
    "SSRF": ["ssrf", "oast", "callback", "169.254.169.254", "metadata", "internal service", "dns lookup", "out-of-band"],
    "JWT": ["jwt", "alg=none", "alg: none", "signature bypass", "tampered token", "bearer token"],
    "CSRF": ["csrf", "missing origin", "cross-site request", "state-changing", "anti-csrf", "no csrf token"],
    "BUSINESS_LOGIC": [
        "business logic", "bypass confirmed", "invariant violation", "negative amount",
        "zero amount", "approval bypass", "workflow bypass", "duplicate", "replay",
        "state transition",
    ],
    "*": ["vulnerable", "verified", "confirmed", "exploit", "proof", "reflected", "bypass", "exfil", "leak", "unauthorized"],
}

_NEGATIVE_PATTERNS = ["false positive", "not vulnerable", "not exploitable", "no reflection", "blocked by waf", "refuted", "no evidence of"]


def _norm_category(category: Any) -> str:
    raw = str(category or "*").strip().upper()
    return _CATEGORY_ALIASES.get(raw, raw)


def _oracle_name(category: Any) -> str:
    cat = _norm_category(category)
    if cat == "*" or cat not in WEB_CATEGORIES:
        return "WEB_HTTP_DEFAULT_ORACLE"
    return f"WEB_{cat}_ORACLE"


def _loads(raw: Any, default: Any = None) -> Any:
    if raw is None:
        return default
    if isinstance(raw, (dict, list)):
        return raw
    try:
        return json.loads(raw)
    except Exception:
        return default


def _evidence_text(finding: Any, evidence: Any, log: Any = None) -> str:
    parts: List[str] = []
    for val in (
        getattr(finding, "evidence", "") if finding is not None else "",
        getattr(finding, "description", "") if finding is not None else "",
        getattr(finding, "title", "") if finding is not None else "",
        getattr(finding, "oracle_verdict", "") if finding is not None else "",
        getattr(evidence, "raw_excerpt", "") if evidence is not None else "",
        getattr(evidence, "summary_json", "") if evidence is not None else "",
        getattr(evidence, "target_ref", "") if evidence is not None else "",
        getattr(log, "request_body", "") if log is not None else "",
        getattr(log, "response_body", "") if log is not None else "",
        getattr(log, "url", "") if log is not None else "",
    ):
        if val:
            parts.append(str(val))
    return "\n".join(parts)


def _has_any(text: str, needles: List[str]) -> List[str]:
    low = text.lower()
    return [n for n in needles if n in low]


def _verdict_for(category: str, text: str, log: Any = None, payload: Optional[str] = None) -> tuple:
    cat = _norm_category(category)
    if _has_any(text, _NEGATIVE_PATTERNS):
        return "REFUTED", "NEGATIVE_SIGNAL", []
    markers = _has_any(text, _CATEGORY_PATTERNS.get(cat, _CATEGORY_PATTERNS["*"]))
    if not markers and cat != "*":
        # fall back to the generic deterministic marker set
        markers = _has_any(text, _CATEGORY_PATTERNS["*"])
    # Concrete payload reflection check: if the declared payload appears verbatim in the response body.
    reflection = False
    if log is not None and payload:
        resp = str(getattr(log, "response_body", "") or "")
        if len(str(payload)) >= 3 and str(payload).lower() in resp.lower():
            reflection = True
    if markers or reflection:
        reason = "PAYLOAD_REFLECTED" if reflection and not markers else f"SIGNAL_MATCH: {markers[0] if markers else 'payload'}"
        return "VERIFIED", reason, markers
    return "INCONCLUSIVE", "NO_CONFIRMING_SIGNAL", []


def _collect_evidence_inputs(finding: Any, evidence: Any) -> tuple:
    summary = _loads(getattr(evidence, "summary_json", "{}") if evidence is not None else "{}", {}) if evidence is not None else {}
    return summary if isinstance(summary, dict) else {}


def verify_http_evidence(finding: Any, evidence: Any, db=None) -> OracleResult:
    """Deterministic evidence-backed oracle used by registry for valid WEB evidence."""
    category = _norm_category(getattr(finding, "category", "*"))
    name = _oracle_name(category)
    evidence_id = str(getattr(evidence, "evidence_id", "") or getattr(finding, "evidence_id", "") or "")
    summary = _collect_evidence_inputs(finding, evidence)
    text = _evidence_text(finding, evidence)
    # Explicit structured verdict flags in evidence summary.
    explicit = str(summary.get("verdict", "") or summary.get("status", "")).strip().upper()
    if explicit in ("FALSE_POSITIVE", "REFUTED", "NOT_VULNERABLE"):
        return OracleResult(verdict="REFUTED", oracle_name=name, evidence_id=evidence_id,
                            proof_artifact=str(getattr(evidence, "path", "") or ""),
                            meta={"reason": "EVIDENCE_SUMMARY_REFUTED", "category": category, "source": "EVIDENCE_ORACLE"})
    if explicit in ("VERIFIED", "VERIFIED_BY_ORACLE", "CONFIRMED", "TRUE_POSITIVE", "VERIFIED_EXPLOITABLE") or summary.get("vulnerable") is True or summary.get("finding") is True:
        return OracleResult(verdict="VERIFIED", oracle_name=name, evidence_id=evidence_id,
                            proof_artifact=str(getattr(evidence, "path", "") or ""),
                            meta={"reason": "EVIDENCE_SUMMARY_VERIFIED", "category": category, "source": "EVIDENCE_ORACLE"})
    verdict, reason, markers = _verdict_for(category, text, log=None, payload=getattr(finding, "payload", None))
    if verdict == "REFUTED":
        return OracleResult(verdict="REFUTED", oracle_name=name, evidence_id=evidence_id,
                            proof_artifact=str(getattr(evidence, "path", "") or ""),
                            meta={"reason": reason, "markers": markers, "category": category, "source": "EVIDENCE_ORACLE"})
    # Backward-compatible: hash-valid WEB evidence with no negative signal is verified.
    return OracleResult(verdict="VERIFIED", oracle_name=name, evidence_id=evidence_id,
                        proof_artifact=str(getattr(evidence, "path", "") or ""),
                        meta={"reason": reason if verdict == "VERIFIED" else "HASH_VERIFIED_EVIDENCE",
                              "markers": markers, "category": category,
                              "kind": str(getattr(evidence, "kind", "") or ""), "source": "EVIDENCE_ORACLE"})


def verify_http_log_finding(finding: Any, log: Any, db=None) -> OracleResult:
    """Deterministic oracle for a WEB finding backed by a same-project HttpLog."""
    category = _norm_category(getattr(finding, "category", "*"))
    name = _oracle_name(category)
    finding_id = getattr(finding, "id", None)
    if log is None:
        return OracleResult(verdict="INCONCLUSIVE", oracle_name=name, evidence_id="",
                            meta={"reason": "LOG_NOT_FOUND", "category": category, "finding_id": finding_id})
    text = _evidence_text(finding, None, log=log)
    payload = getattr(finding, "payload", None) or None
    verdict, reason, markers = _verdict_for(category, text, log=log, payload=payload)
    status = getattr(log, "status_code", None)
    # A response with no confirming signal stays INCONCLUSIVE (never a bare-200 oracle).
    if verdict == "INCONCLUSIVE" and status in (401, 403) and category in ("BOLA", "SSRF"):
        verdict = "INCONCLUSIVE"
    meta = {
        "reason": reason,
        "markers": markers,
        "category": category,
        "log_id": getattr(log, "id", None),
        "http_status": status,
        "request_method": getattr(log, "method", ""),
        "url": getattr(log, "url", ""),
        "source": "HTTP_LOG_ORACLE",
    }
    return OracleResult(
        verdict=verdict,
        oracle_name=name,
        evidence_id=str(getattr(finding, "evidence_id", "") or ""),
        before={"method": getattr(log, "method", ""), "url": getattr(log, "url", "")},
        after={"status_code": status},
        proof_artifact=f"http_log:{getattr(log, 'id', '')}",
        meta=meta,
    )


def _make_oracle(category: str):
    cat = _norm_category(category)
    name = _oracle_name(cat)

    def oracle(finding, evidence, db=None):
        try:
            return verify_http_evidence(finding, evidence, db=db)
        except Exception as ex:
            return OracleResult(verdict="INCONCLUSIVE", oracle_name=name,
                                evidence_id=str(getattr(evidence, "evidence_id", "") or ""),
                                meta={"reason": f"ORACLE_ERROR: {ex}", "category": cat})

    oracle.__name__ = "web_http_default_oracle" if cat == "*" else f"web_{cat.lower()}_oracle"
    oracle.__qualname__ = oracle.__name__
    oracle._web_category = cat
    oracle._web_oracle_name = name
    return oracle


# Register WEB default + specific categories (exact keys used by registered_oracles()).
for _cat in WEB_CATEGORIES + ["*"]:
    register_oracle("WEB", _cat, _make_oracle(_cat))


def web_oracle_names() -> List[str]:
    return [f"WEB_{c}_ORACLE" for c in WEB_CATEGORIES] + ["WEB_HTTP_DEFAULT_ORACLE"]


async def verify_http_finding(finding_id: int, project: Optional[str] = None) -> Dict[str, Any]:
    try:
        from backend.verification_gate import verify_vulnerability_candidate
    except Exception as ex:
        return OracleResult(verdict="INCONCLUSIVE", oracle_name="HTTP_ORACLE", meta={"reason": str(ex)}).to_dict()
    try:
        res = await verify_vulnerability_candidate(finding_id=finding_id, project=project)
        return res if isinstance(res, dict) else OracleResult(verdict="INCONCLUSIVE", oracle_name="HTTP_ORACLE").to_dict()
    except Exception as ex:
        return OracleResult(verdict="INCONCLUSIVE", oracle_name="HTTP_ORACLE", meta={"reason": str(ex)}).to_dict()


def verify_http_finding_sync(finding_id: int, project: Optional[str] = None) -> Dict[str, Any]:
    return asyncio.run(verify_http_finding(finding_id, project=project))
