"""
PROXSYNTH — COGNITIVE PENTEST HEXAGON CORE ENGINE
Consolidates 98 granular tools into 6 high-leverage, intent-driven super-routers
with deterministic heuristic auto-decision capabilities:

1. recon_intent_router        (Auto: IP -> Ports, URL -> SPA Spider, Spec -> OpenAPI, Domain -> Asset Graph)
2. traffic_intent_router      (Auto: Proxy HTTP/WS, WAF Auto-Heal, Distillation >50KB, Semantic Diffing, Vault)
3. audit_intent_router        (Auto: 2 Roles/IDs -> Two-Tier Replay, Numeric -> Logic Fuzz, SSRF -> OAST, XSS -> DOM Oracle)
4. session_intent_router      (Auto: Multi-Role Vault, Anti-CSRF Token Cache, 401 Re-Auth Refresher)
5. verify_export_intent_router(Auto: Deterministic Verification Gate, Nuclei YAML, CVSS v4.0 Dossier)
6. autonomous_step_router     (Auto: Master Cognitive Pentest Overseer & Next-Best-Action Executor)
"""

import os
import re
import json
import time
import asyncio
import urllib.parse
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Union

import httpx

from backend.database import (
    SessionLocal,
    HttpLog,
    Finding,
    ActiveSession,
    TargetAsset,
    TargetEndpoint,
    CapturedPayload
)
from backend.intercept_manager import async_check_scope
from backend.security_utils import domain_matches


def _matching_sessions_for_host(db, project: str, host: str):
    """Active sessions for a project whose stored domain boundary-matches host."""
    rows = db.query(ActiveSession).filter(ActiveSession.project == project).all()
    return [s for s in rows if domain_matches(host, s.domain or "")]
from backend.attack_advisor import (
    _OBJECT_ID_PATH_PATTERN,
    _ADMIN_PATH_PATTERN,
    _NUMERIC_PARAM_PATTERN,
    _SSRF_PARAM_PATTERN,
    _OPEN_REDIRECT_PARAM_PATTERN,
    _GRAPHQL_PATH_PATTERN,
    _GRAPHQL_BODY_PATTERN,
    suggest_attack_actions,
    get_project_attack_guidance
)
from backend.diff_engine import compute_semantic_diff, detect_soft_errors
from backend.body_distiller import distill_response_body as distill_http_response
from backend.target_manager import (
    upsert_target_asset,
    get_attack_surface_graph
)
from backend.target_health import probe_target_health
from backend.harness_state_manager import get_agent_ledger_summary


def _resolve_proj(project: Optional[str] = None, allow_all: bool = False) -> str:
    """Non-recursive project workspace resolver with safe fallback."""
    try:
        from mcp_core.gateway import _resolve_project
        return _resolve_project(project, allow_all=allow_all)
    except Exception:
        p = (project or "").strip().lower()
        if p in ("all", "*", "any", "global") and allow_all:
            return "all"
        return p or os.getenv("PROXSYNTH_PROJECT", "default").strip().lower() or "default"


_IPV4_CIDR_PATTERN = re.compile(
    r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(?:/(?:[0-9]|[12][0-9]|3[0-2]))?$"
)

# Standard CVSS v4.0 Baseline Mappings for common vulnerability classes
CVSS_V4_MAPPINGS = {
    "SQL_INJECTION": {
        "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        "score": 9.3,
        "severity": "CRITICAL",
        "cwe": "CWE-89"
    },
    "BOLA_IDOR": {
        "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
        "score": 8.7,
        "severity": "HIGH",
        "cwe": "CWE-639"
    },
    "BFLA_ADMIN": {
        "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        "score": 8.8,
        "severity": "HIGH",
        "cwe": "CWE-285"
    },
    "SSRF": {
        "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:H/SI:H/SA:N",
        "score": 9.2,
        "severity": "CRITICAL",
        "cwe": "CWE-918"
    },
    "NUMERIC_LOGIC": {
        "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N",
        "score": 7.1,
        "severity": "HIGH",
        "cwe": "CWE-840"
    },
    "REFLECTED_XSS": {
        "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N",
        "score": 5.1,
        "severity": "MEDIUM",
        "cwe": "CWE-79"
    },
    "STORED_XSS": {
        "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:A/VC:N/VI:N/VA:N/SC:H/SI:H/SA:N",
        "score": 7.1,
        "severity": "HIGH",
        "cwe": "CWE-79"
    },
    "UNAUTHENTICATED_ACCESS": {
        "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        "score": 8.7,
        "severity": "HIGH",
        "cwe": "CWE-306"
    },
    "MASS_ASSIGNMENT": {
        "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
        "score": 8.5,
        "severity": "HIGH",
        "cwe": "CWE-915"
    },
    "CSRF": {
        "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
        "score": 8.5,
        "severity": "HIGH",
        "cwe": "CWE-352"
    },
    "CORS_MISCONFIG": {
        "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        "score": 7.5,
        "severity": "HIGH",
        "cwe": "CWE-942"
    },
    "OPEN_REDIRECT": {
        "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N",
        "score": 5.1,
        "severity": "MEDIUM",
        "cwe": "CWE-601"
    },
    "XXE_DESERIALIZE": {
        "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:N/SA:N",
        "score": 9.2,
        "severity": "CRITICAL",
        "cwe": "CWE-611"
    },
    "REQUEST_SMUGGLING": {
        "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:H/SA:N",
        "score": 8.7,
        "severity": "HIGH",
        "cwe": "CWE-444"
    },
    "CACHE_POISONING": {
        "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:H/VA:N/SC:N/SI:H/SA:N",
        "score": 7.5,
        "severity": "HIGH",
        "cwe": "CWE-349"
    },
    "RACE_CONDITION": {
        "vector": "CVSS:4.0/AV:N/AC:H/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
        "score": 7.1,
        "severity": "HIGH",
        "cwe": "CWE-362"
    },
    "LFI_PATH_TRAVERSAL": {
        "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        "score": 7.5,
        "severity": "HIGH",
        "cwe": "CWE-22"
    },
    "FILE_UPLOAD": {
        "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        "score": 9.3,
        "severity": "CRITICAL",
        "cwe": "CWE-434"
    },
    "JWT_SECURITY": {
        "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
        "score": 8.7,
        "severity": "HIGH",
        "cwe": "CWE-347"
    },
    "DEFAULT": {
        "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
        "score": 5.3,
        "severity": "MEDIUM",
        "cwe": "CWE-699"
    }
}


def _next_action(
    tool: str,
    rationale: str,
    confidence: float = 0.6,
    **arguments: Any
) -> Dict[str, Any]:
    """
    Builds a single machine-actionable directive so an autonomous LLM can chain the
    next step without re-reasoning. Every hexagon router attaches this as `next_action`.

    - tool:            the exact hexagon tool to call next (e.g. "proxsynth_audit")
    - arguments:       ready-to-pass kwargs (None values are dropped)
    - rationale:       why this is the highest-leverage next move
    - confidence:      0.0-1.0 heuristic confidence
    - auto_executable: True when confidence is high enough to run without a human gate
    """
    conf = max(0.0, min(1.0, float(confidence)))
    return {
        "tool": tool,
        "arguments": {k: v for k, v in arguments.items() if v is not None},
        "rationale": rationale,
        "confidence": round(conf, 2),
        "auto_executable": conf >= 0.7,
    }


# Verbose advisor focus label -> the proxsynth_audit `vuln_focus` enum the LLM must
# pass next. Ordered: more specific facets win over the generic injection/fuzz bucket.
_AUDIT_FOCUS_KEYWORDS = [
    ("swarm", ("SWARM", "WORKFLOW STATE MACHINE")),
    ("graphql", ("GRAPHQL",)),
    ("xss", ("XSS", "CROSS-SITE SCRIPTING", "CROSS SITE SCRIPTING")),
    # Specific hard-coverage categories win over the generic buckets below.
    ("open_redirect", ("OPEN REDIRECT", "OPEN_REDIRECT", "UNVALIDATED REDIRECT")),
    ("upload", ("FILE UPLOAD", "FILE_UPLOAD", "UNRESTRICTED UPLOAD", "UNRESTRICTED FILE")),
    ("lfi", ("LFI", "PATH TRAVERSAL", "PATH_TRAVERSAL", "LOCAL FILE INCLUSION", "LOCAL FILE")),
    ("xxe", ("XXE", "XML EXTERNAL ENTITY", "XML EXTERNAL")),
    ("csrf", ("CSRF", "CROSS-SITE REQUEST FORGERY", "CROSS SITE REQUEST FORGERY")),
    ("cors", ("CORS", "CROSS-ORIGIN", "CROSS ORIGIN")),
    ("race", ("RACE CONDITION", "RACE_CONDITION", "TOCTOU", "CONCURRENCY")),
    ("cache", ("CACHE POISON", "CACHE_POISON", "CACHE DECEPTION", "WEB CACHE")),
    ("jwt", ("JWT", "JSON WEB TOKEN", "TOKEN SECURITY", "TOKEN TAMPERING")),
    ("smuggling", ("REQUEST SMUGGLING", "REQUEST_SMUGGLING", "SMUGGLING", "HTTP DESYNC")),
    # OAST covers blind out-of-band callbacks only (redirects are routed above).
    ("oast", ("SSRF", "OAST", "CALLBACK", "OUT-OF-BAND")),
    ("access_control", ("BOLA", "IDOR", "OBJECT LEVEL", "FUNCTION LEVEL", "BFLA",
                        "ACCESS CONTROL", "ACCESS", "PRIVILEGE")),
    ("logic", ("NUMERIC", "LOGIC", "CURRENCY", "PRICE", "MASS ASSIGNMENT", "MASS_ASSIGNMENT",
               "WORKFLOW", "APPROVAL", "STATE MACHINE")),
    ("fuzz", ("INJECTION", "SQLI", "SQL INJECTION", "SSTI", "FUZZ", "STACK")),
]


def _audit_focus_from_suggestion(sugg: Dict[str, Any]) -> str:
    """Translate an advisor suggestion's verbose focus into a valid audit enum.

    Without this, the auto-chained next_action would hand proxsynth_audit a human
    string like 'Broken Object Level Authorization (BOLA / IDOR)' instead of
    'access_control', mis-routing the self-driving loop.
    """
    raw = str(sugg.get("focus") or sugg.get("vulnerability_focus") or "").upper()
    for enum_val, kws in _AUDIT_FOCUS_KEYWORDS:
        if any(k in raw for k in kws):
            return enum_val
    return "auto"


def _conf_label_to_num(label: Any) -> float:
    """Map an advisor confidence (HIGH/MEDIUM/LOW or a raw float) to a 0-1 score so
    `auto_executable` reflects real evidence strength: only HIGH-confidence follow-ups
    (>=0.7) auto-run; MEDIUM/LOW are surfaced but gated for a decision."""
    if isinstance(label, (int, float)):
        return max(0.0, min(1.0, float(label)))
    mapping = {"HIGH": 0.8, "MEDIUM": 0.6, "LOW": 0.45, "INFO": 0.4}
    return mapping.get(str(label or "").strip().upper(), 0.55)


def get_cvss_v4_rating(category: str) -> Dict[str, Any]:
    cat = (category or "").upper().replace("_", " ").replace("-", " ")
    if "OPEN REDIRECT" in cat or "UNVALIDATED REDIRECT" in cat:
        return CVSS_V4_MAPPINGS["OPEN_REDIRECT"]
    if "LFI" in cat.split() or "LFI" in cat or "PATH TRAVERSAL" in cat or "LOCAL FILE" in cat:
        return CVSS_V4_MAPPINGS["LFI_PATH_TRAVERSAL"]
    if "XXE" in cat or "XML EXTERNAL" in cat or "DESERIAL" in cat:
        return CVSS_V4_MAPPINGS["XXE_DESERIALIZE"]
    if "CSRF" in cat or "REQUEST FORGERY" in cat:
        return CVSS_V4_MAPPINGS["CSRF"]
    if "CORS" in cat or "CROSS ORIGIN" in cat:
        return CVSS_V4_MAPPINGS["CORS_MISCONFIG"]
    if "SMUGGLING" in cat or "DESYNC" in cat:
        return CVSS_V4_MAPPINGS["REQUEST_SMUGGLING"]
    if "CACHE POISON" in cat or "CACHE DECEPTION" in cat or "CACHE" in cat:
        return CVSS_V4_MAPPINGS["CACHE_POISONING"]
    if "RACE" in cat or "TOCTOU" in cat:
        return CVSS_V4_MAPPINGS["RACE_CONDITION"]
    if "UPLOAD" in cat:
        return CVSS_V4_MAPPINGS["FILE_UPLOAD"]
    if "JWT" in cat or "TOKEN" in cat:
        return CVSS_V4_MAPPINGS["JWT_SECURITY"]
    if "MASS ASSIGNMENT" in cat:
        return CVSS_V4_MAPPINGS["MASS_ASSIGNMENT"]
    if "STORED XSS" in cat:
        return CVSS_V4_MAPPINGS["STORED_XSS"]
    if "XSS" in cat:
        return CVSS_V4_MAPPINGS["REFLECTED_XSS"]
    if "SQL" in cat or "INJECTION" in cat:
        return CVSS_V4_MAPPINGS["SQL_INJECTION"]
    if "BOLA" in cat or "IDOR" in cat:
        return CVSS_V4_MAPPINGS["BOLA_IDOR"]
    if "BFLA" in cat or "FUNCTION LEVEL" in cat or "PRIVILEGE" in cat:
        return CVSS_V4_MAPPINGS["BFLA_ADMIN"]
    if "SSRF" in cat or "OAST" in cat:
        return CVSS_V4_MAPPINGS["SSRF"]
    if "LOGIC" in cat or "NUMERIC" in cat or "PRICE" in cat:
        return CVSS_V4_MAPPINGS["NUMERIC_LOGIC"]
    if "UNAUTHENTICATED" in cat or "UNAUTH" in cat:
        return CVSS_V4_MAPPINGS["UNAUTHENTICATED_ACCESS"]
    return CVSS_V4_MAPPINGS["DEFAULT"]


# ==============================================================================
# 1. RECON INTENT ROUTER
# ==============================================================================
async def recon_intent_router(
    target: str,
    mode: str = "auto",
    project: Optional[str] = None,
    max_pages: int = 15,
    concurrency: int = 40,
    max_depth: int = 2,
    ports_profile: str = "top_100"
) -> Dict[str, Any]:
    """
    Cognitive Recon Facet:
    Autonomously classifies targets into IP/CIDR, OpenAPI specification, Web URL,
    or Root Domain, and executes the appropriate discovery engine.
    """
    clean_target = (target or "").strip()
    if not clean_target:
        return {"status": "error", "message": "Target string cannot be empty."}

    proj = _resolve_proj(project, allow_all=False)
    clean_mode = (mode or "auto").strip().lower()

    # Heuristic Mode Classification
    if clean_mode == "auto":
        target_lower = clean_target.lower()
        if clean_target.startswith("ip:") or _IPV4_CIDR_PATTERN.match(clean_target):
            clean_mode = "ports"
        elif (
            target_lower.endswith((".json", ".yaml", ".yml"))
            or "swagger" in target_lower
            or "openapi" in target_lower
        ):
            clean_mode = "openapi"
        elif clean_target.startswith(("http://", "https://")):
            clean_mode = "spider"
        else:
            clean_mode = "domain"

    # Execution Router
    if clean_mode == "ports":
        ip_target = clean_target.replace("ip:", "").strip()
        from backend.network_scanner import scan_target_ports
        res = await scan_target_ports(
            target=ip_target,
            ports_profile=ports_profile,
            concurrency=concurrency,
            project=proj,
            audit_misconfigs=True
        )
        return {
            "status": "success",
            "facet": "recon",
            "routed_engine": "network_port_scanner",
            "target": ip_target,
            "project": proj,
            "results": res,
            "cognitive_advice": "Open ports registered in Attack Knowledge Graph. Run proxsynth_audit on HTTP services.",
            "next_action": _next_action(
                "proxsynth_autonomous_step",
                "Ports mapped into the graph; let the overseer pick the highest-leverage HTTP service to audit.",
                confidence=0.72, project=proj
            )
        }

    elif clean_mode == "openapi":
        from backend.api_importer import import_api_schema
        res = await import_api_schema(
            spec_source=clean_target,
            target_base_url="",
            project=proj
        )
        return {
            "status": "success",
            "facet": "recon",
            "routed_engine": "openapi_spec_importer",
            "target": clean_target,
            "project": proj,
            "results": res,
            "cognitive_advice": "Imported API endpoints into Knowledge Graph. Run proxsynth_audit with vuln_focus='auto'.",
            "next_action": _next_action(
                "proxsynth_autonomous_step",
                "Schema endpoints are now in the graph; drive the autonomous audit loop over them.",
                confidence=0.75, project=proj
            )
        }

    elif clean_mode == "spider":
        url_target = clean_target
        if not url_target.startswith(("http://", "https://")):
            url_target = f"http://{url_target}"

        _spider_scope_db = SessionLocal()
        try:
            _spider_scope_ok, _spider_scope_reason = await async_check_scope(proj, url_target, _spider_scope_db)
        finally:
            _spider_scope_db.close()
        if not _spider_scope_ok:
            return {
                "status": "error",
                "facet": "recon",
                "code": "OUT_OF_SCOPE",
                "blocked": True,
                "message": f"Blocked by Proxynth Scope Guard: {_spider_scope_reason}",
                "target": url_target,
                "project": proj,
            }

        from backend.spider_engine import crawl_and_map_target
        res = await crawl_and_map_target(
            root_url=url_target,
            max_depth=max_depth,
            max_pages=max_pages,
            project=proj
        )
        mapped_count = res.get("endpoints_discovered_count", len(res.get("discovered_endpoints", [])))
        return {
            "status": "success",
            "facet": "recon",
            "routed_engine": "playwright_spa_spider",
            "target": url_target,
            "project": proj,
            "results": res,
            "cognitive_advice": f"Mapped {mapped_count} endpoints. Inspect with proxsynth_traffic or proxsynth_audit.",
            "next_action": _next_action(
                "proxsynth_autonomous_step",
                f"Crawl mapped {mapped_count} endpoints; hand off to the overseer to audit them in priority order.",
                confidence=0.78, project=proj
            )
        }

    elif clean_mode in ("domain", "health"):
        domain_name = clean_target.replace("domain:", "").strip()
        parsed = urllib.parse.urlparse(domain_name)
        host = parsed.netloc if parsed.netloc else parsed.path.split("/")[0]

        _health_scope_db = SessionLocal()
        try:
            _health_scope_ok, _health_scope_reason = await async_check_scope(proj, f"https://{host}", _health_scope_db)
        finally:
            _health_scope_db.close()
        if not _health_scope_ok:
            return {
                "status": "error",
                "facet": "recon",
                "code": "OUT_OF_SCOPE",
                "blocked": True,
                "message": f"Blocked by Proxynth Scope Guard: {_health_scope_reason}",
                "target": host,
                "project": proj,
            }

        # Register asset
        upsert_target_asset(
            project=proj,
            host=host,
            ip="",
            tags=["recon_discovered"]
        )

        # Probe health
        test_url = f"https://{host}"
        health_res = await probe_target_health(url=test_url, timeout=8.0, project=proj)
        if health_res.get("status") != "online":
            test_url = f"http://{host}"
            health_res = await probe_target_health(url=test_url, timeout=8.0, project=proj)

        return {
            "status": "success",
            "facet": "recon",
            "routed_engine": "domain_surface_probe",
            "target": host,
            "project": proj,
            "asset_registered": host,
            "health_probe": health_res,
            "cognitive_advice": f"Host '{host}' registered. Proceed with proxsynth_recon(target='{test_url}', mode='spider').",
            "next_action": _next_action(
                "proxsynth_recon",
                f"Host registered and reachable at {test_url}; crawl it to harvest endpoints into the graph.",
                confidence=0.8, target=test_url, mode="spider", project=proj
            )
        }

    elif clean_mode == "js_miner":
        from backend.js_miner import mine_javascript
        res = await mine_javascript(
            content_or_url=clean_target,
            project=proj,
            auto_register=True
        )
        return {
            "status": "success",
            "facet": "recon",
            "routed_engine": "js_miner",
            "target": clean_target,
            "project": proj,
            "results": res,
            "next_action": _next_action(
                "proxsynth_autonomous_step",
                "JS mining completed; advance the autonomous loop to audit newly discovered endpoints.",
                confidence=0.75, project=proj
            )
        }

    elif clean_mode == "hidden_endpoints":
        parsed_he = urllib.parse.urlparse(clean_target)
        host = parsed_he.netloc if parsed_he.netloc else parsed_he.path.split("/")[0]
        from backend.api_spec_inferrer import infer_endpoints_from_observed
        res = infer_endpoints_from_observed(
            host=host,
            project=proj,
            auto_register_to_graph=True
        )
        return {
            "status": "success",
            "facet": "recon",
            "routed_engine": "hidden_endpoints_inferrer",
            "target": host,
            "project": proj,
            "results": res,
            "next_action": _next_action(
                "proxsynth_autonomous_step",
                "Predicted hidden endpoints registered; let the overseer probe them in priority order.",
                confidence=0.74, project=proj
            )
        }

    return {"status": "error", "message": f"Unrecognized recon mode '{clean_mode}'"}


# ==============================================================================
# 2. TRAFFIC INTENT ROUTER
# ==============================================================================
async def traffic_intent_router(
    url: Optional[str] = None,
    action: str = "auto",
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    body: Optional[str] = None,
    log_id_a: Optional[int] = None,
    log_id_b: Optional[int] = None,
    payload: Optional[str] = None,
    query_search: Optional[str] = None,
    project: Optional[str] = None,
    allow_unobserved: bool = False,
    token_budget: Optional[int] = None,
    highlight_reflection: bool = True
) -> Dict[str, Any]:
    """
    Cognitive Traffic Facet:
    Proxies HTTP requests with WAF auto-heal and distillation if >50KB,
    performs semantic differential analysis when given two logs, or searches traffic history.
    """
    proj = _resolve_proj(project, allow_all=False)
    clean_action = (action or "auto").strip().lower()

    # Heuristic Action Classification
    if clean_action == "auto":
        if log_id_a is not None and log_id_b is not None:
            clean_action = "diff"
        elif log_id_a is not None and not url:
            clean_action = "distill"
        elif query_search:
            clean_action = "search"
        elif url:
            clean_action = "send"
        elif payload and not url:
            clean_action = "vault"
        else:
            clean_action = "search"

    db = SessionLocal()
    try:
        # Differential Semantic Analysis
        if clean_action in ("diff", "semantic_diff"):
            if not log_id_a or not log_id_b:
                return {"status": "error", "message": "Differential action requires both log_id_a and log_id_b."}

            log_a = db.query(HttpLog).filter(HttpLog.id == log_id_a).first()
            log_b = db.query(HttpLog).filter(HttpLog.id == log_id_b).first()
            if not log_a or not log_b:
                return {"status": "error", "message": "One or both specified HttpLog records not found."}

            resp_dict_a = {
                "status_code": log_a.status_code or 200,
                "body": log_a.response_body or "",
                "headers": {}
            }
            if log_a.response_headers:
                try:
                    resp_dict_a["headers"] = json.loads(log_a.response_headers) if isinstance(log_a.response_headers, str) else log_a.response_headers
                except Exception:
                    pass

            resp_dict_b = {
                "status_code": log_b.status_code or 200,
                "body": log_b.response_body or "",
                "headers": {}
            }
            if log_b.response_headers:
                try:
                    resp_dict_b["headers"] = json.loads(log_b.response_headers) if isinstance(log_b.response_headers, str) else log_b.response_headers
                except Exception:
                    pass

            diff_res = compute_semantic_diff(resp_dict_a, resp_dict_b)
            soft_a = detect_soft_errors(log_a.status_code, log_a.response_body or "")
            soft_b = detect_soft_errors(log_b.status_code, log_b.response_body or "")
            sim_ratio = diff_res.get("normalized_similarity", 1.0)

            return {
                "status": "success",
                "facet": "traffic",
                "action": "semantic_diff",
                "log_a": {"id": log_a.id, "url": log_a.url, "status": log_a.status_code, "soft_error": soft_a},
                "log_b": {"id": log_b.id, "url": log_b.url, "status": log_b.status_code, "soft_error": soft_b},
                "similarity_ratio": sim_ratio,
                "raw_similarity": diff_res.get("raw_similarity", 1.0),
                "is_anomalous_difference": sim_ratio < 0.85,
                "diff_summary": diff_res.get("diff_preview", "Identical")[:3000] if diff_res.get("diff_preview") else "Identical"
            }

        # Response Distillation
        elif clean_action == "distill":
            target_body = body
            ct = "text/html"
            if log_id_a:
                target_log = db.query(HttpLog).filter(HttpLog.id == log_id_a).first()
                if not target_log:
                    return {"status": "error", "message": f"HttpLog #{log_id_a} not found."}
                target_body = target_log.response_body or ""
                if target_log.response_headers:
                    try:
                        rh = json.loads(target_log.response_headers) if isinstance(target_log.response_headers, str) else target_log.response_headers
                        ct = rh.get("content-type") or rh.get("Content-Type") or ct
                    except Exception:
                        pass

            dist = distill_http_response(
                body=target_body or "",
                content_type=ct,
                max_tokens=token_budget,
                reflected_query=(body or payload) if highlight_reflection else None
            )
            return {
                "status": "success",
                "facet": "traffic",
                "action": "distill",
                "distilled": dist
            }

        # Payload Vault Action
        elif clean_action == "vault":
            records = []
            if payload:
                db_payload = CapturedPayload(
                    project=proj,
                    raw_payload=payload,
                    vuln_type="CUSTOM",
                    notes="Ingested via traffic router vault action"
                )
                db.add(db_payload)
                db.commit()
                db.refresh(db_payload)
                records.append({"id": db_payload.id, "payload": db_payload.raw_payload, "type": db_payload.vuln_type})
            else:
                vault_items = db.query(CapturedPayload).filter(CapturedPayload.project == proj).order_by(CapturedPayload.id.desc()).limit(15).all()
                for v in vault_items:
                    records.append({"id": v.id, "payload": v.raw_payload, "type": v.vuln_type})
            return {
                "status": "success",
                "facet": "traffic",
                "action": "vault",
                "total_records": len(records),
                "items": records,
                "vault_entries": records
            }

        # Search Traffic
        elif clean_action == "search":
            q = db.query(HttpLog)
            if proj != "all":
                q = q.filter(HttpLog.project == proj)
            if query_search:
                like_term = f"%{query_search}%"
                q = q.filter(
                    (HttpLog.url.ilike(like_term)) |
                    (HttpLog.request_body.ilike(like_term)) |
                    (HttpLog.response_body.ilike(like_term))
                )
            logs = q.order_by(HttpLog.id.desc()).limit(15).all()
            items = []
            for l in logs:
                items.append({
                    "id": l.id,
                    "method": l.method,
                    "url": l.url,
                    "status_code": l.status_code,
                    "flag_status": l.flag_status,
                    "time": l.timestamp
                })
            return {
                "status": "success",
                "facet": "traffic",
                "action": "search",
                "total_matched": len(items),
                "items": items
            }

        # Send HTTP Request with WAF Auto-Heal & Auto-Distillation
        elif clean_action == "send":
            if not url:
                return {"status": "error", "message": "Action 'send' requires target 'url'."}

            req_headers = dict(headers or {})
            clean_method = (method or "GET").upper()
            parsed_url = urllib.parse.urlparse(url)
            host = parsed_url.netloc or "default"

            # --- DB phase 1: scope check + session read, then release the session
            # BEFORE any network I/O. Holding a sync SQLite session open across a
            # 15s+ httpx round-trip serializes writers and triggers "database is
            # locked" under the Swarm worker pool. Read fast, close, then dispatch.
            is_allowed, block_reason = await async_check_scope(proj, url, db)
            if not is_allowed:
                return {"status": "error", "message": f"Blocked by Proxynth Scope Guard: {block_reason}"}

            # Pre-Flight Route Reality Filter (Anti-Hallucination Guard)
            from backend.route_reality_filter import is_endpoint_observed_in_graph
            is_real_route, reality_reason = is_endpoint_observed_in_graph(url, proj, db)
            if not is_real_route and not allow_unobserved:
                return {
                    "status": "error",
                    "code": "TARGET_ROUTE_NOT_OBSERVED",
                    "facet": "traffic",
                    "message": f"Pre-Flight Reality Filter: {reality_reason}",
                    "cognitive_advice": "LLM attempted to test an unobserved endpoint. Run proxsynth_recon(target='...', mode='spider') to discover real routes, or set allow_unobserved=True."
                }

            if not any(k.lower() in ("authorization", "cookie") for k in req_headers.keys()):
                sess = next(iter(_matching_sessions_for_host(db, proj, host)), None)
                if sess:
                    try:
                        st = sess.get_decrypted_state()
                        if st.get("bearer_token"):
                            b_tok = st["bearer_token"]
                            req_headers["Authorization"] = f"Bearer {b_tok}" if not b_tok.lower().startswith("bearer ") else b_tok
                        for k, v in (st.get("auth_headers") or {}).items():
                            req_headers[k] = v
                    except Exception:
                        pass

            try:
                from backend.custom_headers import apply_custom_headers
                req_headers = apply_custom_headers(req_headers, proj, url)
            except Exception:
                pass

            db.close()  # release the SQLite writer lock for the network phase

            # --- Network phase: no DB session held ---
            req_body_bytes = body.encode("utf-8") if body else None
            try:
                from backend.http2_support import http2_outbound_enabled
                _http2_outbound = bool(http2_outbound_enabled())
            except Exception:
                _http2_outbound = False
            from backend.custom_headers import request_with_safe_redirects
            async with httpx.AsyncClient(timeout=15.0, verify=False, follow_redirects=False, http2=_http2_outbound) as client:
                resp = await request_with_safe_redirects(
                    client,
                    clean_method,
                    url,
                    headers=req_headers,
                    content=req_body_bytes,
                    project=proj,
                    scope_checker=async_check_scope,
                )

            try:
                resp_body_text = resp.text
            except Exception:
                resp_body_text = resp.content.decode("utf-8", errors="replace") if hasattr(resp, "content") else ""
            status = resp.status_code

            # WAF Auto-Heal: a retry that still returns any WAF-block code
            # (403/406/429) is NOT healed. 429 must be in the success filter too,
            # or a rate-limited retry gets falsely reported as an evasion success.
            waf_healed = False
            if status in (403, 406, 429):
                from backend.waf_mutator import mutate_payload, generate_evasion_headers
                evasion_hdrs = dict(req_headers)
                evasion_hdrs.update(generate_evasion_headers(target_host=host))

                mutated_body = body
                if body:
                    mut_res = mutate_payload(raw_payload=body, strategy="ALL")
                    mut_list = [m.get("payload") for m in mut_res.get("mutations", []) if m.get("payload")]
                    if mut_list:
                        mutated_body = mut_list[0]

                if mutated_body != body or evasion_hdrs != req_headers:
                    async with httpx.AsyncClient(timeout=15.0, verify=False, follow_redirects=False, http2=_http2_outbound) as client:
                        resp_retry = await request_with_safe_redirects(
                            client,
                            clean_method,
                            url,
                            headers=evasion_hdrs,
                            content=mutated_body.encode("utf-8") if mutated_body else None,
                            project=proj,
                            scope_checker=async_check_scope,
                        )
                    if resp_retry.status_code not in (403, 406, 429):
                        resp = resp_retry
                        try:
                            resp_body_text = resp.text
                        except Exception:
                            resp_body_text = resp.content.decode("utf-8", errors="replace") if hasattr(resp, "content") else ""
                        status = resp.status_code
                        waf_healed = True

            # Protocol / gRPC detection (HTTP/2 status + structured summary for logs)
            _resp_http_version = "HTTP/1.1"
            try:
                from backend.http2_support import response_http_version, get_response_trailers
                from backend.grpc_codec import (
                    is_grpc_content_type,
                    summarize_grpc,
                    format_grpc_log_summary,
                )
                _resp_http_version = response_http_version(resp)
                _req_ct = ""
                for _hk, _hv in (req_headers or {}).items():
                    if str(_hk).lower() == "content-type":
                        _req_ct = str(_hv)
                        break
                _resp_ct = str((resp.headers or {}).get("content-type", "") or "")
                _grpc_detected = bool(is_grpc_content_type(_req_ct) or is_grpc_content_type(_resp_ct))
                _grpc_summary_text = None
                if _grpc_detected:
                    try:
                        _resp_bytes = resp.content if hasattr(resp, "content") else str(resp_body_text).encode("utf-8", "replace")
                        if isinstance(_resp_bytes, str):
                            _resp_bytes = _resp_bytes.encode("utf-8", "replace")
                        _grpc_summary_text = format_grpc_log_summary(
                            summarize_grpc(dict(resp.headers or {}), _resp_bytes, get_response_trailers(resp), _resp_ct)
                        )
                    except Exception:
                        _grpc_summary_text = None
            except Exception:
                _grpc_detected = False
                _grpc_summary_text = None

            # Passive auth token sniffing & workflow entity tracking
            try:
                from backend.workflow_tracker import passive_sniff_auth_tokens, track_response_entities
                passive_sniff_auth_tokens(
                    host=host,
                    project=proj,
                    status_code=status,
                    res_headers=dict(resp.headers),
                    res_body=resp_body_text,
                    req_url=url
                )
                track_response_entities(
                    host=host,
                    project=proj,
                    endpoint=parsed_url.path or "/",
                    method=clean_method,
                    status_code=status,
                    res_body=resp_body_text
                )
            except Exception:
                pass

            # Auto-Distillation & Token Clamping for AI Pentest Harness
            ct = resp.headers.get("content-type", "")
            dist = distill_http_response(
                resp_body_text,
                content_type=ct,
                max_tokens=token_budget or 500,
                reflected_query=body if highlight_reflection else None
            )
            distilled_summary = dist.get("compact_summary")
            token_stats = dist.get("stats", {})

            # --- DB phase 2: persist on a FRESH short-lived session ---
            wdb = SessionLocal()
            try:
                try:
                    from backend.custom_headers import redact_headers, redact_secret_values
                    logged_req_headers = redact_headers(proj, req_headers, url)
                    logged_resp_headers = redact_headers(proj, dict(resp.headers), url)
                    if _grpc_summary_text is not None:
                        logged_resp_body = redact_secret_values(proj, _grpc_summary_text)
                    else:
                        logged_resp_body = redact_secret_values(proj, resp_body_text[:500000])
                except Exception:
                    logged_req_headers = req_headers
                    logged_resp_headers = dict(resp.headers)
                    logged_resp_body = _grpc_summary_text if _grpc_summary_text is not None else resp_body_text[:500000]
                log_entry = HttpLog(
                    project=proj,
                    method=clean_method,
                    url=url,
                    host=host,
                    path=parsed_url.path or "/",
                    request_headers=json.dumps(logged_req_headers),
                    request_body=body or "",
                    response_headers=json.dumps(logged_resp_headers),
                    response_body=logged_resp_body,
                    status_code=status,
                    flag_status="UNFLAGGED",
                    http_version=_resp_http_version,
                    grpc_detected=bool(_grpc_detected),
                    h2_upgrade_requested=False
                )
                wdb.add(log_entry)
                wdb.commit()
                wdb.refresh(log_entry)
                new_log_id = log_entry.id
            finally:
                wdb.close()

            # Follow-up Cognitive Attack Suggestions (pure CPU, no DB held)
            suggestions = suggest_attack_actions(
                url=url,
                method=clean_method,
                headers=req_headers,
                body=body,
                response_status=status,
                response_body=resp_body_text,
                log_id=new_log_id,
                response_headers=dict(resp.headers)
            )

            # Promote the single highest-leverage follow-up into a machine-actionable
            # next_action so an autonomous LLM can chain straight into an audit.
            top = suggestions[0] if suggestions else {}
            focus = _audit_focus_from_suggestion(top)
            next_action = _next_action(
                "proxsynth_audit",
                top.get("trigger_reason") or top.get("rationale") or top.get("reason")
                or "Response captured; run the heuristic audit engine on this endpoint.",
                confidence=_conf_label_to_num(top.get("confidence")) if suggestions else 0.5,
                target_url=url, vuln_focus=focus, log_id=new_log_id, project=proj
            )

            return {
                "status": "success",
                "facet": "traffic",
                "action": "send",
                "log_id": new_log_id,
                "url": url,
                "status_code": status,
                "http_version": _resp_http_version,
                "grpc_detected": bool(_grpc_detected),
                "waf_auto_healed": waf_healed,
                "response_body_length": len(resp_body_text),
                "distilled_summary": distilled_summary,
                "token_savings": token_stats,
                "body_preview": (resp_body_text[:500] if not distilled_summary else None),
                "recommended_follow_ups": suggestions[:3],
                "next_action": next_action
            }

        return {"status": "error", "message": f"Unsupported traffic action '{clean_action}'"}
    finally:
        db.close()


# ==============================================================================
# 3. AUDIT INTENT ROUTER
# ==============================================================================
async def audit_intent_router(
    target_url: Optional[str] = None,
    vuln_focus: str = "auto",
    log_id: Optional[int] = None,
    params: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
    method: str = "GET",
    body: Optional[str] = None,
    project: Optional[str] = None,
    auto_exploit: bool = False
) -> Dict[str, Any]:
    """
    Cognitive Audit Facet:
    Evaluates target parameters and state, heuristically routing to:
    - Two-Tier 3-Way Replay (BOLA/BFLA/Unauth) when multiple roles or object IDs are detected
    - Numeric Business Logic Fuzzer when financial/quantity fields are present
    - In-House OAST Canary Sprayer for SSRF / callback vectors
    - Headless Chromium DOM Oracle for XSS / reflected sinks
    """
    proj = _resolve_proj(project, allow_all=False)
    db = SessionLocal()
    try:
        # Resolve URL/Log if log_id provided
        if log_id and not target_url:
            log_record = db.query(HttpLog).filter(HttpLog.id == log_id).first()
            if log_record:
                target_url = log_record.url
                method = log_record.method or "GET"
                body = log_record.request_body or body
                if not headers and log_record.request_headers:
                    try:
                        headers = json.loads(log_record.request_headers)
                    except Exception:
                        pass

        if not target_url:
            return {"status": "error", "message": "Audit facet requires target_url or valid log_id."}

        # Integrate params into target_url if supplied
        if params and isinstance(params, dict):
            parsed_params_url = urllib.parse.urlparse(target_url)
            existing_qs = urllib.parse.parse_qs(parsed_params_url.query)
            for k, v in params.items():
                existing_qs[str(k)] = [str(v)]
            new_qs = urllib.parse.urlencode({k: v[0] for k, v in existing_qs.items()})
            target_url = urllib.parse.urlunparse((
                parsed_params_url.scheme,
                parsed_params_url.netloc,
                parsed_params_url.path,
                parsed_params_url.params,
                new_qs,
                parsed_params_url.fragment
            ))

        # Fail-closed unified scope gate AFTER URL resolution and BEFORE custom-header
        # injection / synthetic log creation / engine dispatch. No outbound engine may
        # be invoked for an out-of-scope target (strict or legacy guardrails).
        # Enforce against both the resolved project and the source log's project (when
        # they differ) so a mismatched/omitted project argument cannot bypass strict scope.
        scope_projects = [proj]
        if log_id:
            try:
                row_proj = db.query(HttpLog.project).filter(HttpLog.id == log_id).first()
                log_proj = (row_proj[0] or "").strip().lower() if row_proj else ""
                if log_proj and log_proj not in scope_projects:
                    scope_projects.append(log_proj)
            except Exception:
                pass
        is_allowed, block_reason = True, None
        for _scope_proj in scope_projects:
            is_allowed, block_reason = await async_check_scope(_scope_proj, target_url, db)
            if not is_allowed:
                break
        if not is_allowed:
            norm_reason = str(block_reason or "Blocked by EngagementScope policy.").strip()
            if not norm_reason.upper().startswith("OUT_OF_SCOPE"):
                norm_reason = f"OUT_OF_SCOPE: {norm_reason}"
            return {
                "status": "error",
                "facet": "audit",
                "code": "OUT_OF_SCOPE",
                "blocked": True,
                "reason": norm_reason,
                "message": f"Blocked by Proxynth Scope Guard: {norm_reason}",
                "target_url": target_url,
                "project": proj,
            }

        # Rehydrate redacted log headers (***) from current project headers before any replay.
        if headers:
            try:
                from backend.custom_headers import apply_custom_headers
                headers = apply_custom_headers(dict(headers), proj, target_url)
            except Exception:
                pass

        clean_focus = (vuln_focus or "auto").strip().lower()
        parsed_url = urllib.parse.urlparse(target_url)
        path = parsed_url.path or "/"
        query_dict = urllib.parse.parse_qs(parsed_url.query)
        host = parsed_url.netloc or ""

        # A captured flow (log_id) under 'auto' warrants BOTH the access-control and the
        # business-logic engines, so chain them rather than letting the heuristic below
        # collapse to a single focus. Runs before heuristic classification by design.
        if log_id and clean_focus == "auto":
            clean_focus = "chain"

        # Heuristic Vulnerability Classification
        if clean_focus == "auto":
            domain_sessions = len(_matching_sessions_for_host(db, proj, host))

            has_object_id = bool(_OBJECT_ID_PATH_PATTERN.search(path))
            has_admin_path = bool(_ADMIN_PATH_PATTERN.search(path))
            has_numeric_param = any(_NUMERIC_PARAM_PATTERN.match(k) for k in query_dict.keys()) or (params and any(_NUMERIC_PARAM_PATTERN.match(str(k)) for k in params.keys()))
            has_ssrf_param = any(_SSRF_PARAM_PATTERN.match(k) or _OPEN_REDIRECT_PARAM_PATTERN.match(k) for k in query_dict.keys())
            has_graphql = bool(_GRAPHQL_PATH_PATTERN.search(path)) or (body and _GRAPHQL_BODY_PATTERN.search(body))
            has_file_param = (
                any(str(k).lower() in ("file", "filename", "path", "page", "template", "doc", "download", "folder", "dir", "lang") for k in query_dict.keys())
                or any(tok in path.lower() for tok in ("/download", "/file", "/files/", "/render", "/include", "/view"))
            )

            # 1. Numeric / Pricing / Commercial Logic Flaws
            if has_numeric_param:
                clean_focus = "logic"
            # 2. SSRF / Out-of-band Callbacks
            elif has_ssrf_param:
                clean_focus = "oast"
            # 2b. Local File Inclusion / Path Traversal surface
            elif has_file_param:
                clean_focus = "lfi"
            # 3. Broken Access Control (BOLA / BFLA)
            elif has_object_id or has_admin_path or (domain_sessions >= 2):
                clean_focus = "access_control"
            # 4. GraphQL Attack Surface
            elif has_graphql:
                clean_focus = "graphql"
            # 5. Fallback: Param Fuzzing
            else:
                clean_focus = "fuzz"

        # Execution Router
        if clean_focus in ("chain", "access_logic", "access_and_logic", "bac_logic"):
            # Captured flow -> chain the BAC family audit (BOLA/IDOR/BFLA) and the
            # workflow-aware business-logic audit back-to-back, confidence-gated to >=80%.
            target_log_id = log_id
            if not target_log_id:
                try:
                    from backend.custom_headers import redact_headers
                    synth_req_headers = redact_headers(proj, headers or {}, target_url)
                except Exception:
                    synth_req_headers = headers or {}
                log_synth = HttpLog(
                    project=proj, method=method.upper(), url=target_url,
                    host=parsed_url.netloc or "default", path=path,
                    request_headers=json.dumps(synth_req_headers), request_body=body or "",
                    status_code=200, flag_status="UNFLAGGED",
                )
                db.add(log_synth)
                db.commit()
                db.refresh(log_synth)
                target_log_id = log_synth.id
            db.close()  # release before network-heavy replays
            from backend.access_logic_chain import audit_access_and_logic_chain
            chain = await audit_access_and_logic_chain(log_id=target_log_id, project=proj, ws_broadcast_callback=None)
            if chain.get("status") == "error":
                return chain
            na = chain.get("next_action") or _next_action(
                "proxsynth_session",
                "No >=80%-confidence access-control / business-logic finding on this flow. Register a true "
                "low-privilege identity for this domain, then re-run the chain for deeper BFLA/BOLA coverage.",
                confidence=0.5, action="set", project=proj,
            )
            return {
                "status": "success",
                "facet": "audit",
                "vulnerability_focus": "Access Control + Business Logic Chain (BOLA / IDOR / BFLA / Approval / Mass-Assignment)",
                "routed_engine": "access_and_logic_chain",
                "target_url": target_url,
                "project": proj,
                "decision": chain.get("decision"),
                "confidence": chain.get("confidence"),
                "confidence_gate": chain.get("confidence_gate"),
                "vectors_tested": chain.get("vectors_tested", []),
                "engines_run": chain.get("engines_run", []),
                "sub_decisions": chain.get("sub_decisions", {}),
                "confirmed_count": chain.get("confirmed_count", 0),
                "candidate_count": chain.get("candidate_count", 0),
                "findings": chain.get("findings", []),
                "review_candidates": chain.get("review_candidates", []),
                "idor_enumeration": chain.get("idor_enumeration", []),
                "recommendation": chain.get("recommendation"),
                "next_action": na,
            }

        if clean_focus in ("access_control", "bola", "bfla", "idor"):
            # Captured flow (log_id) -> run the DIRECT multi-vector BAC audit (BOLA/IDOR/BFLA)
            # which returns a per-vector validity decision + confidence the LLM can act on at
            # once, replaying the flow under every registered identity. The heavier two-tier
            # orchestrator below is the fallback for a bare target_url with two explicit sessions.
            if log_id:
                db.close()  # release before network-heavy replays
                from backend.bola_matrix import audit_bac_flow
                bac = await audit_bac_flow(log_id=log_id, project=proj, ws_broadcast_callback=None)
                cvss_info = get_cvss_v4_rating("BOLA_IDOR")
                na = bac.get("next_action") or _next_action(
                    "proxsynth_session",
                    "Register a second, low-privilege identity for this domain, then re-run the access-control "
                    "audit so vertical (BFLA) and cross-user (BOLA) coverage is complete.",
                    confidence=0.5, action="set", project=proj
                )
                return {
                    "status": "success",
                    "facet": "audit",
                    "vulnerability_focus": "Broken Access Control (BOLA / IDOR / BFLA)",
                    "routed_engine": "direct_bac_flow_audit",
                    "target_url": target_url,
                    "project": proj,
                    "cvss_v4_baseline": cvss_info,
                    "decision": bac.get("decision"),
                    "confidence": bac.get("confidence"),
                    "vectors_tested": bac.get("vectors_tested", []),
                    "identities_tested": bac.get("identities_tested", []),
                    "findings": bac.get("findings", []),
                    "idor_enumeration": bac.get("idor_enumeration", []),
                    "recommendation": bac.get("recommendation"),
                    "next_action": na,
                }

            from backend.access_control_orchestrator import AccessControlOrchestrator
            orch = AccessControlOrchestrator(project=proj)
            sess_a = {"token": "", "auth_headers": {}}
            sess_b = {"token": "", "auth_headers": {}}

            # Prioritize host-specific identities (boundary match, not substring)
            sessions = _matching_sessions_for_host(db, proj, host)
            if len(sessions) < 2:
                sessions = db.query(ActiveSession).filter(ActiveSession.project == proj).all()

            if len(sessions) >= 2:
                # BOLA/BFLA depends on WHICH identity is the victim vs the attacker,
                # so pick deterministically by role rather than arbitrary insertion
                # order. Prefer an explicit low-privilege "attacker" (user/user_b/
                # attacker) as A and a distinct "victim/admin/owner" identity as B.
                def _role(s):
                    return (getattr(s, "identity_role", "") or "").strip().lower()

                attacker_roles = ("user_a", "user", "attacker", "low", "guest")
                victim_roles = ("user_b", "victim", "admin", "owner", "tenant_b", "high")

                ident_a = next((s for s in sessions if _role(s) in attacker_roles), None)
                ident_b = next((s for s in sessions if _role(s) in victim_roles and s is not ident_a), None)
                # Fall back to a stable ordering (by role name, then id) so repeated
                # runs pair the same two identities every time.
                ordered = sorted(sessions, key=lambda s: (_role(s), s.id))
                if ident_a is None:
                    ident_a = ordered[0]
                if ident_b is None:
                    ident_b = next((s for s in ordered if s is not ident_a), ordered[-1])

                st_a = ident_a.get_decrypted_state()
                st_b = ident_b.get_decrypted_state()
                sess_a["token"] = st_a.get("bearer_token", "")
                sess_a["auth_headers"] = st_a.get("auth_headers", {})
                sess_b["token"] = st_b.get("bearer_token", "")
                sess_b["auth_headers"] = st_b.get("auth_headers", {})

            target_base = f"{parsed_url.scheme}://{parsed_url.netloc}" if parsed_url.netloc else target_url
            res = await orch.execute_full_campaign(
                target_base=target_base,
                session_a=sess_a,
                session_b=sess_b,
                endpoints=[{"url": target_url, "method": method, "headers": headers or {}, "body": body or ""}],
                test_unauthenticated=True,
                export_nuclei=auto_exploit
            )
            cvss_info = get_cvss_v4_rating("BOLA_IDOR")
            return {
                "status": "success",
                "facet": "audit",
                "vulnerability_focus": "Broken Access Control (BOLA / BFLA / Unauthenticated)",
                "routed_engine": "two_tier_access_control_orchestrator",
                "target_url": target_url,
                "project": proj,
                "cvss_v4_baseline": cvss_info,
                "findings_summary": res.get("findings_summary", {}),
                "findings": res.get("findings", []),
                "remediation": "Enforce server-side tenancy boundary checks and object-level permission validators.",
                "next_action": (
                    _next_action(
                        "proxsynth_verify_and_export",
                        "Access-control finding detected; run the deterministic oracle to confirm and export a PoC.",
                        confidence=0.82,
                        finding_id=(res.get("findings") or [{}])[0].get("id"),
                        project=proj
                    ) if res.get("findings")
                    else _next_action(
                        "proxsynth_autonomous_step",
                        "No access-control break here; let the overseer advance to the next endpoint.",
                        confidence=0.7, project=proj
                    )
                )
            }

        elif clean_focus in ("exploit_chain", "chain_rules", "chain_plan"):
            from backend.chain_engine import synthesize_chains_from_rules
            rule_res = synthesize_chains_from_rules(project=proj, min_confidence=0.5)
            db.close()
            return {
                "status": "success",
                "facet": "audit",
                "vulnerability_focus": "Exploit Chain Synthesis (Forward-Chaining Capability Rule Engine)",
                "routed_engine": "chain_rule_engine",
                "target_url": target_url,
                "project": proj,
                "capabilities": rule_res.get("capabilities", {}),
                "derived_capabilities": rule_res.get("derived_capabilities", []),
                "chains": rule_res.get("chains", []),
                "synthesized_chains_count": rule_res.get("synthesized_chains_count", 0),
                "next_action": _next_action(
                    "proxsynth_audit",
                    "Review synthesized exploit chains; audit the highest-confidence foothold endpoint next.",
                    confidence=0.7, vuln_focus="auto", project=proj
                )
            }

        elif clean_focus in ("swarm", "workflow_audit", "specialized_swarm", "business_logic_swarm"):
            db.close()  # release before network-heavy swarm runs
            from backend.worker_swarm import run_specialized_swarm
            from backend.workflow_inferer import infer_workflow_state_machine
            wf = infer_workflow_state_machine(project=proj)
            targets = []
            for w in (wf.get("workflows") or [])[:5]:
                for st in (w.get("steps") or [])[:1]:
                    if st.get("url"):
                        targets.append(st["url"])
            if target_url and target_url.startswith(("http://", "https://")):
                targets.insert(0, target_url)
            targets = list(dict.fromkeys(targets))[:5] or [target_url]
            swarm_res = await run_specialized_swarm(
                "business_logic", targets, project=proj, concurrency=min(3, len(targets))
            )
            return {
                "status": "success",
                "facet": "audit",
                "vulnerability_focus": "Workflow State-Machine Inference + Specialized Swarm Audit",
                "routed_engine": "specialized_worker_swarm",
                "target_url": target_url,
                "project": proj,
                "cvss_v4_baseline": get_cvss_v4_rating("NUMERIC_LOGIC"),
                "workflow_inference": {
                    "workflow_count": wf.get("workflow_count", 0),
                    "workflows": wf.get("workflows", [])[:5],
                    "test_candidates": wf.get("test_candidates", [])[:10],
                },
                "swarm_result": swarm_res,
                "remediation": "Enforce workflow-state transitions server-side and validate all numeric/role fields.",
                "next_action": _next_action(
                    "proxsynth_autonomous_step",
                    "Workflow swarm completed; continue the loop to verify anomalies and cover remaining cells.",
                    confidence=0.75, project=proj
                )
            }

        elif clean_focus in ("logic", "numeric", "pricing", "business_logic", "workflow"):
            target_log_id = log_id
            if not target_log_id:
                try:
                    from backend.custom_headers import redact_headers
                    synth_req_headers = redact_headers(proj, headers or {}, target_url)
                except Exception:
                    synth_req_headers = headers or {}
                log_synth = HttpLog(
                    project=proj,
                    method=method.upper(),
                    url=target_url,
                    host=parsed_url.netloc or "default",
                    path=path,
                    request_headers=json.dumps(synth_req_headers),
                    request_body=body or "",
                    status_code=200,
                    flag_status="UNFLAGGED"
                )
                db.add(log_synth)
                db.commit()
                db.refresh(log_synth)
                target_log_id = log_synth.id

            db.close()  # release before the network-heavy business-logic probes
            from backend.business_logic_auditor import audit_business_logic_flow
            res = await audit_business_logic_flow(log_id=target_log_id, project=proj)
            try:
                from backend.workflow_inferer import infer_workflow_state_machine
                wf_info = infer_workflow_state_machine(project=proj)
            except Exception:
                wf_info = {"workflow_count": 0, "workflows": [], "test_candidates": []}
            cvss_info = get_cvss_v4_rating("NUMERIC_LOGIC")
            return {
                "status": "success",
                "facet": "audit",
                "vulnerability_focus": "Business Logic, Workflow & Approval Bypass",
                "routed_engine": "business_logic_flow_auditor",
                "target_url": target_url,
                "project": proj,
                "cvss_v4_baseline": cvss_info,
                "decision": res.get("decision"),
                "confidence": res.get("confidence"),
                "vectors_tested": res.get("vectors_tested", []),
                "engines_run": res.get("engines_run", []),
                "findings": res.get("findings", []),
                "inferred_workflows": wf_info.get("workflow_count", 0),
                "workflow_test_candidates": wf_info.get("test_candidates", [])[:5],
                "recommendation": res.get("recommendation"),
                "remediation": "Enforce workflow-state transitions and privilege fields server-side; never trust client-supplied status/approved/role, and validate numeric lower bounds.",
                "next_action": res.get("next_action") or _next_action(
                    "proxsynth_autonomous_step",
                    "Business logic probed; advance the autonomous loop to the next prioritized endpoint.",
                    confidence=0.7, project=proj
                )
            }

        elif clean_focus in ("oast", "ssrf"):
            from backend.oast_sprayer import spray_oast_canaries
            from backend.oast_engine import list_recent_oast_events
            canaries_res = await spray_oast_canaries(
                target_url=target_url,
                vuln_type="ssrf",
                project=proj
            )
            events = list_recent_oast_events(project=proj, limit=5)
            cvss_info = get_cvss_v4_rating("SSRF")
            return {
                "status": "success",
                "facet": "audit",
                "vulnerability_focus": "Out-of-Band SSRF & Callback Injection",
                "routed_engine": "oast_canary_sprayer",
                "target_url": target_url,
                "project": proj,
                "cvss_v4_baseline": cvss_info,
                "sprayed_results": canaries_res,
                "callback_events": events,
                "remediation": "Validate and whitelist destination hostnames, disable URL scheme redirection, and block internal RFC1918 / metadata IPs.",
                "next_action": (
                    _next_action(
                        "proxsynth_audit",
                        "OAST canaries fired; re-poll shortly by re-auditing with oast focus to catch delayed callbacks.",
                        confidence=0.6, target_url=target_url, vuln_focus="oast", project=proj
                    ) if not events
                    else _next_action(
                        "proxsynth_verify_and_export",
                        "Out-of-band callback received; confirm and export the SSRF finding.",
                        confidence=0.85, project=proj
                    )
                )
            }

        elif clean_focus in ("xss", "dom"):
            from backend.browser_oracle import verify_dom_execution
            xss_param = (
                next(iter(params.keys()), None)
                if isinstance(params, dict) and params
                else (next(iter(query_dict.keys()), None) if query_dict else None)
            )
            xss_payload = body or "<script>alert(1)</script>"
            res = await verify_dom_execution(
                url=target_url,
                payload=xss_payload,
                param_name=xss_param
            )
            cvss_info = get_cvss_v4_rating("REFLECTED_XSS")
            return {
                "status": "success",
                "facet": "audit",
                "vulnerability_focus": "Cross-Site Scripting (DOM / Reflected)",
                "routed_engine": "playwright_browser_dom_oracle",
                "target_url": target_url,
                "project": proj,
                "cvss_v4_baseline": cvss_info,
                "oracle_result": res,
                "remediation": "Apply contextual output encoding and enforce strict Content Security Policy (CSP).",
                "next_action": _next_action(
                    "proxsynth_autonomous_step",
                    "DOM oracle executed; continue the loop to the next endpoint or verification.",
                    confidence=0.68, project=proj
                )
            }

        elif clean_focus in ("graphql",):
            from backend.protocol_inspector import inspect_graphql_endpoint
            res = await inspect_graphql_endpoint(url=target_url, headers=headers, project=proj)
            return {
                "status": "success",
                "facet": "audit",
                "vulnerability_focus": "GraphQL Attack Surface",
                "routed_engine": "graphql_protocol_inspector",
                "target_url": target_url,
                "project": proj,
                "results": res,
                "next_action": _next_action(
                    "proxsynth_autonomous_step",
                    "GraphQL surface inspected; advance the loop to audit mutations/resolvers next.",
                    confidence=0.66, project=proj
                )
            }

        elif clean_focus == "csrf":
            db.close()
            from backend.csrf_auditor import audit_csrf_indepth_engine
            res = await audit_csrf_indepth_engine(
                url=target_url,
                method=method.upper(),
                test_body=body,
                project=proj
            )
            return {
                "status": "success",
                "facet": "audit",
                "vulnerability_focus": "Cross-Site Request Forgery (CSRF)",
                "routed_engine": "csrf_indepth_auditor",
                "target_url": target_url,
                "project": proj,
                "results": res,
                "next_action": _next_action(
                    "proxsynth_autonomous_step",
                    "CSRF audit complete; continue the autonomous loop.",
                    confidence=0.7, project=proj
                )
            }

        elif clean_focus == "upload":
            db.close()
            from backend.upload_auditor import audit_file_upload_engine
            res = await audit_file_upload_engine(
                url_or_log_id=str(log_id) if log_id else target_url,
                project=proj
            )
            return {
                "status": "success",
                "facet": "audit",
                "vulnerability_focus": "File Upload Security",
                "routed_engine": "file_upload_auditor",
                "target_url": target_url,
                "project": proj,
                "results": res,
                "next_action": _next_action(
                    "proxsynth_autonomous_step",
                    "File upload audit complete; continue the autonomous loop.",
                    confidence=0.7, project=proj
                )
            }

        elif clean_focus == "cache":
            db.close()
            from backend.cache_auditor import audit_cache_poisoning_engine
            res = await audit_cache_poisoning_engine(
                url=target_url,
                headers=headers,
                project=proj
            )
            return {
                "status": "success",
                "facet": "audit",
                "vulnerability_focus": "Web Cache Poisoning & Deception",
                "routed_engine": "cache_poisoning_auditor",
                "target_url": target_url,
                "project": proj,
                "results": res,
                "next_action": _next_action(
                    "proxsynth_autonomous_step",
                    "Cache poisoning audit complete; continue the autonomous loop.",
                    confidence=0.7, project=proj
                )
            }

        elif clean_focus == "race":
            db.close()
            from backend.race_engine import run_race_attack
            res = await run_race_attack(
                url=target_url,
                method=method.upper(),
                headers=headers or {},
                body=body or "",
                project=proj
            )
            return {
                "status": "success",
                "facet": "audit",
                "vulnerability_focus": "Race Condition & Concurrency",
                "routed_engine": "race_condition_engine",
                "target_url": target_url,
                "project": proj,
                "results": res,
                "next_action": _next_action(
                    "proxsynth_autonomous_step",
                    "Race condition burst complete; continue the autonomous loop.",
                    confidence=0.7, project=proj
                )
            }

        elif clean_focus == "jwt":
            jwt_token = None
            if headers:
                for hk, hv in headers.items():
                    if hk.lower() == "authorization" and hv:
                        jwt_token = hv.split(" ", 1)[1].strip() if hv.lower().startswith("bearer ") else hv.strip()
                        break
            if not jwt_token and isinstance(params, dict):
                jwt_token = params.get("token") or params.get("jwt")
            if not jwt_token and body and body.count(".") == 2:
                jwt_token = body.strip()
            if not jwt_token:
                from backend.workflow_tracker import get_sniffed_token_for_host
                jwt_token = get_sniffed_token_for_host(host=host, project=proj)
            if not jwt_token:
                sess = next(iter(_matching_sessions_for_host(db, proj, host)), None)
                if sess:
                    try:
                        jwt_token = sess.get_decrypted_state().get("bearer_token")
                    except Exception:
                        pass
            db.close()
            if not jwt_token:
                return {
                    "status": "error",
                    "facet": "audit",
                    "message": "JWT audit requires a JWT token in Authorization header, body, params, or active session."
                }
            from backend.jwt_tester import audit_jwt_security
            res = await audit_jwt_security(
                token=jwt_token,
                test_url=target_url,
                method=method.upper(),
                headers=headers,
                project=proj
            )
            return {
                "status": "success",
                "facet": "audit",
                "vulnerability_focus": "JWT Security & Signature Attacks",
                "routed_engine": "jwt_security_auditor",
                "target_url": target_url,
                "project": proj,
                "results": res,
                "next_action": _next_action(
                    "proxsynth_autonomous_step",
                    "JWT audit complete; continue the autonomous loop.",
                    confidence=0.72, project=proj
                )
            }

        elif clean_focus in (
            "lfi", "file_inclusion", "path_traversal",
            "xxe", "xxe_deserialize",
            "open_redirect", "cors", "cors_misconfig",
            "smuggling", "request_smuggling",
        ):
            from backend.autonomous_engine import (
                _probe_lfi,
                _probe_xxe,
                _probe_open_redirect,
                _probe_cors,
                _probe_request_smuggling,
                persist_synthetic_finding,
            )
            db.close()
            if clean_focus in ("lfi", "file_inclusion", "path_traversal"):
                probe_category = "LFI_PATH_TRAVERSAL"
                hit = await _probe_lfi(target_url, method.upper(), params or {}, headers or {}, None, project=proj)
                finding_title = "Local File Inclusion / Path Traversal"
            elif clean_focus in ("xxe", "xxe_deserialize"):
                probe_category = "XXE_DESERIALIZE"
                hit = await _probe_xxe(target_url, method.upper(), headers or {}, project=proj) if method.upper() in ("POST", "PUT", "PATCH") else None
                finding_title = "XML External Entity (XXE) Injection"
            elif clean_focus == "open_redirect":
                probe_category = "OPEN_REDIRECT"
                hit = await _probe_open_redirect(target_url, method.upper(), headers or {}, project=proj)
                finding_title = "Open Redirect"
            elif clean_focus in ("cors", "cors_misconfig"):
                probe_category = "CORS_MISCONFIG"
                hit = await _probe_cors(target_url, method.upper(), headers or {}, project=proj)
                finding_title = "Permissive CORS Configuration"
            else:
                probe_category = "REQUEST_SMUGGLING"
                hit = await _probe_request_smuggling(target_url, headers or {}, project=proj)
                finding_title = "HTTP Request Smuggling"

            finding_id = None
            if hit:
                hit_dict = hit if isinstance(hit, dict) else {}
                finding_id = await persist_synthetic_finding(
                    project=proj,
                    url=target_url,
                    method=method.upper(),
                    category=probe_category,
                    title=finding_title,
                    severity="CRITICAL" if probe_category == "REQUEST_SMUGGLING" else "HIGH",
                    evidence=hit.get("evidence", "") if isinstance(hit, dict) else str(hit),
                    description=finding_title,
                    parameter=hit_dict.get("parameter"),
                    payload=hit_dict.get("payload") or hit_dict.get("location") or hit_dict.get("signature"),
                    oracle_meta=hit_dict,
                )
            return {
                "status": "success",
                "facet": "audit",
                "vulnerability_focus": probe_category,
                "routed_engine": "autonomous_probe_oracle",
                "target_url": target_url,
                "project": proj,
                "verdict": "VULNERABLE" if hit else "CLEAN",
                "probe_evidence": hit,
                "finding_id": finding_id,
                "next_action": _next_action(
                    "proxsynth_autonomous_step",
                    f"{probe_category} probe complete; continue the autonomous loop.",
                    confidence=0.72 if hit else 0.6, project=proj
                )
            }

        else:
            from backend.fuzzer import run_fuzz_attack
            res = await run_fuzz_attack(
                base_url=target_url,
                method=method.upper(),
                headers=headers or {},
                body=body or "",
                payloads=["'", "\"", "<script>", "../../../etc/passwd"],
                project=proj
            )
            return {
                "status": "success",
                "facet": "audit",
                "vulnerability_focus": "Parameter Fuzzing & Anomaly Detection",
                "routed_engine": "smart_param_fuzzer",
                "target_url": target_url,
                "project": proj,
                "results": res,
                "next_action": _next_action(
                    "proxsynth_autonomous_step",
                    "Baseline fuzz complete; let the overseer pick the next-best action from the graph.",
                    confidence=0.64, project=proj
                )
            }
    finally:
        db.close()


# ==============================================================================
# 4. SESSION INTENT ROUTER
# ==============================================================================
async def session_intent_router(
    domain: Optional[str] = None,
    action: str = "auto",
    role: Optional[str] = None,
    token: Optional[str] = None,
    headers: Optional[Dict[str, str]] = None,
    login_url: Optional[str] = None,
    project: Optional[str] = None,
    cookies: Optional[Dict[str, str]] = None,
    login_payload: Optional[Dict[str, Any]] = None,
    login_method: str = "POST",
    token_json_path: Optional[str] = None
) -> Dict[str, Any]:
    """
    Cognitive Session Facet:
    Manages multi-role identity vaults (User A, User B, Admin), handles anti-CSRF token extraction,
    and conducts automated 401 session refreshing.
    """
    proj = _resolve_proj(project, allow_all=False)
    clean_action = (action or "auto").strip().lower()

    if clean_action == "auto":
        if token or headers or cookies:
            clean_action = "set"
        elif login_url:
            clean_action = "configure_refresher"
        elif domain:
            clean_action = "get"
        else:
            clean_action = "list"

    db = SessionLocal()
    try:
        # Register or update role session
        if clean_action in ("set", "upsert"):
            clean_domain = (domain or "default").strip().lower()
            clean_role = (role or "user").strip().lower()
            from backend.bola_matrix import set_identity_session
            cookie_list = (
                [{"name": k, "value": v} for k, v in cookies.items()]
                if isinstance(cookies, dict) and cookies
                else None
            )
            sess_res = set_identity_session(
                project=proj,
                domain=clean_domain,
                identity_role=clean_role,
                cookies=cookie_list,
                bearer_token=token,
                auth_headers=headers
            )
            return {
                "status": "success",
                "facet": "session",
                "action": "upsert_identity",
                "project": proj,
                "domain": clean_domain,
                "role": clean_role,
                "identity": sess_res,
                "cognitive_advice": f"Role '{clean_role}' mapped. Access control tests will now leverage this identity."
            }

        # Retrieve active sessions for domain
        elif clean_action == "get":
            clean_domain = (domain or "").strip().lower()
            sessions = db.query(ActiveSession).filter(ActiveSession.project == proj).all()
            if clean_domain:
                sessions = [s for s in sessions if domain_matches(clean_domain, s.domain or "")]

            identities = []
            for s in sessions:
                st = s.get_decrypted_state()
                identities.append({
                    "id": s.id,
                    "role": s.identity_role,
                    "domain": s.domain,
                    "bearer_token": st.get("bearer_token", ""),
                    "auth_headers": list((st.get("auth_headers") or {}).keys())
                })

            # Retrieve anti-CSRF tokens for domain from recent HttpLogs
            csrf_tokens = []
            csrf_logs = db.query(HttpLog).filter(
                HttpLog.project == proj,
                HttpLog.host.ilike(f"%{clean_domain}%")
            ).order_by(HttpLog.id.desc()).limit(20).all()
            for l in csrf_logs:
                if l.response_body:
                    from backend.diff_engine import CSRF_TOKEN_PATTERN
                    matches = CSRF_TOKEN_PATTERN.findall(l.response_body)
                    for m in matches:
                        if m not in csrf_tokens:
                            csrf_tokens.append(m)

            return {
                "status": "success",
                "facet": "session",
                "action": "get_session_state",
                "project": proj,
                "domain": clean_domain,
                "identities": identities,
                "cached_anti_csrf_tokens": csrf_tokens[:5]
            }

        # List all registered personas in project
        elif clean_action == "list":
            sessions = db.query(ActiveSession).filter(ActiveSession.project == proj).all()
            return {
                "status": "success",
                "facet": "session",
                "action": "list_identities",
                "project": proj,
                "total_sessions": len(sessions),
                "sessions": [
                    {"id": s.id, "role": s.identity_role, "domain": s.domain}
                    for s in sessions
                ]
            }

        # Configure session auto-refresher
        elif clean_action == "configure_refresher":
            if not domain or not login_url:
                return {"status": "error", "message": "Refresher configuration requires 'domain' and 'login_url'."}
            from backend.session_refresher import configure_session_refresher
            payload_str = json.dumps(login_payload) if isinstance(login_payload, dict) else login_payload
            cfg = configure_session_refresher(
                domain=domain,
                login_url=login_url,
                login_method=login_method,
                login_headers=headers,
                login_payload=payload_str,
                token_extractor=token_json_path or "access_token",
                project=proj
            )
            return {
                "status": "success",
                "facet": "session",
                "action": "configured_refresher",
                "config": cfg
            }

        # Execute session refresh
        elif clean_action == "refresh":
            if not domain:
                return {"status": "error", "message": "Session refresh requires target 'domain'."}
            from backend.session_refresher import execute_session_refresh
            res = await execute_session_refresh(domain=domain, project=proj)
            return {
                "status": "success",
                "facet": "session",
                "action": "execute_refresh",
                "result": res
            }

        return {"status": "error", "message": f"Unsupported session action '{clean_action}'"}
    finally:
        db.close()


# ==============================================================================
# 5. VERIFY & EXPORT INTENT ROUTER
# ==============================================================================
def _domain_verify_export(db, proj: str, finding: "Finding", clean_format: str) -> Dict[str, Any]:
    """Verify/export a non-HTTP (evidence-backed) domain finding via the oracle registry."""
    from backend.database import EvidenceRecord
    from backend.oracles.registry import verify_finding as verify_domain_finding
    from backend.domain_report import build_sarif_multidomain, build_markdown_multidomain

    ev_id = getattr(finding, "evidence_id", "") or ""
    ev = db.query(EvidenceRecord).filter(EvidenceRecord.evidence_id == ev_id).first() if ev_id else None
    if ev is None:
        return {
            "status": "rejected",
            "error_code": "ANTI_HALLUCINATION_GATE_REJECTED",
            "message": f"Finding #{finding.id} references evidence '{ev_id}' which does not exist.",
        }
    if proj not in ("all", "*", "any", "global") and ev.project != proj:
        return {
            "status": "rejected",
            "error_code": "ANTI_HALLUCINATION_GATE_REJECTED",
            "message": f"Evidence '{ev_id}' belongs to project '{ev.project}', not '{proj}'.",
        }
    platform = (finding.platform or "NETWORK").upper()
    if clean_format == "nuclei":
        return {
            "status": "error",
            "format": "nuclei",
            "message": "Nuclei HTTP templates apply only to HTTP findings; use domain evidence reports "
                       "(proxsynth_verify_and_export format='report_markdown'|'sarif' or /api/domains/sarif).",
        }
    if clean_format == "sarif" and not finding.id:
        return {"status": "success", "format": "sarif", "project": proj,
                "sarif": build_sarif_multidomain(proj if proj not in ("all", "*", "any", "global") else "all")}
    res = verify_domain_finding(finding_id=finding.id, db=db)
    verdict = str(res.get("verdict") or "INCONCLUSIVE").upper()
    is_confirmed = verdict.startswith("VERIFIED")
    status_map = {
        "VERIFIED": "VERIFIED_BY_ORACLE",
        "REFUTED": "FALSE_POSITIVE",
        "INCONCLUSIVE": "MANUAL_REVIEW_REQUIRED",
    }
    verification_status = status_map.get(verdict, "MANUAL_REVIEW_REQUIRED")
    cvss_meta = get_cvss_v4_rating(finding.category or "GENERAL")
    summary = {}
    try:
        summary = json.loads(ev.summary_json or "{}")
    except Exception:
        summary = {}
    dossier = f"""# VULNERABILITY DOSSIER: {finding.title}
**Platform**: {platform} | **Severity**: {finding.severity}
**Category**: {finding.category} | **Control**: {finding.control_ref or '-'} | **MITRE**: {finding.mitre_attack_id or '-'} | **IEC 62443**: {finding.iec62443_ref or '-'}
**CVSS v4.0 Score**: {cvss_meta.get('score')} | **CWE**: {cvss_meta.get('cwe')}
**Verification Verdict**: `{verdict}` (oracle: `{res.get('oracle_name', '-')}`)

## Evidence
- evidence_id: `{ev.evidence_id}` (kind={ev.kind}, sha256=`{ev.sha256}`)
- target_ref: `{ev.target_ref}` | tool: `{ev.tool or '-'} {ev.tool_version or ''}`
- artifact: `{ev.path}`
- summary: `{json.dumps(summary, default=str)[:1500]}`

## Details
{finding.description or finding.evidence or ''}

## Remediation
{finding.remediation or ''}
"""
    if clean_format == "report_markdown":
        return {"status": "success", "format": "markdown", "report_markdown": dossier}
    if clean_format == "sarif":
        return {"status": "success", "format": "sarif", "project": proj,
                "sarif": build_sarif_multidomain(proj if proj not in ("all", "*", "any", "global") else "all")}
    if clean_format == "ci_report":
        md = build_markdown_multidomain(proj if proj not in ("all", "*", "any", "global") else "all")
        return {"status": "success", "format": "ci_report", "ci_report": md}
    if clean_format == "verify":
        return {"status": "success", "format": "verification", "verification": res}
    return {
        "status": "success",
        "facet": "verify_and_export",
        "finding_id": finding.id,
        "platform": platform,
        "log_id": None,
        "evidence_id": ev.evidence_id,
        "verification_verdict": verdict,
        "verification_status": verification_status,
        "is_confirmed": is_confirmed,
        "verification_confidence": 1.0 if is_confirmed else 0.5,
        "verification_evidence": json.dumps(res.get("meta") or {}, default=str)[:1500],
        "oracle_name": res.get("oracle_name"),
        "oracle_engine": "DOMAIN_ORACLE_REGISTRY",
        "oracle_meta": res.get("meta") or {},
        "cvss_v4": cvss_meta,
        "nuclei_yaml": "",
        "report_markdown": dossier,
    }


async def verify_export_intent_router(
    finding_id: Optional[int] = None,
    log_id: Optional[int] = None,
    format: str = "auto",
    project: Optional[str] = None
) -> Dict[str, Any]:
    """
    Cognitive Verification & Export Facet:
    Executes deterministic gate verification, generates reproducible ProjectDiscovery Nuclei YAML PoCs,
    and compiles publication-grade CVSS v4.0 / CWE vulnerability dossiers.
    """
    proj = _resolve_proj(project, allow_all=False)
    clean_format = (format or "auto").strip().lower()

    db = SessionLocal()
    try:
        finding = None
        log_record = None

        if finding_id:
            finding = db.query(Finding).filter(Finding.id == finding_id).first()
            if finding and finding.log_id:
                log_record = db.query(HttpLog).filter(HttpLog.id == finding.log_id).first()
        elif log_id:
            log_record = db.query(HttpLog).filter(HttpLog.id == log_id).first()
            if log_record:
                finding = db.query(Finding).filter(Finding.log_id == log_id).first()

        if not finding and not log_record:
            if clean_format in ("report_markdown", "sarif", "ci_report"):
                if clean_format == "report_markdown":
                    from backend.report_generator import generate_markdown_report
                    md_report = generate_markdown_report(project_name=proj, db=db)
                    return {
                        "status": "success",
                        "facet": "verify_and_export",
                        "format": "markdown",
                        "project": proj,
                        "report_markdown": md_report
                    }
                elif clean_format == "sarif":
                    from backend.report_generator import generate_sarif_export
                    sarif_data = generate_sarif_export(project_name=proj, db=db)
                    return {
                        "status": "success",
                        "facet": "verify_and_export",
                        "format": "sarif",
                        "project": proj,
                        "sarif": sarif_data
                    }
                else:
                    from backend.ci_auditor import generate_audit_ci_report
                    ci_md = generate_audit_ci_report(project=proj, output_format="markdown")
                    return {
                        "status": "success",
                        "facet": "verify_and_export",
                        "format": "ci_report",
                        "project": proj,
                        "ci_report": ci_md
                    }
            return {
                "status": "rejected",
                "error_code": "ANTI_HALLUCINATION_GATE_REJECTED",
                "message": f"Anti-Hallucination Gate: Neither Finding #{finding_id} nor HttpLog #{log_id} exists in ground-truth telemetry for project '{proj}'. You must provide a valid observed traffic record.",
                "guidance": "Run proxsynth_traffic or proxsynth_audit to generate ground-truth traffic before verifying or exporting."
            }

        if log_record and proj not in ("all", "*", "any") and log_record.project != proj:
            return {
                "status": "rejected",
                "error_code": "ANTI_HALLUCINATION_GATE_REJECTED",
                "message": f"Anti-Hallucination Gate: HttpLog #{log_record.id} belongs to project '{log_record.project}', which does not match active project '{proj}'.",
                "guidance": "Switch active project or reference a log from the current project."
            }

        # Non-HTTP / evidence-backed domain finding -> dedicated oracle registry path.
        if finding is not None and not finding.log_id and getattr(finding, "evidence_id", None):
            return _domain_verify_export(db, proj, finding, clean_format)

        # 1. Deterministic Verification Gate
        from backend.verification_gate import verify_vulnerability_candidate
        gate_res = await verify_vulnerability_candidate(
            finding_id=finding.id if finding else None,
            log_id=log_record.id if log_record else None,
            project=proj
        )

        # 2. Nuclei YAML Template Generation
        nuclei_yaml = ""
        try:
            nuclei_out = None
            if finding and log_record:
                from backend.nuclei_generator import generate_nuclei_yaml_from_finding
                nuclei_out = generate_nuclei_yaml_from_finding(finding, log_record)
            elif log_record:
                from backend.nuclei_generator import generate_nuclei_yaml_from_log
                nuclei_out = generate_nuclei_yaml_from_log(
                    log_record,
                    title=finding.title if finding else "Verified Vulnerability",
                    severity=finding.severity if finding else "HIGH"
                )
            if isinstance(nuclei_out, dict):
                nuclei_yaml = nuclei_out.get("yaml", "") or nuclei_out.get("template", "") or json.dumps(nuclei_out, indent=2)
            elif nuclei_out:
                nuclei_yaml = str(nuclei_out)
        except Exception as ex:
            nuclei_yaml = f"# Nuclei generation notice: {str(ex)}"

        # 3. CVSS v4.0 & CWE Dossier
        cat = finding.category if finding else "Web Application Vulnerability"
        cvss_meta = get_cvss_v4_rating(cat)

        markdown_dossier = f"""# 🛡️ VULNERABILITY DOSSIER: {finding.title if finding else 'Security Finding'}
**Severity**: {cvss_meta['severity']} | **CVSS v4.0 Score**: {cvss_meta['score']}
**CVSS v4.0 Vector**: `{cvss_meta['vector']}`
**CWE Classification**: {cvss_meta['cwe']}
**Verification Verdict**: `{gate_res.get('verdict', 'UNCONFIRMED')}` (Confidence: {gate_res.get('confidence', 0.5)})

---
## 🎯 Affected Target
- **URL**: `{log_record.url if log_record else 'N/A'}`
- **HTTP Method**: `{log_record.method if log_record else 'GET'}`
- **Status Code**: `{log_record.status_code if log_record else 'N/A'}`

---
## 🔍 Verification Evidence
{gate_res.get('verification_evidence', 'Deterministic verification concluded.')}

---
## 🧪 Reproducible Nuclei Template
```yaml
{nuclei_yaml}
```
"""

        if clean_format == "nuclei":
            return {"status": "success", "format": "nuclei", "nuclei_yaml": nuclei_yaml}
        elif clean_format == "report_markdown":
            return {"status": "success", "format": "markdown", "report_markdown": markdown_dossier}
        elif clean_format == "sarif":
            from backend.report_generator import generate_sarif_export
            return {"status": "success", "format": "sarif", "project": proj, "sarif": generate_sarif_export(project_name=proj, db=db)}
        elif clean_format == "ci_report":
            from backend.ci_auditor import generate_audit_ci_report
            return {"status": "success", "format": "ci_report", "project": proj, "ci_report": generate_audit_ci_report(project=proj, output_format="markdown")}
        elif clean_format == "verify":
            return {"status": "success", "format": "verification", "verification": gate_res}

        # Auto Format: Return Unified Suite
        return {
            "status": "success",
            "facet": "verify_and_export",
            "finding_id": finding.id if finding else None,
            "log_id": log_record.id if log_record else None,
            "verification_verdict": gate_res.get("verdict"),
            "verification_status": gate_res.get("verification_status"),
            "is_confirmed": gate_res.get("is_confirmed"),
            "verification_confidence": gate_res.get("confidence"),
            "verification_evidence": gate_res.get("verification_evidence"),
            "oracle_name": gate_res.get("oracle_name"),
            "oracle_engine": gate_res.get("oracle_engine"),
            "oracle_meta": gate_res.get("oracle_meta"),
            "cvss_v4": cvss_meta,
            "nuclei_yaml": nuclei_yaml,
            "report_markdown": markdown_dossier
        }
    finally:
        db.close()


# ==============================================================================
# 6. AUTONOMOUS STEP ROUTER (COGNITIVE OVERSEER)
# ==============================================================================
async def autonomous_step_router(
    project: Optional[str] = None,
    goal: str = "auto",
    feedback: Optional[str] = None
) -> Dict[str, Any]:
    """
    Cognitive Autonomous Step Facet:
    Master coordinator that assesses the target attack surface, evaluates the hypothesis ledger,
    and executes the single next-best offensive testing action automatically.
    """
    proj = _resolve_proj(project, allow_all=False)
    graph = get_attack_surface_graph(project=proj)
    summary = graph.get("summary", {})
    total_assets = summary.get("total_assets", 0)
    total_endpoints = summary.get("total_endpoints", 0)

    db = SessionLocal()
    try:
        ledger = get_agent_ledger_summary(proj, db)

        # Step A: If no assets exist, prompt for recon
        if total_assets == 0 and total_endpoints == 0:
            return {
                "status": "success",
                "facet": "autonomous_step",
                "phase": "RECON_REQUIRED",
                "harness_ledger": ledger["compact_agent_prompt"],
                "action_taken": "Inspected attack graph; workspace is empty.",
                "next_recommended_call": "proxsynth_recon(target='<TARGET_URL_OR_DOMAIN>', mode='auto')",
                "next_action": _next_action(
                    "proxsynth_recon",
                    "Workspace is empty — a target must be supplied before the loop can self-drive.",
                    confidence=0.4, target="<TARGET_URL_OR_DOMAIN>", mode="auto", project=proj
                )
            }

        # Step B: Check for unverified high-severity findings
        findings_to_verify = db.query(Finding).join(HttpLog).filter(
            HttpLog.project == proj,
            Finding.severity.in_(["CRITICAL", "HIGH"])
        ).order_by(Finding.id.desc()).all()

        unverified_finding = None
        for f in findings_to_verify:
            ev = f.evidence or ""
            is_verified = "[ORACLE VERDICT:" in ev or (f.log and f.log.flag_status in ("CONFIRMED", "VERIFIED"))
            if not is_verified:
                unverified_finding = f
                break

        if unverified_finding:
            verify_res = await verify_export_intent_router(
                finding_id=unverified_finding.id,
                format="auto",
                project=proj
            )
            # The verification gate already stamped the finding (evidence, oracle
            # name, structured snapshot). Reuse those results instead of appending
            # a duplicate verdict line here.
            verdict = verify_res.get("verification_verdict", "UNCONFIRMED")
            oracle_used = verify_res.get("oracle_name") or verify_res.get("oracle_engine") or "HEURISTIC"

            if verify_res.get("is_confirmed") or "VERIFIED" in str(verdict):
                unverified_finding.verification_status = "VERIFIED_BY_ORACLE"
                if unverified_finding.log:
                    unverified_finding.log.flag_status = "CONFIRMED"
                # The real HTTP gate stamps evidence; when the gate result comes from a
                # lightweight/mocked verification path ensure the finding is still stamped.
                if "[ORACLE VERDICT:" not in (unverified_finding.evidence or ""):
                    ve = verify_res.get("verification_evidence") or verify_res.get("oracle_meta") or ""
                    stamp = f"[ORACLE VERDICT: {verdict}] {ve}".strip()
                    unverified_finding.evidence = (f"{(unverified_finding.evidence or '').rstrip()}\n{stamp}").strip()
                action_summary = f"Executed deterministic verification gate on Finding #{unverified_finding.id} ({unverified_finding.title}) -> CONFIRMED ({oracle_used})."
                next_guidance = "Finding confirmed by oracle and stamped; call again to continue auditing the remaining surface."
            elif "FALSE_POSITIVE" in str(verdict):
                unverified_finding.verification_status = "FALSE_POSITIVE"
                if unverified_finding.log:
                    unverified_finding.log.flag_status = "FALSE_POSITIVE"
                if "[ORACLE VERDICT:" not in (unverified_finding.evidence or ""):
                    ve = verify_res.get("verification_evidence") or verify_res.get("oracle_meta") or ""
                    stamp = f"[ORACLE VERDICT: {verdict}] {ve}".strip()
                    unverified_finding.evidence = (f"{(unverified_finding.evidence or '').rstrip()}\n{stamp}").strip()
                action_summary = f"Executed deterministic verification gate on Finding #{unverified_finding.id} ({unverified_finding.title}) -> REJECTED as FALSE_POSITIVE by {oracle_used}. Pruned AI slop."
                next_guidance = "False-positive candidate pruned; call again to continue auditing the remaining surface."
            else:
                unverified_finding.verification_status = verify_res.get("verification_status") or "UNVERIFIED"
                if unverified_finding.log:
                    unverified_finding.log.flag_status = "POTENTIAL"
                action_summary = f"Executed deterministic verification gate on Finding #{unverified_finding.id} ({unverified_finding.title}) -> Verdict: {verdict} ({unverified_finding.verification_status})."
                next_guidance = "Finding stamped; call again to continue auditing the remaining surface."

            db.commit()

            return {
                "status": "success",
                "facet": "autonomous_step",
                "phase": "VERIFICATION_AND_EXPORT",
                "action_taken": action_summary,
                "verification_status": unverified_finding.verification_status,
                "oracle_name": unverified_finding.oracle_name,
                "result": verify_res,
                "next_recommended_call": "Review verified finding and proceed with autonomous audit on next endpoint.",
                "next_action": _next_action(
                    "proxsynth_autonomous_step",
                    next_guidance,
                    confidence=0.9, project=proj
                )
            }

        # Step B2: A freshly captured flow that neither engine has tested yet ->
        # chain the access-control + business-logic audits on it (confidence-gated >=80%).
        # This realizes "capture a flow -> auto-chain BAC + business-logic -> verify-export":
        # a confirmed finding here is HIGH/CRITICAL, so the NEXT step's Step B auto-verifies it.
        from backend.bola_matrix import classify_bac_vectors
        from backend.business_logic_auditor import classify_business_logic_vectors

        candidate_logs = db.query(HttpLog).filter(
            HttpLog.project == proj,
            HttpLog.flag_status.in_(["CLEAN", "UNFLAGGED"]),
            HttpLog.status_code >= 200,
            HttpLog.status_code < 300,
        ).order_by(HttpLog.id.desc()).limit(25).all()

        chain_target = None
        for cand in candidate_logs:
            c_url = cand.url or ""
            c_method = (cand.method or "GET").upper()
            c_path = cand.path or urllib.parse.urlparse(c_url).path
            c_body = cand.request_body or ""
            if classify_bac_vectors(c_url, c_method, c_path, c_body) or \
               classify_business_logic_vectors(c_url, c_method, c_path, c_body):
                chain_target = cand
                break

        if chain_target is not None:
            chain_log_id = chain_target.id
            chain_url = chain_target.url
            # Mark before running so the chain's own activity can never re-surface this flow
            # on the next loop; a recorded finding will later overwrite this to CONFIRMED.
            chain_target.flag_status = "CHAIN_TESTED"
            db.commit()
            db.close()  # release before network-heavy replays
            from backend.access_logic_chain import audit_access_and_logic_chain
            chain_res = await audit_access_and_logic_chain(log_id=chain_log_id, project=proj, ws_broadcast_callback=None)
            return {
                "status": "success",
                "facet": "autonomous_step",
                "phase": "ACCESS_LOGIC_CHAIN_AUDIT",
                "action_taken": f"Chained the access-control + business-logic engines on captured flow "
                                f"#{chain_log_id} ({chain_url}) -> decision {chain_res.get('decision')} "
                                f"@ {chain_res.get('confidence')} confidence.",
                "chain_result": chain_res,
                "next_recommended_call": "proxsynth_autonomous_step(project='...') to verify-and-export any >=80% finding and continue.",
                "next_action": chain_res.get("next_action") or _next_action(
                    "proxsynth_autonomous_step",
                    "Flow chain-audited and marked tested; call again to verify any confirmed finding and advance.",
                    confidence=0.88, project=proj
                )
            }

        # Step B3: Auto-capture — a discovered GET object-endpoint that has no captured flow yet is
        # replayed READ-ONLY through the identity-aware send path to materialize a flow, which the next
        # loop's chain audit (Step B2) then tests. This closes the "spider fills the surface but the
        # BAC/logic chain needs a captured flow" gap without any manual browsing. State-changing methods
        # (POST/PUT/PATCH/DELETE) are intentionally NOT auto-sent (side-effect risk on a live target) and
        # remain a surfaced manual gap (see _residual_coverage_gaps -> no_mutation_traffic).
        from backend.bola_matrix import classify_bac_vectors as _classify_bac
        capture_candidates = db.query(TargetEndpoint).join(TargetAsset).filter(
            TargetAsset.project == proj,
            TargetEndpoint.tested_status == "UNTESTED",
        ).order_by(TargetEndpoint.id.desc()).limit(40).all()

        capture_ep = None
        for ce in capture_candidates:
            if (ce.method or "GET").upper() != "GET":
                continue
            ce_host = ce.asset.host if (ce.asset and ce.asset.host) else "default"
            ce_url = ce.url or f"http://{ce_host}{ce.path or ''}"
            ce_path = ce.path or urllib.parse.urlparse(ce_url).path
            if not _classify_bac(ce_url, "GET", ce_path, ""):
                continue  # no object id / privileged function -> nothing for the chain to test
            # If a flow for this path already exists, let Step B2 chain it rather than re-sending.
            if db.query(HttpLog).filter(HttpLog.project == proj, HttpLog.path == ce_path).first():
                ce.tested_status = "CAPTURED"
                db.commit()
                continue
            capture_ep = ce
            break

        if capture_ep is not None:
            cap_host = capture_ep.asset.host if (capture_ep.asset and capture_ep.asset.host) else "default"
            cap_url = capture_ep.url or f"http://{cap_host}{capture_ep.path or ''}"
            capture_ep.tested_status = "CAPTURED"  # mark before network so it can't be re-picked
            db.commit()
            db.close()  # release before the network send
            cap_res = await traffic_intent_router(url=cap_url, action="send", method="GET", project=proj)
            return {
                "status": "success",
                "facet": "autonomous_step",
                "phase": "AUTO_CAPTURE",
                "action_taken": f"Replayed discovered GET endpoint {cap_url} (read-only) to materialize a flow "
                                f"-> HTTP {cap_res.get('status_code')}, log #{cap_res.get('log_id')}; "
                                "the next step chain-audits it.",
                "capture_result": {k: cap_res.get(k) for k in ("log_id", "status_code", "url")},
                "next_recommended_call": "proxsynth_autonomous_step(project='...') to chain-audit the freshly captured flow.",
                "next_action": _next_action(
                    "proxsynth_autonomous_step",
                    "Flow captured for a discovered object endpoint; call again to run the access/logic chain on it.",
                    confidence=0.85, project=proj
                )
            }

        # Step C: Pull Cognitive Guidance and Execute Top Audit Action
        guidance = get_project_attack_guidance(project=proj, limit=5)
        actions = guidance.get("recommended_actions", [])
        # Guidance is derived from HttpLogs, so an already-handled log keeps re-surfacing the same
        # action and would spin the loop. Skip actions whose log is already audited/chained/confirmed,
        # then stamp the one we DO audit, so each flow is driven exactly once and coverage converges.
        _HANDLED_LOG_STATES = ("AUDITED", "CHAIN_TESTED", "CONFIRMED")
        top_action = None
        for act in actions:
            a_lid = act.get("log_id")
            if a_lid:
                alog = db.query(HttpLog).filter(HttpLog.id == a_lid).first()
                if alog and (alog.flag_status or "") in _HANDLED_LOG_STATES:
                    continue
            top_action = act
            break
        if top_action is not None:
            focus = top_action.get("vulnerability_focus", "auto")
            target_p = top_action.get("tool_arguments", {})
            test_target = (
                target_p.get("url")
                or target_p.get("target_url")
                or top_action.get("endpoint_path")
            )
            audit_res = await audit_intent_router(
                target_url=test_target,
                vuln_focus=focus,
                project=proj,
                auto_exploit=True
            )

            # Stamp the audited LOG (terminal-for-guidance) so it is not re-surfaced, and mark any
            # matching endpoint TESTED. A finding recorded during the audit may have already set a
            # stronger flag (POTENTIAL/CONFIRMED) — never downgrade that.
            try:
                audited_lid = top_action.get("log_id")
                if audited_lid:
                    alog = db.query(HttpLog).filter(HttpLog.id == audited_lid).first()
                    if alog and (alog.flag_status or "") not in ("CONFIRMED", "POTENTIAL"):
                        alog.flag_status = "AUDITED"
                if test_target:
                    marked = db.query(TargetEndpoint).join(TargetAsset).filter(
                        TargetAsset.project == proj,
                        (TargetEndpoint.url == test_target) | (TargetEndpoint.path == urllib.parse.urlparse(test_target).path)
                    ).first()
                    if marked and marked.tested_status != "TESTED":
                        marked.tested_status = "TESTED"
                db.commit()
            except Exception:
                db.rollback()

            return {
                "status": "success",
                "facet": "autonomous_step",
                "phase": "VULNERABILITY_AUDIT",
                "action_taken": f"Executed heuristic audit on {test_target} with focus: {focus}.",
                "audit_result": audit_res,
                "next_recommended_call": "proxsynth_autonomous_step(project='...') to continue testing loop.",
                "next_action": _next_action(
                    "proxsynth_autonomous_step",
                    "Top-priority endpoint audited and marked tested; call again to advance to the next action.",
                    confidence=0.88, project=proj
                )
            }

        # Step D: Untested Endpoints Fallback -> Spider or Fuzz
        endpoints = db.query(TargetEndpoint).join(TargetAsset).filter(
            TargetAsset.project == proj,
            TargetEndpoint.tested_status == "UNTESTED"
        ).limit(1).all()

        if endpoints:
            ep = endpoints[0]
            host_str = ep.asset.host if (ep.asset and ep.asset.host) else "default"
            ep_url = ep.url or f"http://{host_str}{ep.path}"
            audit_res = await audit_intent_router(
                target_url=ep_url,
                vuln_focus="auto",
                project=proj
            )
            ep.tested_status = "TESTED"
            db.commit()
            return {
                "status": "success",
                "facet": "autonomous_step",
                "phase": "ENDPOINT_AUDIT",
                "action_taken": f"Probed untested endpoint {ep_url}.",
                "audit_result": audit_res,
                "next_recommended_call": "proxsynth_autonomous_step(project='...') to continue testing loop.",
                "next_action": _next_action(
                    "proxsynth_autonomous_step",
                    "Untested endpoint probed and marked tested; call again to continue coverage.",
                    confidence=0.85, project=proj
                )
            }

        # Step D2: Coverage-matrix-driven audit of remaining untested / skipped / blocked cells.
        # Exercises every vulnerability category (incl. LFI, upload, XXE, smuggling, CORS, race).
        try:
            from backend.coverage_matrix import next_untested_cells, coverage_score
            pending_cells = next_untested_cells(proj, limit=5)
            if pending_cells:
                cov_before = coverage_score(proj)
                first_cell = pending_cells[0]
                cell_target = first_cell.get("url") or "http://localhost"
                db.close()  # release before network probes
                from backend.autonomous_engine import AutonomousPentestEngine
                cov_engine = AutonomousPentestEngine(
                    target=cell_target,
                    project=proj,
                    concurrency=2,
                )
                cov_res = await cov_engine.run_coverage_driven_pass(max_cells=5)
                return {
                    "status": "success",
                    "facet": "autonomous_step",
                    "phase": "COVERAGE_MATRIX_AUDIT",
                    "action_taken": (
                        f"Coverage-driven executor audited {cov_res.get('cells_executed', 0)} pending cell(s) "
                        f"across categories {cov_res.get('categories', [])} "
                        f"({cov_res.get('before_coverage_percentage', 0.0)}% -> {cov_res.get('after_coverage_percentage', 0.0)}%)."
                    ),
                    "coverage_before": cov_before,
                    "coverage_result": cov_res,
                    "next_recommended_call": "proxsynth_autonomous_step(project='...') to verify findings and continue the coverage loop.",
                    "next_action": _next_action(
                        "proxsynth_autonomous_step",
                        "Remaining coverage cell(s) audited; call again to drive the coverage matrix to 100%.",
                        confidence=0.86, project=proj
                    )
                }
        except Exception:
            pass

        coverage_gaps = _residual_coverage_gaps(proj)
        return {
            "status": "success",
            "facet": "autonomous_step",
            "phase": "COVERAGE_COMPLETE",
            "action_taken": "All attack surface endpoints tested and verified.",
            "summary": summary,
            "coverage_gaps": coverage_gaps,
            "next_recommended_call": "proxsynth_verify_and_export(format='report_markdown') to produce final pentest report.",
            "next_action": _next_action(
                "proxsynth_verify_and_export",
                "Surface fully covered — compile the publication-ready report to close the engagement."
                + (f" {len(coverage_gaps['open_gaps'])} residual manual gap(s) remain (see coverage_gaps)."
                   if coverage_gaps["open_gaps"] else ""),
                confidence=0.9, format="report_markdown", project=proj
            )
        }
    finally:
        db.close()


def _residual_coverage_gaps(proj: str) -> Dict[str, Any]:
    """Inspect what the cold engagement could NOT reach on its own, and return the
    concrete manual actions that unlock the rest — so 'complete' never hides a silent gap.
    The two engagement-limiting gaps are: no secondary identity (BAC stays unauth-only)
    and no captured mutation bodies (business-logic/approval/mass-assignment can't fire)."""
    db = SessionLocal()
    try:
        identities = db.query(ActiveSession).filter(ActiveSession.project == proj).count()
        mutation_flows = db.query(HttpLog).filter(
            HttpLog.project == proj,
            HttpLog.method.in_(["POST", "PUT", "PATCH", "DELETE"]),
            (HttpLog.request_body != None) & (HttpLog.request_body != ""),  # noqa: E711
        ).count()
    except Exception:
        identities, mutation_flows = 0, 0
    finally:
        db.close()

    gaps: List[Dict[str, Any]] = []
    if identities < 2:
        gaps.append({
            "gap": "insufficient_identities",
            "impact": "BOLA/BFLA were tested unauthenticated-only; cross-user and privilege-escalation "
                      "coverage needs at least two real identities (e.g. a victim and an attacker).",
            "action": "proxsynth_session(action='set', domain='<host>', role='attacker', token='<JWT/cookie>') "
                      "for each persona, then re-run the autonomous loop.",
        })
    if mutation_flows == 0:
        gaps.append({
            "gap": "no_mutation_traffic",
            "impact": "Business-logic / approval-bypass / mass-assignment engines need a captured mutation "
                      "body (POST/PUT/PATCH) to tamper with; passive crawling yields none.",
            "action": "Drive the target's real workflows through the proxy (or send them via proxsynth_traffic / "
                      "proxsynth_execute) so mutation flows are captured, then re-run the loop to chain-audit them.",
        })
    return {"identities_registered": identities, "mutation_flows_captured": mutation_flows, "open_gaps": gaps}


async def run_cognitive_hexagon_campaign(
    target_url: str,
    project: str = "default",
    max_steps: int = 20,
    no_progress_limit: int = 2
) -> Dict[str, Any]:
    """
    Runs an autonomous unified pentest sequence orchestrated entirely by the Cognitive Hexagon,
    end-to-end and unattended: seeds target knowledge (following the recon->recon handoff so a bare
    domain is still spidered), drives the autonomous overseer loop to coverage completion with a
    no-progress breaker, aggregates auditable telemetry, and attaches an engagement report plus the
    residual manual-coverage gaps. One call takes 'pentest <url>' all the way to a finished result.
    """
    steps_taken: List[Dict[str, Any]] = []
    proj = _resolve_proj(project, allow_all=False)

    # Step 1: Recon & Seed — follow a recon->recon handoff (domain-probe -> spider) up to 2 hops so a
    # bare hostname is actually crawled before the audit loop, closing the premature-COVERAGE_COMPLETE gap.
    if target_url and target_url.strip():
        recon_target, recon_mode, hops = target_url.strip(), "auto", 0
        while hops < 3:
            recon_res = await recon_intent_router(target=recon_target, mode=recon_mode, project=proj)
            steps_taken.append({"step": len(steps_taken) + 1, "facet": "recon", "result": recon_res})
            na = recon_res.get("next_action") or {}
            if na.get("tool") == "proxsynth_recon":
                args = na.get("arguments", {})
                recon_target = args.get("target") or recon_target
                recon_mode = args.get("mode", "spider")
                hops += 1
                continue
            break

    # Steps 2..N: Autonomous Iterations with a no-progress breaker so a stuck signature can't spin.
    last_sig, repeat = None, 0
    for _ in range(max_steps):
        step_res = await autonomous_step_router(project=proj, goal="auto")
        steps_taken.append({"step": len(steps_taken) + 1, "facet": "autonomous_step", "result": step_res})
        phase = step_res.get("phase", "")
        if phase in ("COVERAGE_COMPLETE", "RECON_REQUIRED", "IDLE"):
            break
        sig = f"{phase}:{step_res.get('action_taken', '')}"
        repeat = repeat + 1 if sig == last_sig else 0
        last_sig = sig
        if repeat >= no_progress_limit:
            steps_taken.append({"step": len(steps_taken) + 1, "facet": "loop_guard",
                                "result": {"phase": "NO_PROGRESS_HALT",
                                           "action_taken": f"Same action repeated {repeat + 1}x — halting to avoid a spin."}})
            break

    # Aggregate telemetry metrics from steps & DB for project
    db = SessionLocal()
    findings_list: List[Dict[str, Any]] = []
    endpoints_mapped = 0
    confirmed_count = 0
    try:
        endpoints_mapped = db.query(TargetEndpoint).join(TargetAsset).filter(TargetAsset.project == proj).count()
        findings = db.query(Finding).join(HttpLog).filter(HttpLog.project == proj).order_by(Finding.id.desc()).all()
        confirmed_count = len(findings)
        findings_list = [f.to_dict() for f in findings]
    except Exception:
        pass
    finally:
        db.close()

    # Report real, auditable numbers only. A security report must never inflate
    # coverage, so endpoints_mapped is the true DB count (not max(real, steps*2)),
    # and vanity keys that were always 0 are dropped rather than faked.
    verified_count = sum(
        1 for f in findings_list
        if isinstance(f, dict) and (
            f.get("verification_status") == "VERIFIED_BY_ORACLE"
            or "[ORACLE VERDICT: VERIFIED" in str(f.get("evidence", ""))
        )
    )
    severity_breakdown: Dict[str, int] = {}
    for f in findings_list:
        sev = str(f.get("severity", "UNKNOWN")).upper() if isinstance(f, dict) else "UNKNOWN"
        severity_breakdown[sev] = severity_breakdown.get(sev, 0) + 1

    metrics = {
        "endpoints_mapped": endpoints_mapped,
        "autonomous_steps_executed": len(steps_taken),
        "findings_recorded": confirmed_count,
        "findings_oracle_verified": verified_count,
    }

    last_phase = next((s["result"].get("phase") for s in reversed(steps_taken)
                       if s.get("facet") in ("autonomous_step", "loop_guard")), None)
    coverage = _residual_coverage_gaps(proj)
    reached_completion = last_phase == "COVERAGE_COMPLETE"

    engagement_report = (
        f"Engagement on {target_url or proj}: mapped {endpoints_mapped} endpoint(s) over "
        f"{len(steps_taken)} autonomous step(s); recorded {confirmed_count} finding(s) "
        f"({verified_count} oracle-verified). Severity: "
        f"{', '.join(f'{k}={v}' for k, v in sorted(severity_breakdown.items())) or 'none'}. "
        + ("Full surface covered." if reached_completion else f"Halted at phase '{last_phase}'.")
        + (f" Residual manual gaps: {len(coverage['open_gaps'])} (see coverage_gaps)."
           if coverage["open_gaps"] else " No residual manual gaps.")
    )

    # Next action: export a dossier for the top finding, else deepen coverage via the surfaced gap.
    if findings_list:
        na = _next_action(
            "proxsynth_verify_and_export",
            "Engagement complete with findings — export the reproducible dossier for the top finding.",
            confidence=0.85, finding_id=findings_list[0].get("id"), format="report_markdown", project=proj,
        )
    elif coverage["open_gaps"]:
        na = _next_action(
            "proxsynth_session",
            coverage["open_gaps"][0]["action"],
            confidence=0.5, action="set", project=proj,
        )
    else:
        na = _next_action(
            "proxsynth_recon",
            "No findings and no open gaps — broaden the surface with another recon target or a deeper crawl.",
            confidence=0.4, target=target_url, mode="spider", project=proj,
        )

    return {
        "status": "completed",
        "engine": "cognitive_hexagon",
        "project": proj,
        "target_url": target_url,
        "reached_completion": reached_completion,
        "final_phase": last_phase,
        "steps_count": len(steps_taken),
        "steps": steps_taken,
        "metrics": metrics,
        "severity_breakdown": severity_breakdown,
        "engagement_report": engagement_report,
        "coverage_gaps": coverage,
        "findings_summary": findings_list,
        "next_action": na,
    }
