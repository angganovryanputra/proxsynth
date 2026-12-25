"""
Proxsynth MCP - Autonomous Tools
Modular component of Proxsynth FastMCP Server.
"""

import os
import sys
import re
import json
import time
import asyncio
import urllib.parse
from typing import Optional, Dict, Any, List, Union, Tuple
import httpx
import difflib
from sqlalchemy import func

from backend.database import (
    SessionLocal,
    ActiveSession,
    HttpLog,
    Finding,
    Project,
    AgentCommandLog,
    CapturedPayload,
    TargetAsset,
    TargetService,
    TargetEndpoint,
    OastEvent,
    TestingHypothesis
)
from backend.analyzer import analyze_traffic
from backend.browser_handler import render_page, spawn_interactive_login
from backend.intercept_manager import (
    is_intercept_enabled,
    create_intercept_trap,
    pop_intercept_result,
    check_scope,
    async_check_scope
)
from backend.security_utils import (
    check_command_safe_mode,
    async_check_command_safe_mode,
    check_ssrf_safety,
    async_check_ssrf_safety
)
from backend.target_manager import (
    upsert_target_asset,
    add_or_update_service,
    add_or_update_endpoint,
    get_attack_surface_graph
)
from backend.oast_engine import (
    generate_oast_token as engine_generate_oast_token,
    poll_oast_events as engine_poll_oast_events
)
from backend.user_agents import apply_rotating_user_agent, get_random_user_agent
from backend.fuzzer import run_fuzz_attack, BUILTIN_PAYLOADS, MARKER_REGEX

from mcp_core.server import proxsynth_tool
from mcp_core import diag
from mcp_core.gateway import (
    DEFAULT_PROJECT,
    BACKEND_URL,
    get_backend_url,
    _resolve_project,
    _active_project,
    _active_write_project,
    _persist_and_stream_log,
    _persist_and_stream_command,
    _persist_and_stream_payload,
    _extract_domain_cookies,
    _get_outbound_client,
    _get_dashboard_client
)
import mcp_core.gateway as gateway
from mcp_core.tool_meta import TOOL_PERMS, TOOL_HARNESS_METADATA


@proxsynth_tool(name="get_tool_harness_manifest")
async def get_tool_harness_manifest() -> str:
    """
    [HARNESS: READ_ONLY]
    Returns the complete security harness manifest for all Proxynth FastMCP tools,
    including read_only hints, destructive flags, and capability taxonomy.
    Essential for autonomous AI harnesses to auto-approve safe reconnaissance tools
    while prompting confirmation for intrusive mutations or destructive commands.
    """
    return json.dumps({
        "status": "success",
        "total_tools": len(TOOL_HARNESS_METADATA),
        "manifest": TOOL_HARNESS_METADATA
    }, separators=(",", ":"))

@proxsynth_tool(name="get_campaign_status")
async def get_campaign_status(campaign_id: str) -> str:
    """
    [HARNESS: READ_ONLY]
    Retrieves real-time status, phase progress, target classification, execution metrics,
    circuit breaker status, and findings summary for an autonomous security campaign.
    Use this tool to poll the progress of campaigns spawned by run_autonomous_security_campaign.
    """
    try:
        from backend.campaign_orchestrator import get_campaign_status as engine_get_campaign_status
        res = engine_get_campaign_status(campaign_id=campaign_id)
        return json.dumps(res, separators=(",", ":"))
    except Exception as ex:
        return json.dumps({"status": "error", "message": f"get_campaign_status failed: {str(ex)}"}, separators=(",", ":"))

@proxsynth_tool(name="list_campaigns")
async def list_campaigns(project: Optional[str] = None) -> str:
    """
    [HARNESS: READ_ONLY]
    Lists all registered autonomous security campaigns across the workspace or filtered by project.
    """
    try:
        from backend.campaign_orchestrator import list_campaigns as engine_list_campaigns
        proj = _resolve_project(project, allow_all=True)
        res = engine_list_campaigns(project=proj)
        return json.dumps({"status": "success", "campaigns": res}, separators=(",", ":"))
    except Exception as ex:
        return json.dumps({"status": "error", "message": f"list_campaigns failed: {str(ex)}"}, separators=(",", ":"))

@proxsynth_tool(name="run_autonomous_security_campaign")
async def run_autonomous_security_campaign(
    target_url: str,
    modes: Optional[List[str]] = None,
    project: Optional[str] = None,
    max_pages: int = 15,
    deep_verify: bool = True,
    ports_profile: str = "top_100",
    enable_spa: bool = True,
    wait_for_completion: bool = False,
    consecutive_5xx_threshold: int = 3
) -> str:
    """
    [HARNESS: DESTRUCTIVE / HIGH_IMPACT]
    Unified Autonomous Campaign Orchestrator ('God Tool').
    Executes a comprehensive, coordinated multi-track security audit:
    0. Universal Target Classification -> Supports Web URLs, APIs, IPs, CIDRs, or hostnames
    1. Track Infra & Network -> Built-in async port scanner & service exposure auditor (Redis, Elastic, Docker)
    2. Track Web & SPA -> Hybrid crawler with Playwright Chromium DOM engine for React/Vue/Angular
    3. Track API Security -> Route discovery, OpenAPI schema ingestion, & API Gateway 401/403 bypass
    4. Deep Vulnerability Engine -> OAST canary spray (SSRF/RCE), BFLA verb tampering, Mass Assignment, Numeric Logic
    5. Deterministic Verification Gate -> Verifies all findings with specialized oracles and eliminates false positives
    6. Intelligent 5xx Circuit Breaker -> Auto-pauses if >=3 consecutive 503/502 errors occur to prevent target crashes

    By default (wait_for_completion=False), returns a campaign_id immediately to prevent MCP 120s timeouts.
    Call get_campaign_status(campaign_id) to poll real-time phase progress and findings.
    """
    try:
        from backend.campaign_orchestrator import run_autonomous_security_campaign as engine_run_campaign
        proj = _resolve_project(project, allow_all=False)
        res = await engine_run_campaign(
            target_url=target_url,
            modes=modes,
            project=proj,
            max_pages=max_pages,
            deep_verify=deep_verify,
            ports_profile=ports_profile,
            enable_spa=enable_spa,
            wait_for_completion=wait_for_completion,
            consecutive_5xx_threshold=consecutive_5xx_threshold
        )
        return json.dumps(res, separators=(",", ":"))
    except Exception as ex:
        return json.dumps({"status": "error", "message": f"run_autonomous_security_campaign failed: {str(ex)}"}, separators=(",", ":"))

@proxsynth_tool(name="get_autonomous_attack_guidance")
async def get_autonomous_attack_guidance(
    project: Optional[str] = None,
    log_id: Optional[int] = None,
    target_url: Optional[str] = None
) -> str:
    """
    Cognitive Attack Advisor: Analyzes target HTTP traffic or active project attack surface,
    evaluating heuristic signals (object IDs, admin paths, mass assignment candidates,
    numeric parameters, reflection sinks, SSRF callbacks, JWT tokens) and directly
    recommends the next high-impact FastMCP security tools to invoke with exact arguments.
    """
    try:
        from backend.attack_advisor import get_project_attack_guidance, suggest_attack_actions
        proj = _resolve_project(project, allow_all=False)

        if log_id is not None:
            db = SessionLocal()
            try:
                entry = db.query(HttpLog).filter(HttpLog.id == int(log_id)).first()
                if not entry:
                    return json.dumps({
                        "status": "error",
                        "error_code": "LOG_NOT_FOUND",
                        "message": f"HttpLog #{log_id} not found."
                    }, separators=(",", ":"))
                if proj not in ("all", "*", "any") and entry.project != proj:
                    return json.dumps({
                        "status": "error",
                        "error_code": "PROJECT_MISMATCH",
                        "message": f"HttpLog #{log_id} belongs to project '{entry.project}', not '{proj}'."
                    }, separators=(",", ":"))
                hdrs = {}
                try:
                    hdrs = json.loads(entry.request_headers) if isinstance(entry.request_headers, str) else entry.request_headers
                except Exception:
                    diag.exc("autonomous#1")
                resp_hdrs = {}
                try:
                    resp_hdrs = json.loads(entry.response_headers) if isinstance(entry.response_headers, str) else (entry.response_headers or {})
                except Exception:
                    diag.exc("autonomous#1b response_headers parse")
                actions = suggest_attack_actions(
                    url=entry.url,
                    method=entry.method,
                    headers=hdrs,
                    body=entry.request_body,
                    response_status=entry.status_code,
                    response_body=entry.response_body,
                    log_id=entry.id,
                    response_headers=resp_hdrs
                )
                return json.dumps({
                    "status": "success",
                    "log_id": log_id,
                    "target_url": entry.url,
                    "recommended_actions": actions
                }, separators=(",", ":"))
            finally:
                db.close()

        if target_url:
            actions = suggest_attack_actions(url=target_url)
            return json.dumps({
                "status": "success",
                "target_url": target_url,
                "recommended_actions": actions
            }, separators=(",", ":"))

        res = get_project_attack_guidance(project=proj, limit=15)
        return json.dumps(res, separators=(",", ":"))
    except Exception as ex:
        return json.dumps({"status": "error", "message": f"get_autonomous_attack_guidance failed: {str(ex)}"}, separators=(",", ":"))


@proxsynth_tool(name="run_autonomous_autopilot")
async def run_autonomous_autopilot_tool(
    target: str,
    goal: str = "high_risk_vulnerabilities",
    project: Optional[str] = None,
    max_depth: int = 3,
    auto_exploit: bool = True
) -> str:
    """
    [AUTONOMOUS: HIGH-LEVERAGE]
    Launches the end-to-end 7-phase self-driving pentest Auto-Pilot against a target.
    Executes: Classification -> Scope Recon -> Route Crawling -> Attack Advisor Decisions ->
    Targeted Audits (BOLA, BFLA, Mass Assignment, Logic) -> Verification Gate -> Exploit Chaining.
    Returns complete campaign summary with confirmed vulnerabilities and multi-hop exploit chains.
    """
    try:
        from backend.autopilot_engine import AutonomousAutoPilot
        proj = _resolve_project(project, allow_all=False)
        pilot = AutonomousAutoPilot(
            target=target,
            project=proj,
            goal=goal,
            max_depth=max_depth,
            auto_exploit=auto_exploit
        )
        result = await pilot.run()
        return json.dumps(result, separators=(",", ":"))
    except Exception as ex:
        return json.dumps({"status": "error", "message": f"run_autonomous_autopilot failed: {str(ex)}"}, separators=(",", ":"))



@proxsynth_tool(name="run_autopilot_swarm")
async def run_autopilot_swarm_tool(
    targets: List[str],
    concurrency: int = 3,
    goal: str = "high_risk_vulnerabilities",
    project: Optional[str] = None,
    max_depth: int = 2
) -> str:
    """
    [AUTONOMOUS: HIGH-LEVERAGE]
    Launches a distributed Multi-Agent Swarm Worker Pool to audit multiple targets/subdomains concurrently.
    Distributes targets across parallel worker tasks with shared state deduplication and real-time telemetry.
    """
    try:
        from backend.worker_swarm import run_autopilot_swarm
        proj = _resolve_project(project, allow_all=False)
        result = await run_autopilot_swarm(
            targets=targets,
            project=proj,
            concurrency=concurrency,
            goal=goal,
            max_depth=max_depth
        )
        return json.dumps(result, separators=(",", ":"))
    except Exception as ex:
        return json.dumps({"status": "error", "message": f"run_autopilot_swarm failed: {str(ex)}"}, separators=(",", ":"))


@proxsynth_tool(name="proxsynth_autonomous_audit")
async def proxsynth_autonomous_audit(
    target_url: str,
    project: Optional[str] = None,
    goal: str = "full_coverage",
    max_pages: int = 25,
    concurrency: int = 4,
    deep_verify: bool = True
) -> str:
    """
    [ZERO HUMAN INTERACTION: MASTER AUDIT SUPER-TOOL]
    Executes a complete, end-to-end autonomous penetration testing campaign against a target.
    Guarantees 100% attack surface coverage across every discovered route, proves findings
    via Ground-Truth Oracles (Playwright DOM screenshot proof, 3-point diff), and synthesizes
    complete clean deliverables (HackerOne Markdown, OASIS SARIF v2.1.0, Nuclei YAML PoCs, Coverage Matrix)
    in a single call.
    """
    try:
        from backend.autonomous_engine import AutonomousPentestEngine
        proj = _resolve_project(project, allow_all=False)
        engine = AutonomousPentestEngine(
            target=target_url,
            project=proj,
            goal=goal,
            max_pages=max_pages,
            concurrency=concurrency,
            deep_verify=deep_verify
        )
        result = await engine.run()
        return json.dumps(result, separators=(',', ':'))
    except Exception as ex:
        return json.dumps({"status": "error", "message": f"proxsynth_autonomous_audit failed: {str(ex)}"}, separators=(',', ':'))


@proxsynth_tool(name="get_attack_surface_coverage_matrix")
async def get_attack_surface_coverage_matrix(
    project: Optional[str] = None
) -> str:
    """
    [HARNESS: READ_ONLY]
    Retrieves the exhaustive 100% Attack Surface Coverage Matrix for the project.
    Shows audit status (PASSED_CLEAN, VULNERABLE, UNTESTED) across all OWASP Top 10 API/Web
    vulnerability categories for each registered endpoint, with a formatted Markdown table.
    """
    try:
        from backend.coverage_matrix import get_coverage_audit_report
        proj = _resolve_project(project, allow_all=False)
        res = get_coverage_audit_report(project=proj)
        return json.dumps(res, separators=(',', ':'))
    except Exception as ex:
        return json.dumps({"status": "error", "message": f"get_attack_surface_coverage_matrix failed: {str(ex)}"}, separators=(',', ':'))


@proxsynth_tool(name="proxsynth_batch_audit")
async def proxsynth_batch_audit(
    endpoint_ids: Optional[List[int]] = None,
    target_urls: Optional[List[str]] = None,
    vuln_types: Optional[List[str]] = None,
    project: Optional[str] = None,
    concurrency: int = 4,
    max_payloads_per_param: int = 5
) -> str:
    """
    [HARNESS: MUTATING]
    Autonomous Super-Tool: Parallel Multi-Endpoint Security Auditor.
    Audits multiple endpoints concurrently using context-aware Swissky payloads and feedback mutators.
    Resolves targets from database endpoint IDs, explicit target URLs, or all mapped endpoints for the project.
    Runs contextual parameter fuzzing with automatic SQL dialect auto-pivot and WAF evasion.
    """
    proj = _resolve_project(project, allow_all=False)
    db = SessionLocal()
    target_list: List[Dict[str, Any]] = []
    try:
        if endpoint_ids:
            eps = (
                db.query(TargetEndpoint)
                .join(TargetAsset)
                .filter(TargetAsset.project == proj, TargetEndpoint.id.in_(endpoint_ids))
                .all()
            )
            for ep in eps:
                target_list.append({
                    "id": ep.id,
                    "url": ep.url or f"http://{ep.asset.host if ep.asset else 'localhost'}{ep.path}",
                    "method": ep.method or "GET"
                })
        elif target_urls:
            for idx, u in enumerate(target_urls):
                target_list.append({
                    "id": idx + 1,
                    "url": u,
                    "method": "GET"
                })
        else:
            eps = (
                db.query(TargetEndpoint)
                .join(TargetAsset, TargetEndpoint.asset_id == TargetAsset.id)
                .filter(TargetAsset.project == proj)
                .limit(25)
                .all()
            )
            for ep in eps:
                target_list.append({
                    "id": ep.id,
                    "url": ep.url or f"http://{ep.asset.host if ep.asset else 'localhost'}{ep.path}",
                    "method": ep.method or "GET"
                })
    finally:
        db.close()

    if not target_list:
        return json.dumps({
            "status": "warning",
            "message": "No target endpoints found for batch audit. Provide explicit target_urls or endpoint_ids.",
            "total_endpoints": 0,
            "results": []
        })

    from backend.context_fuzzer import fuzz_endpoint_contextual

    sem = asyncio.Semaphore(max(1, min(concurrency, 8)))
    results: List[Dict[str, Any]] = []

    async def _audit_single_target(tgt: Dict[str, Any]):
        async with sem:
            try:
                audit_res = await fuzz_endpoint_contextual(
                    url=tgt["url"],
                    method=tgt.get("method", "GET"),
                    project=proj,
                    max_payloads_per_param=max_payloads_per_param,
                    concurrency=2
                )
                extra_audits: List[Dict[str, Any]] = []
                if vuln_types:
                    from backend.cognitive_hexagon import audit_intent_router
                    vt_map = {
                        "BOLA": "access_control", "BFLA": "access_control", "IDOR": "access_control",
                        "AUTH_BYPASS": "access_control", "SSRF": "oast", "OAST": "oast",
                        "XSS": "xss", "LOGIC": "logic", "CSRF": "csrf", "JWT": "jwt",
                        "GRAPHQL": "graphql", "UPLOAD": "upload", "CACHE": "cache", "RACE": "race",
                    }
                    seen_focus = set()
                    for vt in vuln_types:
                        focus = vt_map.get(str(vt).strip().upper())
                        if focus and focus not in seen_focus:
                            seen_focus.add(focus)
                            try:
                                focus_res = await audit_intent_router(
                                    target_url=tgt["url"],
                                    vuln_focus=focus,
                                    method=tgt.get("method", "GET"),
                                    project=proj
                                )
                                extra_audits.append({"vuln_type": vt, "focus": focus, "status": focus_res.get("status")})
                            except Exception as fe:
                                extra_audits.append({"vuln_type": vt, "focus": focus, "status": "error", "error": str(fe)})
                results.append({
                    "endpoint_id": tgt["id"],
                    "url": tgt["url"],
                    "method": tgt.get("method", "GET"),
                    "status": audit_res.get("status", "completed"),
                    "parameters_audited": audit_res.get("total_parameters_audited", 0),
                    "anomalies_confirmed": audit_res.get("total_anomalies_confirmed", 0),
                    "summary": audit_res.get("summary", ""),
                    "vuln_types_routed": extra_audits
                })
            except Exception as e:
                results.append({
                    "endpoint_id": tgt["id"],
                    "url": tgt["url"],
                    "method": tgt.get("method", "GET"),
                    "status": "error",
                    "error": str(e)
                })

    tasks = [_audit_single_target(t) for t in target_list]
    await asyncio.gather(*tasks)

    total_anomalies = sum(r.get("anomalies_confirmed", 0) for r in results)
    total_params = sum(r.get("parameters_audited", 0) for r in results)

    return json.dumps({
        "status": "success",
        "project": proj,
        "total_endpoints_audited": len(results),
        "total_parameters_tested": total_params,
        "total_anomalies_confirmed": total_anomalies,
        "results": results,
        "next_action": f"For any confirmed anomalies, trigger deterministic verification oracles (OAST, BOLA matrix, or SQLi extractor) or export executive reports via proxsynth_verify_and_export(format=\"sarif\", project=\"{proj}\")."
    }, separators=(",", ":"))


@proxsynth_tool(name="proxsynth_init_target")
async def proxsynth_init_target(
    target_url: str,
    project: str = "default",
    clear_previous: bool = True
) -> str:
    """
    [HEXAGON SUPER-TOOL: 1-CLICK TARGET ONBOARDING]
    Instantly provisions an end-to-end security testing engagement on a new target:
    1. Sets active MCP project context for isolated logging and execution.
    2. Opens and locks target project scope (allowed_hosts).
    3. Cleans previous test traffic and workflow variables if requested.
    4. Probes root endpoint to fingerprint technology stack (Node.js, Express, Angular, Spring, etc.).
    5. Returns active proxy environment variables (HTTP_PROXY=http://127.0.0.1:8088), scope details, and recommended next steps.
    """
    proj = (project or "default").strip().lower()
    gateway._active_project = proj
    gateway._active_write_project = proj

    raw_url = target_url.strip()
    if not (raw_url.startswith("http://") or raw_url.startswith("https://")):
        raw_url = "http://" + raw_url

    parsed = urllib.parse.urlparse(raw_url)
    scheme = parsed.scheme or "http"
    netloc = parsed.netloc
    hostname = parsed.hostname or "localhost"
    port = parsed.port

    allowed_hosts = [netloc, hostname]
    if port:
        allowed_hosts.append(f"{hostname}:{port}")
    if hostname in ("localhost", "127.0.0.1"):
        allowed_hosts.extend(["localhost", "127.0.0.1"])
        if port:
            allowed_hosts.extend([f"localhost:{port}", f"127.0.0.1:{port}"])
    allowed_hosts = list(dict.fromkeys(allowed_hosts))
    probe_url = urllib.parse.urlunparse((scheme, netloc, parsed.path or "/", "", "", ""))

    # Fail-closed unified scope check BEFORE widening project scope or probing outbound.
    try:
        from backend.scope_policy import check_outbound_scope
        _probe_scope_ok, _probe_scope_reason = await check_outbound_scope(proj, probe_url)
    except Exception as _scope_ex:
        _probe_scope_ok, _probe_scope_reason = False, f"Scope evaluation error: {_scope_ex}"
    if not _probe_scope_ok:
        return json.dumps({
            "status": "OUT_OF_SCOPE",
            "blocked": True,
            "project": proj,
            "target_url": probe_url,
            "reason": _probe_scope_reason,
        }, separators=(",", ":"))

    db = SessionLocal()
    try:
        p_obj = db.query(Project).filter(Project.name == proj).first()
        if not p_obj:
            p_obj = Project(
                name=proj,
                description=f"Auto-provisioned target project for {netloc}",
                scope_enabled=True,
                allowed_hosts=json.dumps(allowed_hosts)
            )
            db.add(p_obj)
        else:
            p_obj.scope_enabled = True
            p_obj.allowed_hosts = json.dumps(allowed_hosts)

        if clear_previous:
            log_ids = [r[0] for r in db.query(HttpLog.id).filter(HttpLog.project == proj).all()]
            if log_ids:
                db.query(Finding).filter(Finding.log_id.in_(log_ids)).delete(synchronize_session=False)
            db.query(HttpLog).filter(HttpLog.project == proj).delete(synchronize_session=False)
            asset_ids = [r[0] for r in db.query(TargetAsset.id).filter(TargetAsset.project == proj).all()]
            if asset_ids:
                db.query(TargetEndpoint).filter(TargetEndpoint.asset_id.in_(asset_ids)).delete(synchronize_session=False)
                db.query(TargetService).filter(TargetService.asset_id.in_(asset_ids)).delete(synchronize_session=False)
                db.query(TargetAsset).filter(TargetAsset.id.in_(asset_ids)).delete(synchronize_session=False)
            try:
                from backend.workflow_tracker import clear_workflow_state
                clear_workflow_state(proj)
            except Exception:
                pass

        db.commit()

        # Probe root endpoint
        from backend.tech_fingerprinter import fingerprint_tech_stack, enrich_target_asset_with_fingerprint
        probe_status = None
        probe_headers: Dict[str, str] = {}
        probe_body = ""
        probe_error = None

        try:
            async with httpx.AsyncClient(verify=False, timeout=4.0, follow_redirects=True) as client:
                resp = await client.get(probe_url)
                probe_status = resp.status_code
                probe_headers = dict(resp.headers)
                probe_body = resp.text[:50000]
        except Exception as e:
            probe_error = str(e)

        fp_res = fingerprint_tech_stack(
            url=probe_url,
            response_headers=probe_headers,
            response_body=probe_body,
            status_code=probe_status
        )

        sniffed_token = None
        tracked_entities: Dict[str, Any] = {}
        if probe_status:
            try:
                from backend.workflow_tracker import passive_sniff_auth_tokens, track_response_entities
                sniffed_token = passive_sniff_auth_tokens(
                    host=netloc,
                    project=proj,
                    status_code=probe_status,
                    res_headers=probe_headers,
                    res_body=probe_body,
                    req_url=probe_url
                )
                tracked_entities = track_response_entities(
                    host=netloc,
                    project=proj,
                    endpoint=parsed.path or "/",
                    method="GET",
                    status_code=probe_status,
                    res_body=probe_body
                )
            except Exception:
                pass

        # Upsert target asset
        try:
            asset = upsert_target_asset(
                project=proj,
                host=netloc,
                notes=f"Auto-provisioned target for {netloc}"
            )
            if asset:
                enrich_target_asset_with_fingerprint(host=netloc, project=proj, fingerprint=fp_res, db=db)
                db.commit()
        except Exception:
            pass

        from backend.proxy_tunnel_wrapper import get_agent_proxy_env
        proxy_env = get_agent_proxy_env(project=proj)

        return json.dumps({
            "status": "success",
            "project": proj,
            "target_url": probe_url,
            "target_host": netloc,
            "scope": {
                "scope_enabled": True,
                "allowed_hosts": allowed_hosts
            },
            "cleared_previous": clear_previous,
            "tech_stack": {
                "primary_stack": fp_res.get("primary_stack", "GENERIC"),
                "confidence": fp_res.get("confidence", "LOW"),
                "technologies": fp_res.get("technologies", []),
                "evidence": fp_res.get("evidence", [])[:5]
            },
            "probe": {
                "reachable": probe_status is not None,
                "status_code": probe_status,
                "error": probe_error
            },
            "sniffed_token": sniffed_token,
            "tracked_entities": tracked_entities,
            "proxy_env": proxy_env,
            "next_actions": [
                f"1. Set HTTP_PROXY=http://127.0.0.1:8088 in your shell or testing tool.",
                f"2. Execute surface reconnaissance: proxsynth_recon(target='{probe_url}')",
                f"3. Or run autonomous end-to-end campaign: proxsynth_autonomous_step(target='{probe_url}', run_to_completion=True)"
            ]
        }, separators=(",", ":"))
    except Exception as ex:
        db.rollback()
        return json.dumps({
            "status": "error",
            "message": f"Failed to initialize target: {str(ex)}"
        }, separators=(",", ":"))
    finally:
        db.close()


@proxsynth_tool(name="proxsynth_system_update")
async def proxsynth_system_update(
    check_only: bool = True,
    force: bool = False
) -> str:
    """
    Autonomous in-place system updater for Proxsynth and FastMCP Server.
    Eliminates repetitive git cloning by pulling updates directly from origin,
    synchronizing pip requirements, and preserving local database and certificates.
    
    Args:
        check_only: If True (default), only checks if new commits exist upstream without pulling.
        force: If True, bypasses the 5-minute cache when checking for updates.
    """
    from backend.update_manager import async_check_for_updates, async_perform_system_update
    try:
        if check_only:
            res = await async_check_for_updates(force=force)
        else:
            res = await async_perform_system_update()
        return json.dumps(res, separators=(",", ":"))
    except Exception as ex:
        return json.dumps({
            "success": False,
            "error": str(ex),
            "message": f"System update routine encountered an error: {str(ex)}"
        }, separators=(",", ":"))


