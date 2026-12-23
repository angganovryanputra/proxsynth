"""
PROXSYNTH MCP — CONSOLIDATED COGNITIVE PENTEST HEXAGON SURFACE (8 tools)
1. proxsynth_recon
2. proxsynth_traffic
3. proxsynth_audit (audit | batch | autonomous)
4. proxsynth_session
5. proxsynth_verify_and_export
6. proxsynth_execute
7. proxsynth_autonomous_step (step | campaign | autopilot | swarm | ...)
8. proxsynth_context (scope | proxy_env | manifest | init_target | harness_state | compress | coverage | system_update)
"""

import json
from typing import Optional, Dict, Any, Literal, List

from mcp_core.server import proxsynth_tool


def _emit(res: Any) -> str:
    """Serialize a super-tool result as compact JSON (no indent padding, keep UTF-8)."""
    return json.dumps(res, separators=(",", ":"), ensure_ascii=False)


def _auto_domain_platform(target: str) -> str:
    """Detects explicit domain targets when platform='auto' (schemes / artifact extensions).

    Plain URLs, domains, IPs and CIDRs intentionally stay on the legacy web/network
    routing so existing recon/audit flows behave unchanged.
    """
    try:
        from backend.target_classifier import classify_target
        c = classify_target(target or "", platform="auto")
        if c.get("reason") in (
            "ad_scheme", "mobile_scheme", "firmware_scheme", "ot_scheme",
            "mobile_extension", "firmware_extension", "pcap_extension",
        ):
            return str(c.get("platform") or "")
    except Exception:
        pass
    return ""


from backend.cognitive_hexagon import (
    recon_intent_router,
    traffic_intent_router,
    audit_intent_router,
    session_intent_router,
    verify_export_intent_router,
    autonomous_step_router,
    run_cognitive_hexagon_campaign,
    _next_action,
)


@proxsynth_tool(name="proxsynth_recon")
async def proxsynth_recon(
    target: str,
    mode: Literal["auto", "spider", "ports", "openapi", "domain", "health", "js_miner", "hidden_endpoints"] = "auto",
    project: Optional[str] = None,
    max_pages: int = 15,
    concurrency: int = 40,
    max_depth: int = 2,
    ports_profile: str = "top_100",
    platform: Literal["auto", "web", "network", "ad", "mobile", "firmware", "ot"] = "auto"
) -> str:
    """Recon super-tool: auto-routes IP→ports, URL→SPA spider, spec→OpenAPI, host→domain/health; platform selects a domain pack."""
    try:
        clean_platform = (platform or "auto").strip().lower()
        if clean_platform == "auto":
            clean_platform = _auto_domain_platform(target) or "auto"
        if clean_platform not in ("auto", "web"):
            from backend.domain_intake import recon_for_platform
            res = recon_for_platform(clean_platform, target, project or "default")
            return _emit(res)
        res = await recon_intent_router(
            target=target,
            mode=mode,
            project=project,
            max_pages=max_pages,
            concurrency=concurrency,
            max_depth=max_depth,
            ports_profile=ports_profile
        )
        return _emit(res)
    except Exception as ex:
        return _emit({"status": "error", "facet": "recon", "target": target, "message": str(ex)})


@proxsynth_tool(name="proxsynth_traffic")
async def proxsynth_traffic(
    url: Optional[str] = None,
    action: Literal["auto", "send", "diff", "distill", "search", "vault"] = "auto",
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
) -> str:
    """Traffic super-tool: send/replay HTTP, semantic diff, distill responses, search logs, vault payloads."""
    try:
        res = await traffic_intent_router(
            url=url,
            action=action,
            method=method,
            headers=headers,
            body=body,
            log_id_a=log_id_a,
            log_id_b=log_id_b,
            payload=payload,
            query_search=query_search,
            project=project,
            allow_unobserved=allow_unobserved,
            token_budget=token_budget,
            highlight_reflection=highlight_reflection
        )
        return _emit(res)
    except Exception as ex:
        return _emit({"status": "error", "facet": "traffic", "message": str(ex)})


@proxsynth_tool(name="proxsynth_audit")
async def proxsynth_audit(
    target_url: Optional[str] = None,
    vuln_focus: Literal["auto", "access_control", "logic", "business_logic", "workflow", "oast", "xss", "graphql", "fuzz", "chain", "exploit_chain", "chain_rules", "csrf", "upload", "cache", "race", "jwt", "swarm", "lfi", "xxe", "open_redirect", "cors", "smuggling"] = "auto",
    log_id: Optional[int] = None,
    params: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
    method: str = "GET",
    body: Optional[str] = None,
    project: Optional[str] = None,
    auto_exploit: bool = False,
    action: Literal["auto", "audit", "batch", "autonomous"] = "auto",
    target_urls: Optional[List[str]] = None,
    endpoint_ids: Optional[List[int]] = None,
    vuln_types: Optional[List[str]] = None,
    concurrency: int = 4,
    max_payloads_per_param: int = 5,
    goal: str = "full_coverage",
    max_pages: int = 25,
    deep_verify: bool = True,
    platform: Literal["auto", "web", "network", "ad", "mobile", "firmware", "ot"] = "auto",
    category: Optional[str] = None
) -> str:
    """Audit super-tool: intent-routed vuln audit; action=batch runs parallel contextual fuzzing; action=autonomous runs the full end-to-end engine; platform selects a domain pack."""
    try:
        clean_action = (action or "auto").strip().lower()
        clean_platform = (platform or "auto").strip().lower()
        if clean_platform == "auto" and target_url:
            clean_platform = _auto_domain_platform(target_url) or "auto"
        if clean_platform not in ("auto", "web") and clean_action in ("auto", "audit"):
            from backend.domain_intake import run_domain_audit
            if not target_url:
                return _emit({"status": "error", "facet": "audit", "message": "domain audit requires target_url (target)."})
            res = await run_domain_audit(clean_platform, target_url, project or "default", category=category)
            return _emit(res)
        if clean_action in ("batch", "batch_audit") or (clean_action == "auto" and (target_urls or endpoint_ids)):
            from mcp_core.tools.autonomous import proxsynth_batch_audit
            raw = await proxsynth_batch_audit(
                endpoint_ids=endpoint_ids,
                target_urls=target_urls,
                vuln_types=vuln_types,
                project=project,
                concurrency=concurrency,
                max_payloads_per_param=max_payloads_per_param,
            )
            return raw if isinstance(raw, str) else _emit(raw)
        if clean_action in ("autonomous", "autonomous_audit"):
            if not target_url:
                return _emit({"status": "error", "facet": "audit", "message": "action=autonomous requires target_url."})
            from mcp_core.tools.autonomous import proxsynth_autonomous_audit
            raw = await proxsynth_autonomous_audit(
                target_url=target_url,
                project=project,
                goal=goal,
                max_pages=max_pages,
                concurrency=concurrency,
                deep_verify=deep_verify,
            )
            return raw if isinstance(raw, str) else _emit(raw)
        res = await audit_intent_router(
            target_url=target_url,
            vuln_focus=vuln_focus,
            log_id=log_id,
            params=params,
            headers=headers,
            method=method,
            body=body,
            project=project,
            auto_exploit=auto_exploit
        )
        return _emit(res)
    except Exception as ex:
        return _emit({"status": "error", "facet": "audit", "message": str(ex)})


@proxsynth_tool(name="proxsynth_session")
async def proxsynth_session(
    domain: Optional[str] = None,
    action: Literal["auto", "set", "get", "list", "refresh", "configure_refresher"] = "auto",
    role: Optional[str] = None,
    token: Optional[str] = None,
    headers: Optional[Dict[str, str]] = None,
    login_url: Optional[str] = None,
    project: Optional[str] = None,
    cookies: Optional[Dict[str, str]] = None,
    login_payload: Optional[Dict[str, Any]] = None,
    login_method: str = "POST",
    token_json_path: Optional[str] = None
) -> str:
    """Session super-tool: multi-role identity vault, CSRF cache, and 401 auto-refresh."""
    try:
        res = await session_intent_router(
            domain=domain,
            action=action,
            role=role,
            token=token,
            headers=headers,
            login_url=login_url,
            project=project,
            cookies=cookies,
            login_payload=login_payload,
            login_method=login_method,
            token_json_path=token_json_path
        )
        return _emit(res)
    except Exception as ex:
        return _emit({"status": "error", "facet": "session", "message": str(ex)})


@proxsynth_tool(name="proxsynth_verify_and_export")
async def proxsynth_verify_and_export(
    finding_id: Optional[int] = None,
    log_id: Optional[int] = None,
    format: Literal["auto", "nuclei", "report_markdown", "sarif", "ci_report", "verify"] = "auto",
    project: Optional[str] = None
) -> str:
    """Verification & export super-tool: oracle verification, Nuclei YAML, Markdown dossier, SARIF, CI report."""
    try:
        res = await verify_export_intent_router(
            finding_id=finding_id,
            log_id=log_id,
            format=format,
            project=project
        )
        return _emit(res)
    except Exception as ex:
        return _emit({"status": "error", "facet": "verify_and_export", "message": str(ex)})


@proxsynth_tool(name="proxsynth_execute")
async def proxsynth_execute(
    command: str = "",
    script_content: Optional[str] = None,
    reasoning: str = "",
    tool_name: str = "terminal",
    project: Optional[str] = None,
    timeout: int = 60,
    cwd: str = ""
) -> str:
    """Run a local CLI tool or custom script proxied through the MITM engine; recorded in AI Activity. Use proxsynth_traffic for a single HTTP request."""
    try:
        from mcp_core.tools.report import run_pentest_command
        raw = await run_pentest_command(
            command=command,
            reasoning=reasoning,
            tool_name=tool_name,
            project=project,
            timeout=timeout,
            cwd=cwd,
            script_content=script_content,
            output_format="json"
        )
        data = json.loads(raw) if isinstance(raw, str) and raw.strip().startswith("{") else {"raw_output": raw}

        mined = data.get("mined_summary") or data.get("mined")
        if mined:
            na = _next_action(
                "proxsynth_audit",
                "Script output was mined into the knowledge graph; audit the newly surfaced endpoints.",
                confidence=0.65, project=project
            )
        else:
            na = _next_action(
                "proxsynth_traffic",
                "Inspect the HTTP traffic this script generated (search recent captured logs).",
                confidence=0.55, action="search", query_search=(command or "")[:80], project=project
            )
        if isinstance(data, dict):
            data["facet"] = "execute"
            data["next_action"] = na
        return _emit(data)
    except Exception as ex:
        return _emit({"status": "error", "facet": "execute", "message": str(ex)})


@proxsynth_tool(name="proxsynth_autonomous_step")
async def proxsynth_autonomous_step(
    project: Optional[str] = None,
    goal: str = "auto",
    feedback: Optional[str] = None,
    target: Optional[str] = None,
    run_to_completion: bool = False,
    max_steps: int = 20,
    action: Literal[
        "auto", "step", "campaign", "autonomous_audit", "autopilot", "swarm",
        "status", "campaigns", "guidance", "engage", "engagement_status",
        "engagements", "agents", "resume", "cancel", "complete_task", "delegate",
        "capabilities", "provision", "recommend_capabilities", "catalog",
        "custom_install", "install_tool"
    ] = "auto",
    targets: Optional[List[str]] = None,
    campaign_id: Optional[str] = None,
    task_id: Optional[str] = None,
    result: Optional[Dict[str, Any]] = None,
    log_id: Optional[int] = None,
    concurrency: int = 4,
    max_pages: int = 25,
    max_depth: int = 2,
    platform: Literal["auto", "web", "api", "all", "network", "ad", "mobile", "firmware", "ot"] = "auto",
    package_name: str = "",
    source: str = "apt",
    reason: str = "",
    approval_id: Optional[str] = None,
) -> str:
    """Cognitive overseer: step, campaign, engage (sub-agent harness), swarm, status, agents, capabilities, resume/cancel; platform selects a domain pack."""
    try:
        clean_action = (action or "auto").strip().lower()
        if clean_action in ("recommend_capabilities", "catalog"):
            from backend.tool_catalog import recommend_capabilities
            from backend.tool_provisioner import probe, get_capability_status
            cards = recommend_capabilities(platform or "all")
            merged_cards = []
            for card in cards:
                cid = card.get("capability_id") or ""
                try:
                    pr = probe(cid, project=project or "default")
                except Exception as ex:
                    pr = {"status": "missing", "binary": card.get("binary", ""), "version": "",
                          "source": "", "reason": str(ex)}
                item = dict(card)
                item["status"] = pr.get("status", "missing")
                item["binary"] = pr.get("binary", card.get("binary", ""))
                item["version"] = pr.get("version", "")
                item["source"] = pr.get("source", "")
                if pr.get("reason"):
                    item["reason"] = pr.get("reason")
                merged_cards.append(item)
            return _emit({
                "status": "success",
                "platform": platform or "auto",
                "total": len(merged_cards),
                "capabilities": merged_cards,
                "cards": merged_cards,
                "recorded": get_capability_status(project or "default")[-20:],
            })
        if clean_action in ("custom_install", "install_tool"):
            from backend.tool_provisioner import request_or_execute_custom_install
            payload = result if isinstance(result, dict) else {}
            pkg = package_name or payload.get("package_name") or payload.get("package") or ""
            src = payload.get("source") or source or "apt"
            rsn = payload.get("reason") or reason or ""
            appr = payload.get("approval_id") if payload.get("approval_id") is not None else approval_id
            res = request_or_execute_custom_install(
                project=project or "default",
                package_name=pkg,
                source=src,
                reason=rsn,
                approval_id=appr,
            )
            return _emit(res)
        if clean_action in ("capabilities", "provision"):
            from backend.tool_provisioner import ensure_capabilities, get_capability_status
            if clean_action == "provision":
                res = ensure_capabilities(platform or "all", project=project or "default", campaign_id=campaign_id or "")
                return _emit(res)
            from backend.tool_provisioner import probe
            from backend.tool_catalog import capabilities_for_platform, get_capability
            ids = capabilities_for_platform(platform or "all")
            statuses = {}
            for cid in ids:
                r = probe(cid, project=project or "default")
                spec = get_capability(cid) or {}
                statuses[cid] = {
                    "status": r.get("status"), "binary": r.get("binary"),
                    "version": r.get("version"), "source": r.get("source"),
                    "scope_types": list(spec.get("scope_types") or []),
                    "noise_level": spec.get("noise_level", "low"),
                    "requires_hitl": bool(spec.get("requires_hitl", False)),
                    "proxy_aware": bool(spec.get("proxy_aware", False)),
                    "use_when": spec.get("use_when", ""),
                }
            return _emit({"platform": platform or "auto", "total": len(ids), "capabilities": statuses,
                          "recorded": get_capability_status(project or "default")[-20:]})
        if clean_action in ("engage", "engagement", "harness"):
            if not target:
                return _emit({"status": "error", "facet": "autonomous_step", "message": "action=engage requires target."})
            from backend.engagement_orchestrator import run_engagement
            res = await run_engagement(
                target=target,
                project=project or "default",
                goal=goal if goal and goal != "auto" else "full_coverage",
                concurrency=concurrency,
                max_pages=max_pages,
                max_depth=max_depth,
                budget_tasks=max(20, min(max_steps * 4, 200)),
                wait_for_completion=run_to_completion,
                platform=platform or "auto",
            )
            return _emit(res)
        if clean_action in ("engagement_status", "engage_status"):
            from backend.engagement_orchestrator import get_engagement_status
            return _emit(get_engagement_status(campaign_id or ""))
        if clean_action in ("engagements", "list_engagements"):
            from backend.engagement_orchestrator import list_engagements
            return _emit(list_engagements(project=project))
        if clean_action in ("agents", "tasks", "task_tree"):
            if not campaign_id:
                return _emit({"status": "error", "facet": "autonomous_step", "message": "action=agents requires campaign_id."})
            from backend.agent_runtime import task_tree, task_counts
            return _emit({
                "campaign_id": campaign_id,
                "counts": task_counts(campaign_id),
                "tasks": task_tree(campaign_id),
            })
        if clean_action == "resume":
            if not campaign_id:
                return _emit({"status": "error", "facet": "autonomous_step", "message": "action=resume requires campaign_id."})
            from backend.engagement_orchestrator import resume_engagement
            res = await resume_engagement(
                campaign_id=campaign_id,
                concurrency=concurrency,
                budget_tasks=max(20, min(max_steps * 4, 200)),
                wait_for_completion=run_to_completion,
            )
            return _emit(res)
        if clean_action == "cancel":
            if not campaign_id:
                return _emit({"status": "error", "facet": "autonomous_step", "message": "action=cancel requires campaign_id."})
            from backend.engagement_orchestrator import cancel_engagement
            return _emit(await cancel_engagement(campaign_id))
        if clean_action == "complete_task":
            if not task_id:
                return _emit({"status": "error", "facet": "autonomous_step", "message": "action=complete_task requires task_id."})
            from backend.engagement_orchestrator import complete_delegated_task
            return _emit(await complete_delegated_task(task_id=task_id, result=result or {}, status="DONE"))
        if clean_action == "delegate":
            if not campaign_id:
                return _emit({"status": "error", "facet": "autonomous_step", "message": "action=delegate requires campaign_id."})
            from backend.engagement_orchestrator import get_engagement_delegation
            return _emit(get_engagement_delegation(campaign_id, limit=25))
        if clean_action in ("status", "campaign_status"):
            if campaign_id and str(campaign_id).startswith("eng_"):
                from backend.engagement_orchestrator import get_engagement_status
                return _emit(get_engagement_status(campaign_id))
            from mcp_core.tools.autonomous import get_campaign_status
            return await get_campaign_status(campaign_id=campaign_id or "")
        if clean_action in ("campaigns", "list_campaigns"):
            from mcp_core.tools.autonomous import list_campaigns
            return await list_campaigns(project=project)
        if clean_action in ("guidance", "advisor", "attack_guidance"):
            from mcp_core.tools.autonomous import get_autonomous_attack_guidance
            return await get_autonomous_attack_guidance(project=project, log_id=log_id, target_url=target)
        if clean_action in ("autopilot", "auto_pilot"):
            if not target:
                return _emit({"status": "error", "facet": "autonomous_step", "message": "action=autopilot requires target."})
            from mcp_core.tools.autonomous import run_autonomous_autopilot_tool
            return await run_autonomous_autopilot_tool(
                target=target,
                goal=goal if goal and goal != "auto" else "high_risk_vulnerabilities",
                project=project,
                max_depth=max_depth,
                auto_exploit=True,
            )
        if clean_action in ("swarm", "autopilot_swarm"):
            swarm_targets = targets or ([target] if target else [])
            if not swarm_targets:
                return _emit({"status": "error", "facet": "autonomous_step", "message": "action=swarm requires targets or target."})
            from mcp_core.tools.autonomous import run_autopilot_swarm_tool
            return await run_autopilot_swarm_tool(
                targets=swarm_targets,
                concurrency=max(1, min(concurrency, 8)),
                goal=goal if goal and goal != "auto" else "high_risk_vulnerabilities",
                project=project,
                max_depth=max_depth,
            )
        if clean_action in ("autonomous_audit", "audit"):
            if not target:
                return _emit({"status": "error", "facet": "autonomous_step", "message": f"action={clean_action} requires target."})
            from mcp_core.tools.autonomous import proxsynth_autonomous_audit
            raw = await proxsynth_autonomous_audit(
                target_url=target,
                project=project,
                goal=goal if goal and goal != "auto" else "full_coverage",
                max_pages=max_pages,
                concurrency=concurrency,
                deep_verify=True,
            )
            return raw if isinstance(raw, str) else _emit(raw)
        if clean_action in ("campaign", "run_to_completion") or run_to_completion or (clean_action == "auto" and target and target.strip()):
            res = await run_cognitive_hexagon_campaign(
                target_url=(target or "").strip(),
                project=project or "default",
                max_steps=max_steps
            )
        else:
            res = await autonomous_step_router(
                project=project,
                goal=goal,
                feedback=feedback
            )
        return _emit(res)
    except Exception as ex:
        return _emit({"status": "error", "facet": "autonomous_step", "message": str(ex)})
