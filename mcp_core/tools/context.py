"""
Proxsynth MCP - Project Context, Onboarding, Manifest & Harness Tools
"""
import json
from typing import Optional, Literal

from mcp_core.server import proxsynth_tool
from mcp_core.gateway import (
    DEFAULT_PROJECT,
    _resolve_project
)
import mcp_core.gateway as gateway


def _emit(res) -> str:
    return json.dumps(res, separators=(",", ":"), ensure_ascii=False)


@proxsynth_tool(name="set_active_project")
async def set_active_project(project: str, write_project: Optional[str] = None) -> str:
    """
    Sets the active project workspace scope for the current MCP session.
    """
    p = (project or "").strip().lower()
    if write_project:
        gateway._active_write_project = write_project.strip().lower()
    elif p in ("all", "*", "any", "global"):
        gateway._active_write_project = None

    if p in ("all", "*", "any", "global"):
        gateway._active_project = "all"
        return _emit({
            "status": "success",
            "active_project": "all",
            "view_mode": "global",
            "write_project": gateway._active_write_project or DEFAULT_PROJECT,
            "scope_mode": "GLOBAL_ALL_PROJECTS",
            "message": f"Global multi-project stream enabled for reading. Mutation writes will target '{gateway._active_write_project or DEFAULT_PROJECT}' (or target asset's tagged project)."
        })

    gateway._active_project = p if p else DEFAULT_PROJECT
    gateway._active_write_project = gateway._active_project
    return _emit({
        "status": "success",
        "active_project": gateway._active_project,
        "view_mode": "scoped",
        "write_project": gateway._active_write_project,
        "scope_mode": "PROJECT_ISOLATED",
        "message": f"Active project context set to '{gateway._active_project}' for both reads and writes."
    })


@proxsynth_tool(name="get_active_project")
async def get_active_project() -> str:
    """
    Returns the currently active project workspace scope, view mode, and write project.
    """
    is_global = (gateway._active_project or "").lower() in ("all", "*", "any", "global")
    return _emit({
        "active_project": gateway._active_project or DEFAULT_PROJECT,
        "view_mode": "global" if is_global else "scoped",
        "write_project": gateway._active_write_project or (gateway._active_project if not is_global else DEFAULT_PROJECT),
        "session_active_project": gateway._active_project,
        "default_project": DEFAULT_PROJECT,
        "is_global_stream": is_global
    })


@proxsynth_tool(name="proxsynth_get_proxy_env")
async def proxsynth_get_proxy_env(project: Optional[str] = None, agent_id: str = "primary_agent") -> str:
    """
    [HARNESS: READ_ONLY]
    Returns proxy environment variables and CLI prefix guidance for the forward proxy on port 8088.
    """
    from backend.proxy_tunnel_wrapper import get_agent_proxy_env
    proj = _resolve_project(project, allow_all=False)
    env = get_agent_proxy_env(project=proj, agent_id=agent_id)
    return _emit({
        "status": "success",
        "project": proj,
        "proxy_address": "http://127.0.0.1:8088",
        "dashboard_address": "http://127.0.0.1:8000",
        "environment_variables": env,
        "curl_example": f'curl -k -x http://127.0.0.1:8088 -H "X-Proxsynth-Project: {proj}" <TARGET_URL>',
        "python_requests_example": f'import os; os.environ.update({json.dumps(env)})'
    })


@proxsynth_tool(name="proxsynth_context")
async def proxsynth_context(
    action: Literal[
        "get", "set", "proxy_env", "manifest", "init_target",
        "harness_state", "compress", "coverage", "system_update",
        "features", "behavior", "capabilities"
    ] = "get",
    project: Optional[str] = None,
    write_project: Optional[str] = None,
    target_url: Optional[str] = None,
    clear_previous: bool = True,
    agent_id: str = "primary_agent",
    body: Optional[str] = None,
    content_type: str = "text/html",
    token_budget: Optional[int] = None,
    highlight_reflection: Optional[str] = None,
    log_id: Optional[int] = None,
    harness_action: Literal["summary", "record_tested", "workflow_state"] = "summary",
    endpoint_id: Optional[int] = None,
    status: str = "TESTED",
    parameter: Optional[str] = None,
    notes: str = "",
    host: Optional[str] = None,
    check_only: bool = True,
    force: bool = False,
    platform: Optional[str] = None,
    workflow_id: Optional[str] = None,
    focus: Optional[str] = None,
    feature_key: Optional[str] = None
) -> str:
    """
    [HEXAGON SUPER-TOOL: WORKSPACE CONTEXT & HARNESS]
    Scope, proxy env, manifest, onboarding, compression, coverage, harness, updates.
    features: workflow_id (unknown -> not_found), focus="business_logic"|"workflow" + feature_key/host;
    budget default 1500 (token_budget, min 200), normal hint 500.
    """
    clean_action = (action or "get").strip().lower()
    try:
        if clean_action == "get":
            return await get_active_project()
        if clean_action == "set":
            return await set_active_project(project=project or DEFAULT_PROJECT, write_project=write_project)
        if clean_action == "proxy_env":
            return await proxsynth_get_proxy_env(project=project, agent_id=agent_id)
        if clean_action == "manifest":
            from mcp_core.envelope import list_mode_tools, get_registered_mode, get_tool_functions
            from mcp_core.tool_meta import TOOL_PERMS
            mode = get_registered_mode()
            names = sorted(list_mode_tools(mode))
            available = get_tool_functions()
            tools = []
            for n in names:
                m = TOOL_PERMS.get(n, {"read_only": False, "destructive": False, "category": "misc"})
                tools.append({
                    "name": n,
                    "category": m.get("category", "misc"),
                    "read_only": bool(m.get("read_only")),
                    "destructive": bool(m.get("destructive")),
                    "callable": n in available,
                })
            return _emit({
                "status": "success",
                "mode": mode,
                "total_tools": len(tools),
                "tools": tools,
                "resources": [
                    "resource://harness/manifest",
                    "resource://playbooks/hexagon",
                    "resource://playbooks/autonomous-pentest",
                    "resource://playbooks/finding-triage",
                    "resource://surface/features",
                    "resource://surface/workflows",
                    "resource://surface/business_logic",
                    "resource://workflow/{workflow_id}",
                    "resource://agents/tasks",
                    "resource://campaigns/{campaign_id}/status",
                    "resource://surface/network",
                    "resource://surface/ad",
                    "resource://surface/mobile",
                    "resource://surface/firmware",
                    "resource://surface/ot",
                    "resource://tools/catalog",
                    "resource://campaigns/{campaign_id}/capability-gaps",
                ],
            })
        if clean_action == "init_target":
            if not target_url:
                return _emit({"status": "error", "message": "init_target requires target_url."})
            from mcp_core.tools.autonomous import proxsynth_init_target
            return await proxsynth_init_target(
                target_url=target_url,
                project=project or "default",
                clear_previous=clear_previous,
            )
        if clean_action == "harness_state":
            from mcp_core.tools.harness_state import proxsynth_harness_state
            return await proxsynth_harness_state(
                action=harness_action,
                project=project,
                endpoint_id=endpoint_id,
                status=status,
                parameter=parameter,
                notes=notes,
                host=host,
            )
        if clean_action == "compress":
            from mcp_core.tools.harness_compression import proxsynth_compress_context
            return await proxsynth_compress_context(
                body=body,
                content_type=content_type,
                token_budget=token_budget if token_budget is not None else 500,
                highlight_reflection=highlight_reflection,
                log_id=log_id,
            )
        if clean_action == "coverage":
            from mcp_core.tools.autonomous import get_attack_surface_coverage_matrix
            return await get_attack_surface_coverage_matrix(project=project)
        if clean_action == "system_update":
            from mcp_core.tools.autonomous import proxsynth_system_update
            return await proxsynth_system_update(check_only=check_only, force=force)
        if clean_action == "capabilities":
            proj = _resolve_project(project, allow_all=False)
            from backend.tool_catalog import list_capabilities, capabilities_for_platform
            from backend.tool_provisioner import probe, get_capability_status
            p = (platform or "auto").strip().lower()
            ids = capabilities_for_platform(p)
            statuses = {}
            for cid in ids:
                r = probe(cid, project=proj)
                statuses[cid] = {"status": r.get("status"), "binary": r.get("binary"),
                                 "version": r.get("version"), "source": r.get("source")}
            return _emit({
                "status": "success",
                "project": proj,
                "platform": p,
                "total": len(ids),
                "statuses": statuses,
                "catalog": [{k: c.get(k) for k in ("capability_id", "domain", "binary", "apt_pkg", "pipx_pkg", "fallback_py")}
                            for c in list_capabilities()],
                "recorded": get_capability_status(proj)[-50:],
            })
        if clean_action == "features":
            proj = _resolve_project(project, allow_all=True)
            all_view = str(proj or "").strip().lower() in ("all", "*", "any", "global")
            # Persisted workflow reads always target a concrete project (never "all").
            wf_proj = (_resolve_project(project, allow_all=False) if all_view else proj) or DEFAULT_PROJECT
            if platform and (platform or "").strip().lower() not in ("auto", "web"):
                from backend.domain_intake import surface_for_platform
                surf = surface_for_platform(platform, proj)
                return _emit({"status": "success", **surf})
            if workflow_id or (focus or "").strip().lower() in ("business_logic", "business-logic", "workflow"):
                from backend.business_logic_context import build_business_logic_context
                focus_budget = int(token_budget) if token_budget is not None else 1500
                return _emit(build_business_logic_context(
                    wf_proj,
                    workflow_id=workflow_id,
                    feature_key=feature_key,
                    budget_tokens=max(200, focus_budget),
                    host=host,
                ))
            from backend.feature_graph_builder import get_feature_graph
            from backend.workflow_inferer import infer_workflow_state_machine, list_workflows
            from backend.attack_path import build_attack_path_graph
            from backend.business_logic_context import build_business_logic_context
            fg = get_feature_graph(project=proj, host=host)
            wf = infer_workflow_state_machine(project=proj)
            ap = build_attack_path_graph(project=proj)
            try:
                persisted_workflow_count = len(list_workflows(wf_proj))
            except Exception:
                persisted_workflow_count = 0
            bl_budget = int(token_budget) if token_budget is not None else 500
            try:
                business_logic = build_business_logic_context(
                    wf_proj, budget_tokens=max(200, bl_budget)
                )
            except Exception as ex:
                business_logic = {"status": "error", "error": str(ex)}
            return _emit({
                "status": "success",
                "project": proj,
                "feature_count": fg.get("feature_count", 0),
                "edge_count": fg.get("edge_count", 0),
                "features": (fg.get("features") or [])[:80],
                "edges": (fg.get("edges") or [])[:80],
                "workflow_count": wf.get("workflow_count", 0),
                "workflows": (wf.get("workflows") or [])[:20],
                "workflow_test_candidates": (wf.get("test_candidates") or [])[:20],
                "attack_path_nodes": ap.get("total_nodes", 0),
                "attack_path_edges": ap.get("total_edges", 0),
                "attack_path_chains": (ap.get("critical_chains") or [])[:10],
                "business_logic": business_logic,
                "persisted_workflow_count": persisted_workflow_count,
            })
        if clean_action == "behavior":
            proj = _resolve_project(project, allow_all=False)
            if platform and (platform or "").strip().lower() not in ("auto", "web"):
                from backend.domain_intake import surface_for_platform
                surf = surface_for_platform(platform, proj)
                return _emit({"status": "success", **surf})
            from backend.engagement_orchestrator import build_behavior_baseline
            baseline = build_behavior_baseline(proj, host=host)
            profiles = baseline.get("route_profiles") or {}
            return _emit({
                "status": "success",
                "project": proj,
                "host": baseline.get("host", ""),
                "logs_analyzed": baseline.get("logs_analyzed", 0),
                "routes_profiled": baseline.get("routes_profiled", 0),
                "anomaly_count": baseline.get("anomaly_count", 0),
                "anomalies": (baseline.get("anomalies") or [])[:40],
                "route_profiles": dict(list(profiles.items())[:40]),
            })
        return _emit({
            "status": "error",
            "message": f"Unknown context action '{action}'.",
            "valid_actions": [
                "get", "set", "proxy_env", "manifest", "init_target",
                "harness_state", "compress", "coverage", "system_update",
                "features", "behavior", "capabilities",
            ],
        })
    except Exception as ex:
        return _emit({"status": "error", "action": clean_action, "message": str(ex)})
