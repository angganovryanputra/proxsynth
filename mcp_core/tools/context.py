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
        "harness_state", "compress", "coverage", "system_update"
    ] = "get",
    project: Optional[str] = None,
    write_project: Optional[str] = None,
    target_url: Optional[str] = None,
    clear_previous: bool = True,
    agent_id: str = "primary_agent",
    body: Optional[str] = None,
    content_type: str = "text/html",
    token_budget: int = 500,
    highlight_reflection: Optional[str] = None,
    log_id: Optional[int] = None,
    harness_action: Literal["summary", "record_tested", "workflow_state"] = "summary",
    endpoint_id: Optional[int] = None,
    status: str = "TESTED",
    parameter: Optional[str] = None,
    notes: str = "",
    host: Optional[str] = None,
    check_only: bool = True,
    force: bool = False
) -> str:
    """
    [HEXAGON SUPER-TOOL: WORKSPACE CONTEXT, ONBOARDING & HARNESS STATE]
    One hub for project scope, proxy env, manifest, target onboarding, context compression,
    coverage matrix, harness state ledger, and system updates.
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
                token_budget=token_budget,
                highlight_reflection=highlight_reflection,
                log_id=log_id,
            )
        if clean_action == "coverage":
            from mcp_core.tools.autonomous import get_attack_surface_coverage_matrix
            return await get_attack_surface_coverage_matrix(project=project)
        if clean_action == "system_update":
            from mcp_core.tools.autonomous import proxsynth_system_update
            return await proxsynth_system_update(check_only=check_only, force=force)
        return _emit({
            "status": "error",
            "message": f"Unknown context action '{action}'.",
            "valid_actions": [
                "get", "set", "proxy_env", "manifest", "init_target",
                "harness_state", "compress", "coverage", "system_update",
            ],
        })
    except Exception as ex:
        return _emit({"status": "error", "action": clean_action, "message": str(ex)})
