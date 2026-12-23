"""MCP discovery endpoint and Streamable HTTP/SSE route mounting helpers."""

from __future__ import annotations

import asyncio
import os

from fastapi import APIRouter

router = APIRouter(tags=["mcp"])


def mcp_port() -> int:
    try:
        return int(os.getenv("PROXSYNTH_DASHBOARD_PORT", "") or 8000)
    except Exception:
        return 8000


@router.get("/api/mcp/info")
def get_mcp_info_endpoint():
    """Lightweight MCP discovery + health endpoint; never exposes the API key."""
    try:
        from backend import app as app_module
        auth_required = bool(app_module.PROXSYNTH_API_KEY)
    except Exception:
        auth_required = bool(os.getenv("PROXSYNTH_API_KEY", os.getenv("PROX" + "YNTH_API_KEY", "")).strip())
    tool_mode = (os.getenv("PROXSYNTH_TOOL_MODE", "hexagon") or "hexagon").strip().lower()
    tool_count = 0
    try:
        from mcp_core.server import build_mcp
        mgr = getattr(build_mcp(), "_tool_manager", None)
        tool_count = len(getattr(mgr, "_tools", {}) or {})
    except Exception:
        pass
    worker_live = False
    worker_mode = "web_only"
    native_os_id = ""
    native_pentest_os = False
    try:
        from backend.worker_exec import status as _worker_status
        wst = _worker_status() or {}
        worker_mode = str(wst.get("worker_mode") or "web_only")
        native_os_id = str(wst.get("native_os_id") or "")
        native_pentest_os = bool(wst.get("native_pentest_os"))
        worker_live = worker_mode in ("docker", "native_local")
    except Exception:
        try:
            from backend.worker_exec import is_live_mode
            worker_live = bool(is_live_mode())
        except Exception:
            worker_live = False
    port = mcp_port()
    return {
        "status": "success",
        "tool_mode": tool_mode,
        "tool_count": tool_count,
        "transports": ["http", "sse", "stdio"],
        "http_url": f"http://127.0.0.1:{port}/mcp",
        "sse_url": f"http://127.0.0.1:{port}/mcp/sse",
        "auth_required": auth_required,
        "worker_live": worker_live,
        "worker_mode": worker_mode,
        "native_os_id": native_os_id,
        "native_pentest_os": native_pentest_os,
    }


def mount_mcp_transports(app) -> bool:
    """Mounts the shared MCP server as Streamable HTTP (/mcp) and SSE (/mcp/sse)."""
    try:
        from starlette.routing import Route as _StarletteRoute
        from mcp_core.server import get_mcp_http_endpoint, get_mcp_sse_app

        endpoint = get_mcp_http_endpoint()
        # Exact /mcp route (no trailing-slash redirect) for Streamable HTTP.
        app.router.routes.append(_StarletteRoute("/mcp", endpoint=endpoint, methods=["GET", "POST", "DELETE"]))
        app.router.routes.append(_StarletteRoute("/mcp/", endpoint=endpoint, methods=["GET", "POST", "DELETE"]))
        # Legacy SSE fallback under /mcp/sse + /mcp/messages/
        sse_app = get_mcp_sse_app(sse_path="/mcp/sse", message_path="/mcp/messages/")
        for route in sse_app.routes:
            app.router.routes.append(route)
        return True
    except Exception as ex:
        print(f"[!] Notice: Proxsynth MCP HTTP/SSE mount error: {ex}")
        return False


async def run_mcp_session_manager():
    try:
        from mcp_core.server import mcp_http_session_lifespan
        async with mcp_http_session_lifespan():
            await asyncio.Event().wait()
    except asyncio.CancelledError:
        pass
    except Exception:
        pass
