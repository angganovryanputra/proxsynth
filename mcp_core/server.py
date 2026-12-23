"""
Proxsynth MCP - Server Factory & Tool Loader
Initializes FastMCP ("proxsynth") instance and registers the active surface mode.
"""

import argparse
import sys
import os
from contextlib import asynccontextmanager

try:
    from mcp.server.mcpserver import MCPServer as FastMCP
except ImportError:
    try:
        from mcp.server.fastmcp import FastMCP
    except ImportError:
        from mcp.server import Server as FastMCP

from mcp_core.envelope import register_tool

PROXSYNTH_SYSTEM_INSTRUCTIONS = """
You are equipped with ProxSynth, an autonomous web application security testing engine, forward proxy, and cognitive harness.

CORE OPERATIONAL RULES:
1. ZERO-HUMAN AUTONOMOUS AUDITING:
   - When asked to audit, test, or pentest a target (e.g. "Uji target <URL>", "Audit this app"):
     Call `proxsynth_autonomous_step(target="<URL>", run_to_completion=True)` for complete end-to-end execution. The engine orchestrates 100% attack surface mapping, exhaustive OWASP vulnerability testing (BOLA, BFLA, Injection, Mass Assignment, Logic, JWT), proves findings via deterministic oracles, and returns a clean deliverables bundle in a single call.
     For a direct engine run use `proxsynth_audit(target_url="<URL>", action="autonomous")`.
   - For step-by-step auditing, start with `proxsynth_context(action="init_target", target_url="<URL>")`, then `proxsynth_recon(target="<URL>")` and follow the prescriptive `next_action` recommendation returned in each response.
   - Multi-domain platforms: pass `platform="auto"|"web"|"network"|"ad"|"mobile"|"firmware"|"ot"` to `proxsynth_recon`, `proxsynth_audit`, `proxsynth_autonomous_step`, `proxsynth_context`. Use `action="capabilities"` / `action="provision"` on `proxsynth_autonomous_step` to inspect/install Kali worker tools. Domain targets: `10.10.0.0/24`, `ad://corp.lab`, `app.apk`/`mobile://pkg`, `firmware://fw.bin`, `ot://host`/`capture.pcap`.
- For multi-agent style execution use `proxsynth_autonomous_step(action="engage", target="<URL>")`: it builds a durable task graph (coverage, feature audit, behavior baseline, verification) and runs parallel leased workers in the background; poll with action="engagement_status", inspect with action="agents", and delegate tasks to host sub-agents via action="delegate" / action="complete_task".
- External Kali tools execute inside the long-lived `proxsynth-kali-worker` container via `backend/worker_exec.py` (auto-provisioned on demand). Live domain execution requires `PROXSYNTH_LIVE=1`; evidence is hash-verified (`evidence_id`) and findings are oracle-verified.
2. ENGINE-DRIVEN DECISION MAKING:
   - Always trust and execute the `next_action` directive provided in tool responses. The engine evaluates SQLite ground-truth state and dictates the optimal next step.
3. STRICT ANTI-HALLUCINATION GATE:
   - Never claim a vulnerability or register a finding without an observed `log_id` from real HTTP traffic. Ungrounded finding assertions will be rejected by the Anti-Hallucination Gate.
4. TRAFFIC PROXYING:
   - All outbound traffic and CLI commands (curl, python scripts) must route through the ProxSynth Forward Proxy at http://127.0.0.1:8088 so requests are logged, inspected, and reflected live on the dashboard (http://127.0.0.1:8000). Use `proxsynth_context(action="proxy_env")` to retrieve active proxy environment variables.
5. RESOURCES:
   - `resource://traffic/latest`, `resource://findings/confirmed`, `resource://attack_surface/graph`, `resource://payloads/vault`, `resource://harness/manifest`, `resource://surface/features`, `resource://surface/{network,ad,mobile,firmware,ot}`, `resource://agents/tasks`, `resource://campaigns/{campaign_id}/status`, `resource://tools/catalog`, `resource://campaigns/{campaign_id}/capability-gaps`, and `resource://playbooks/*` expose live telemetry, engagement state, and playbooks without polluting the tool schema.
"""

try:
    mcp = FastMCP("proxsynth", instructions=PROXSYNTH_SYSTEM_INSTRUCTIONS)
except TypeError:
    mcp = FastMCP("proxsynth")


def proxsynth_tool(name=None, description=None):
    """Convenient tool registration decorator bound to the active mcp server instance."""
    return register_tool(mcp, name=name, description=description)


# Import all tool modules so decorators execute and register on mcp
import mcp_core.tools

# Register native FastMCP Resources & Prompts
try:
    from mcp_core.resources import register_resources
    register_resources(mcp)
except Exception:
    pass

try:
    from mcp_core.prompts import register_prompts
    register_prompts(mcp)
except Exception:
    pass


def build_mcp():
    """Returns the fully initialized and registered FastMCP instance."""
    return mcp


# ---------------------------------------------------------------------------
# Dual transport helpers (Streamable HTTP + SSE) using the same mcp instance
# ---------------------------------------------------------------------------
_HTTP_APP = None
_HTTP_ENDPOINT = None
_HTTP_MANAGER = None
_SSE_APPS = {}


def _mcp_transport_security():
    try:
        from mcp.server.transport_security import TransportSecuritySettings
        if os.getenv("PROXSYNTH_ALLOW_REMOTE", "").strip().lower() == "true":
            return TransportSecuritySettings(enable_dns_rebinding_protection=False)
        return TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=["127.0.0.1:*", "localhost:*", "[::1]:*", "testserver", "testserver:*"],
            allowed_origins=["http://127.0.0.1:*", "http://localhost:*", "http://[::1]:*", "http://testserver"],
        )
    except Exception:
        return None


def get_mcp_http_app(host: str = "127.0.0.1", stateless_http: bool = False):
    """Returns a Starlette app exposing the shared MCP server over Streamable HTTP (/mcp)."""
    global _HTTP_APP, _HTTP_ENDPOINT, _HTTP_MANAGER
    if _HTTP_APP is None:
        srv = build_mcp()
        app = srv.streamable_http_app(
            streamable_http_path="/mcp",
            host=(host or os.getenv("PROXSYNTH_MCP_HOST", "127.0.0.1") or "127.0.0.1"),
            stateless_http=stateless_http,
            transport_security=_mcp_transport_security(),
        )
        _HTTP_APP = app
        try:
            _HTTP_ENDPOINT = app.routes[0].endpoint
        except Exception:
            _HTTP_ENDPOINT = None
        try:
            _HTTP_MANAGER = srv.session_manager
        except Exception:
            _HTTP_MANAGER = None
    return _HTTP_APP


def get_mcp_http_manager():
    """Returns the StreamableHTTP session manager (creating the HTTP app lazily)."""
    get_mcp_http_app()
    return _HTTP_MANAGER


def get_mcp_http_endpoint(host: str = "127.0.0.1"):
    """Returns an ASGI endpoint usable directly on FastAPI's router at /mcp.

    When the session manager lifespan is active (production uvicorn / FastAPI
    lifespan), requests delegate to the persistent session manager. When mounted
    without lifespan (unit tests / embedded clients), a short-lived stateless
    session manager is created per request so initialize/tools/list still work
    cleanly on the same event loop.
    """
    get_mcp_http_app(host=host)
    srv = build_mcp()
    mgr = srv.session_manager
    primary = _HTTP_ENDPOINT
    lowlevel = getattr(srv, "_lowlevel_server", None)

    class _McpHttpAsgi:
        async def __call__(self, scope, receive, send):
            if primary is not None and getattr(mgr, "_task_group", None) is not None:
                await primary(scope, receive, send)
                return
            try:
                from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
                temp = StreamableHTTPSessionManager(
                    app=lowlevel,
                    stateless=True,
                    security_settings=getattr(mgr, "security_settings", None),
                    max_request_body_size=getattr(mgr, "max_request_body_size", 4 * 1024 * 1024),
                )
                async with temp.run():
                    await temp.handle_request(scope, receive, send)
            except Exception as ex:
                import json as _json
                body = _json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32603, "message": f"MCP HTTP transport unavailable: {ex}"}}).encode("utf-8")
                await send({"type": "http.response.start", "status": 503, "headers": [(b"content-type", b"application/json")]})
                await send({"type": "http.response.body", "body": body})

    return _McpHttpAsgi()


def get_mcp_sse_app(sse_path: str = "/sse", message_path: str = "/messages/", host: str = None):
    """Returns a Starlette app exposing the shared MCP server over legacy SSE."""
    key = (sse_path, message_path, host or "")
    if key not in _SSE_APPS:
        srv = build_mcp()
        kwargs = {
            "sse_path": sse_path, "message_path": message_path,
            "transport_security": _mcp_transport_security(),
        }
        h = host or os.getenv("PROXSYNTH_MCP_HOST", "127.0.0.1") or "127.0.0.1"
        kwargs["host"] = h
        _SSE_APPS[key] = srv.sse_app(**kwargs)
    return _SSE_APPS[key]


@asynccontextmanager
async def mcp_http_session_lifespan():
    """Async context manager that runs the Streamable HTTP session manager."""
    get_mcp_http_app()
    mgr = get_mcp_http_manager()
    if mgr is None:
        yield
        return
    async with mgr.run():
        yield


def parse_cli_args(argv=None):
    parser = argparse.ArgumentParser(description="Proxsynth MCP server (stdio | Streamable HTTP | SSE)")
    parser.add_argument("--transport", choices=["stdio", "http", "sse"], default="stdio",
                        help="Transport protocol (default: stdio for backward compatibility)")
    parser.add_argument("--host", default=os.getenv("PROXSYNTH_MCP_HOST", "127.0.0.1"),
                        help="Bind host for http/sse transports (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=int(os.getenv("PROXSYNTH_MCP_PORT", os.getenv("PROXSYNTH_DASHBOARD_PORT", "8000"))),
                        help="Bind port for http/sse transports (default: 8000)")
    parser.add_argument("--json-response", action="store_true", default=False,
                        help="Return JSON responses instead of SSE streaming for Streamable HTTP")
    return parser.parse_args(argv)


def build_and_run(argv=None):
    """Runs the MCP server.

    With no arguments / no flags this preserves the original stdio behavior.
    Explicit CLI flags select ``--transport http|sse|stdio``, ``--host`` and ``--port``.
    """
    if not argv:
        mcp.run()
        return
    args = parse_cli_args(argv)
    if args.transport == "stdio":
        mcp.run()
    elif args.transport == "http":
        mcp.run(
            transport="streamable-http",
            host=args.host,
            port=args.port,
            streamable_http_path="/mcp",
            json_response=bool(args.json_response),
        )
    elif args.transport == "sse":
        mcp.run(transport="sse", host=args.host, port=args.port, sse_path="/sse", message_path="/messages/")
    else:
        raise ValueError(f"Unsupported MCP transport: {args.transport}")


if __name__ == "__main__":
    build_and_run(sys.argv[1:])
