"""
Proxsynth MCP - Server Factory & Tool Loader
Initializes FastMCP ("proxsynth") instance and registers the active surface mode.
"""

import sys
import os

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


def build_and_run():
    """Executes the FastMCP server with stdio transport."""
    mcp.run()


if __name__ == "__main__":
    build_and_run()
