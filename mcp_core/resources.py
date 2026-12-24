"""
Proxsynth MCP - Native MCP Resources
Exposes live runtime telemetry, findings, attack surface, payload vault, harness manifest,
and operational playbooks as read-only MCP resources.
"""

import json
from typing import Optional, Dict, Any, List
from backend.database import SessionLocal, HttpLog, Finding, desc
from backend.target_manager import get_attack_surface_graph
from backend.payload_database import get_payload_vault_stats
from mcp_core.gateway import _resolve_project

COMPACT = (",", ":")

HEXAGON_PLAYBOOK = """# Proxsynth Hexagon Playbook (8 tools)

1. proxsynth_context(action="init_target", target_url="<URL>", project="<name>")
   → sets scope, proxy env, fingerprints stack, clears prior state (clear_previous=true).
2. proxsynth_recon(target="<URL>", mode="auto")
   → fingerprints stack, crawls SPA routes, ingests OpenAPI, maps attack surface.
3. proxsynth_traffic(action="send"|"diff"|"distill"|"search"|"vault", ...)
   → single HTTP request/replay, semantic diff, response distillation, log search.
4. proxsynth_audit(target_url="<URL>", vuln_focus="auto")
   → intent-routed vuln audit. Use action="batch" with target_urls/endpoint_ids for
   parallel contextual fuzzing, or action="autonomous" for the end-to-end engine.
5. proxsynth_session(domain="<host>", action="set", role="user_b", token="...")
   → multi-role identity vault, CSRF token cache, 401 auto-refresh.
6. proxsynth_verify_and_export(finding_id=<id>, format="auto"|"nuclei"|"report_markdown"|"sarif"|"ci_report"|"verify")
   → deterministic oracle verification and deliverables.
7. proxsynth_execute(command="...", reasoning="...") or script_content="..."
   → local CLI/script execution proxied through :8088 and recorded in AI Activity.
8. proxsynth_autonomous_step(project="<name>", action="auto"|"campaign"|"engage"|"engagement_status"|"engagements"|"agents"|"delegate"|"complete_task"|"resume"|"cancel"|"auto"|"step"|"autonomous_audit"|"autopilot"|"swarm"|"status"|"campaigns"|"guidance")
   → single next-best-action step, full autonomous engagement, or 8-phase sub-agent harness.
   For the harness: action="engage" (target=..., run_to_completion=false) returns campaign_id;
   poll action="engagement_status"; inspect the task graph with action="agents";
   host LLM sub-agents may fetch work via action="delegate" and report back via
   action="complete_task" (task_id, result).

Context hub actions:
proxsynth_context(action="get"|"set"|"proxy_env"|"manifest"|"init_target"|"harness_state"|"compress"|"coverage"|"system_update"|"features"|"behavior"|"capabilities", platform="auto"|"web"|"network"|"ad"|"mobile"|"firmware"|"ot")

Multi-domain:
- Tools: proxsynth_autonomous_step(action="capabilities"|"provision", platform="<domain>") and proxsynth_context(action="capabilities", platform="<domain>").
- Engagement: proxsynth_autonomous_step(action="engage", target="<CIDR|ad://domain|app.apk|firmware://path|ot://host|cap.pcap>", platform="<domain>").
- Evidences: non-HTTP findings require hash-verified evidence_id; oracle verdicts are deterministic.

Rules:
- Always route outbound HTTP/CLI through http://127.0.0.1:8088.
- Never register a finding without an observed log_id (anti-hallucination gate).
- Follow next_action from each response.
"""

AUTONOMOUS_PENTEST_PLAYBOOK = """# Autonomous Pentest Playbook

1. Onboard: proxsynth_context(action="init_target", target_url="<URL>", project="<name>").
2. Map surface: proxsynth_recon(target="<URL>", mode="auto").
3. Audit: proxsynth_audit(target_url="<URL>", vuln_focus="auto"); for many endpoints
   use proxsynth_audit(action="batch", target_urls=[...], vuln_types=["SQLI","BOLA","SSTI","SSRF","AUTH_BYPASS"]).
4. Verify: proxsynth_verify_and_export(finding_id=<id>, format="verify") and
   format="nuclei"|"report_markdown"|"sarif"|"ci_report" as needed.
5. Track state: proxsynth_context(action="harness_state", harness_action="summary")
   and action="coverage" for the coverage matrix.
6. Loop: proxsynth_autonomous_step(project="<name>") until next_action points to export,
   or run proxsynth_autonomous_step(target="<URL>", run_to_completion=True).
7. Full sub-agent harness: proxsynth_autonomous_step(action="engage", target="<URL>",
   project="<name>") starts an 8-phase background engagement (classify -> recon -> surface
   model -> behavior baseline -> task DAG -> parallel worker pool -> verification -> report).
   Poll with action="engagement_status" (campaign_id), inspect tasks with action="agents",
   fetch host-delegated work with action="delegate", report results with action="complete_task".
"""

TRIAGE_PLAYBOOK = """# Finding Triage Playbook

1. Inspect dossier: proxsynth_verify_and_export(finding_id=<id>, format="report_markdown").
2. Reproduce: proxsynth_traffic(url="<URL>", action="send", ...) or log_id_a/log_id_b diff.
3. Confirm deterministically: proxsynth_verify_and_export(finding_id=<id>, format="verify").
4. Assess impact: CVSS v4.0 metrics, CWE, business impact, affected identities.
5. Export: proxsynth_verify_and_export(format="sarif"|"nuclei"|"ci_report").
"""


def _compact_json(obj: Any) -> str:
    return json.dumps(obj, separators=COMPACT, ensure_ascii=False, default=str)


def register_resources(mcp):
    """Registers native MCP resources onto the FastMCP server instance."""

    @mcp.resource("resource://traffic/latest", description="Latest 20 captured HTTP proxy traffic logs")
    def get_latest_traffic_resource() -> str:
        db = SessionLocal()
        try:
            logs = db.query(HttpLog).order_by(desc(HttpLog.id)).limit(20).all()
            items = []
            for l in logs:
                items.append({
                    "id": l.id,
                    "method": l.method,
                    "url": l.url,
                    "status_code": l.status_code,
                    "duration_ms": l.duration_ms,
                    "flag_status": l.flag_status,
                    "project": l.project,
                    "timestamp": l.timestamp.isoformat() if l.timestamp else None
                })
            return _compact_json({"count": len(items), "logs": items})
        finally:
            db.close()

    @mcp.resource("resource://findings/confirmed", description="Confirmed and oracle-verified security vulnerability findings")
    def get_confirmed_findings_resource() -> str:
        db = SessionLocal()
        try:
            findings = (
                db.query(Finding)
                .filter(Finding.verification_status.in_(["VERIFIED_BY_ORACLE", "CONFIRMED"]))
                .order_by(desc(Finding.id))
                .limit(100)
                .all()
            )
            items = []
            for f in findings:
                items.append({
                    "id": f.id,
                    "title": f.title,
                    "severity": f.severity,
                    "category": f.category,
                    "verification_status": f.verification_status,
                    "oracle_name": f.oracle_name,
                    "remediation": f.remediation,
                    "linked_log_id": f.log_id,
                    "evidence_id": f.evidence_id,
                    "platform": f.platform or "WEB",
                    "control_ref": f.control_ref or "",
                    "mitre_attack_id": f.mitre_attack_id or "",
                    "iec62443_ref": f.iec62443_ref or "",
                })
            return _compact_json({"total_findings": len(items), "findings": items})
        finally:
            db.close()

    @mcp.resource("resource://attack_surface/graph", description="Attack surface mapping graph with hosts, services, endpoints and unified topology edges")
    def get_attack_surface_graph_resource() -> str:
        proj = _resolve_project(None, allow_all=True) or "all"
        graph = get_attack_surface_graph(project=proj)
        try:
            from backend.graph_builder import get_topology
            topo = get_topology(project=proj)
            graph["edges"] = topo.get("edges", [])
            graph["graph_summary"] = topo.get("summary", {})
            graph["node_count"] = topo.get("node_count", 0)
            graph["edge_count"] = topo.get("edge_count", 0)
        except Exception as ex:
            graph.setdefault("edges", [])
            graph["graph_error"] = str(ex)
        return _compact_json(graph)

    @mcp.resource("resource://payloads/vault", description="Curated security payload vault statistics and categories (Swissky 266+ vectors)")
    def get_payload_vault_resource() -> str:
        stats = get_payload_vault_stats()
        return _compact_json(stats)

    @mcp.resource("resource://harness/manifest", description="Compact harness manifest for the active tool mode (permissions, categories, callable flags)")
    def get_harness_manifest_resource() -> str:
        from mcp_core.envelope import list_mode_tools, get_registered_mode, get_tool_functions
        from mcp_core.tool_meta import TOOL_PERMS
        mode = get_registered_mode()
        available = get_tool_functions()
        tools = []
        for n in sorted(list_mode_tools(mode)):
            m = TOOL_PERMS.get(n, {"read_only": False, "destructive": False, "category": "misc"})
            entry = {"name": n, "category": m.get("category", "misc")}
            if m.get("read_only"):
                entry["read_only"] = True
            if m.get("destructive"):
                entry["destructive"] = True
            entry["callable"] = n in available
            tools.append(entry)
        return _compact_json({"mode": mode, "total_tools": len(tools), "tools": tools})

    @mcp.resource("resource://playbooks/hexagon", description="Hexagon surface operational playbook and decision rules")
    def get_hexagon_playbook_resource() -> str:
        return HEXAGON_PLAYBOOK

    @mcp.resource("resource://playbooks/autonomous-pentest", description="End-to-end autonomous pentest workflow playbook")
    def get_autonomous_playbook_resource() -> str:
        return AUTONOMOUS_PENTEST_PLAYBOOK

    @mcp.resource("resource://playbooks/finding-triage", description="Finding triage, verification, and export playbook")
    def get_triage_playbook_resource() -> str:
        return TRIAGE_PLAYBOOK

    @mcp.resource("resource://surface/features", description="Feature graph, workflow state machine, business-logic context, and attack path for the active project")
    def get_surface_features_resource() -> str:
        from backend.feature_graph_builder import get_feature_graph
        from backend.workflow_inferer import infer_workflow_state_machine, list_workflows
        from backend.business_logic_context import build_business_logic_context, summarize_for_context
        proj = _resolve_project(None, allow_all=True) or "all"
        wf_proj = _resolve_project(None, allow_all=False) or "default"
        fg = get_feature_graph(project=proj)
        wf = infer_workflow_state_machine(project=proj)
        # Read-only: never sync/persist workflows or rebuild the graph on resource reads.
        try:
            persisted = list_workflows(wf_proj)
        except Exception:
            persisted = []
        try:
            business_logic = build_business_logic_context(wf_proj, budget_tokens=500)
        except Exception as ex:
            business_logic = {"status": "error", "error": str(ex)}
        def _compact_persisted(w: Dict[str, Any]) -> Dict[str, Any]:
            summary = summarize_for_context(w, max_candidates=5, max_steps=10)
            summary["observations"] = (summary.get("observations") or [])[-3:]
            return summary

        return _compact_json({
            "project": proj,
            "business_logic_project": wf_proj,
            "feature_count": fg.get("feature_count", 0),
            "edge_count": fg.get("edge_count", 0),
            "features": (fg.get("features") or [])[:100],
            "edges": (fg.get("edges") or [])[:100],
            "workflow_count": wf.get("workflow_count", 0),
            "workflows": (wf.get("workflows") or [])[:20],
            "persisted_workflow_count": len(persisted),
            "persisted_workflows": [_compact_persisted(w) for w in persisted[:10]],
            "business_logic": business_logic,
        })

    @mcp.resource("resource://surface/workflows", description="Persisted or read-only inferred business workflows with invariants, test candidates and observations")
    def get_surface_workflows_resource() -> str:
        from backend.workflow_inferer import list_workflows
        from backend.business_logic_context import load_workflows_read_only, summarize_for_context
        proj = _resolve_project(None, allow_all=False) or "default"
        # Read-only: never trigger workflow sync/persistence on resource reads.
        persisted_rows = list_workflows(proj)
        if persisted_rows:
            workflows = persisted_rows
            persisted = True
        else:
            workflows = load_workflows_read_only(proj)
            persisted = False
        compact = []
        for w in sorted(
            workflows,
            key=lambda w: (
                -int((w or {}).get("score") or 0),
                str((w or {}).get("workflow_id") or ""),
            ),
        )[:25]:
            summary = summarize_for_context(w, max_candidates=8, max_steps=10)
            summary["observations"] = (summary.get("observations") or [])[-3:]
            compact.append(summary)
        return _compact_json({
            "project": proj,
            "persisted": persisted,
            "workflow_count": len(workflows),
            "workflows": compact,
        })

    @mcp.resource("resource://surface/business_logic", description="Compact budget-aware business-logic testing context for the active project")
    def get_surface_business_logic_resource() -> str:
        from backend.business_logic_context import build_business_logic_context
        proj = _resolve_project(None, allow_all=False) or "default"
        return _compact_json(build_business_logic_context(proj, budget_tokens=1800))

    @mcp.resource("resource://workflow/{workflow_id}", description="Compact persisted or read-only inferred business workflow dossier by workflow_id")
    def get_workflow_resource(workflow_id: str) -> str:
        from backend.business_logic_context import get_workflow_read_only, summarize_for_context
        proj = _resolve_project(None, allow_all=False) or "default"
        wf = get_workflow_read_only(proj, workflow_id)
        if not wf:
            return _compact_json({"status": "not_found", "workflow_id": workflow_id})
        return _compact_json({"status": "success", **summarize_for_context(wf, max_candidates=8)})

    @mcp.resource("resource://agents/tasks", description="Latest engagement task graph (agent_tasks) with role, status, and result")
    def get_agent_tasks_resource() -> str:
        from backend.agent_runtime import list_tasks, task_counts
        from backend.database import CampaignRecord, SessionLocal
        db = SessionLocal()
        try:
            rec = (
                db.query(CampaignRecord)
                .filter(CampaignRecord.campaign_id.like("eng_%"))
                .order_by(CampaignRecord.id.desc())
                .first()
            )
            cid = rec.campaign_id if rec else ""
        finally:
            db.close()
        if not cid:
            return _compact_json({"campaign_id": "", "counts": {"total": 0}, "tasks": []})
        return _compact_json({
            "campaign_id": cid,
            "counts": task_counts(cid),
            "tasks": list_tasks(cid, limit=100, include_inputs=False),
        })

    @mcp.resource("resource://campaigns/{campaign_id}/status", description="Live engagement status, phase, metrics, and task counts by campaign_id")
    def get_campaign_status_resource(campaign_id: str) -> str:
        from backend.engagement_orchestrator import get_engagement_status
        return _compact_json(get_engagement_status(campaign_id))

    @mcp.resource("resource://campaigns/{campaign_id}/capability-gaps", description="Tool capability plan, gaps and fallbacks for a campaign")
    def get_campaign_capability_gaps_resource(campaign_id: str) -> str:
        from backend.agent_runtime import list_artifacts
        arts = list_artifacts(campaign_id, limit=50)
        plans = [a for a in arts if a.get("kind") == "capability_plan"]
        gaps = [a for a in arts if a.get("kind") == "capability_gap"]
        return _compact_json({
            "campaign_id": campaign_id,
            "capability_plan": (plans[-1].get("payload") if plans else {}),
            "capability_gaps": [g.get("payload") for g in gaps],
        })

    @mcp.resource("resource://tools/catalog", description="Allowlisted external Kali tool capabilities per domain")
    def get_tool_catalog_resource() -> str:
        from backend.tool_catalog import list_capabilities
        return _compact_json({"capabilities": list_capabilities()})

    def _domain_surface(platform: str) -> str:
        from backend.domain_intake import surface_for_platform
        proj = _resolve_project(None, allow_all=True) or "all"
        return _compact_json(surface_for_platform(platform, proj))

    @mcp.resource("resource://surface/network", description="Network domain attack surface, coverage and recent evidence")
    def get_surface_network_resource() -> str:
        return _domain_surface("network")

    @mcp.resource("resource://surface/ad", description="Active Directory graph, attack paths and coverage")
    def get_surface_ad_resource() -> str:
        return _domain_surface("ad")

    @mcp.resource("resource://surface/mobile", description="Mobile applications, components and coverage")
    def get_surface_mobile_resource() -> str:
        return _domain_surface("mobile")

    @mcp.resource("resource://surface/firmware", description="Firmware images, components, secrets and coverage")
    def get_surface_firmware_resource() -> str:
        return _domain_surface("firmware")

    @mcp.resource("resource://surface/ot", description="OT/ICS devices, flows, Purdue levels and coverage")
    def get_surface_ot_resource() -> str:
        return _domain_surface("ot")
