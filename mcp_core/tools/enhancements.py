"""
Proxsynth MCP - Enhancement Tools (Feature Graph, Chain Rule Engine, Workflow Inference)
Exposes:
- get_feature_graph
- synthesize_chains
- run_workflow_audit
"""

import json
from typing import Optional

from mcp_core.server import proxsynth_tool
from mcp_core.gateway import _resolve_project


@proxsynth_tool(name="get_feature_graph")
async def get_feature_graph_tool(
    project: Optional[str] = None,
    host: Optional[str] = None,
    rebuild: bool = False,
    feature_key: Optional[str] = None,
    workflow_id: Optional[str] = None,
    focus: Optional[str] = None,
    budget_tokens: int = 1500
) -> str:
    """
    [CATEGORY: reconnaissance]
    Returns the normalized application feature graph (FeatureNode/FeatureEdge):
    routes collapsed to placeholders, feature kinds (AUTH/ADMIN/WORKFLOW/API/RESOURCE),
    and typed relationships (REQUIRES_AUTH, FOLLOWS, CREATES, PARENT_OF, TRIGGERS).
    Pass feature_key to inspect a single feature's incoming/outgoing neighbors.
    Pass workflow_id or focus="business_logic"|"workflow" to return compact
    business-logic workflow context (ranked candidates, next actions, graph neighborhood)
    bounded by budget_tokens; feature_key narrows workflow selection to matching features
    and host filters workflows to one host (workflow_id takes precedence).
    """
    target_project = _resolve_project(project, allow_all=True)
    if workflow_id or (focus or "").strip().lower() in ("business_logic", "business-logic", "workflow"):
        from backend.business_logic_context import build_business_logic_context
        result = build_business_logic_context(
            target_project,
            workflow_id=workflow_id,
            feature_key=feature_key,
            budget_tokens=budget_tokens,
            host=host,
        )
        return json.dumps(result, separators=(",", ":"), default=str)
    from backend.feature_graph_builder import build_feature_graph, get_feature_graph, feature_neighbors
    if feature_key:
        result = feature_neighbors(project=target_project, feature_key=feature_key)
    elif rebuild:
        result = build_feature_graph(project=target_project)
    else:
        result = get_feature_graph(project=target_project, host=host)
    return json.dumps(result, separators=(",", ":"))


@proxsynth_tool(name="synthesize_chains")
async def synthesize_chains_tool(
    project: Optional[str] = None,
    min_confidence: float = 0.5,
    include_hardcoded: bool = True
) -> str:
    """
    [CATEGORY: exploit_chaining]
    Forward-chaining capability rule engine over verified findings. Extracts capabilities
    (SSRF, BOLA_IDOR, BFLA, XSS, ...), applies ordered ChainRule records (requires->produces),
    and returns multi-hop exploit chains leading to crown-jewel impact.
    """
    target_project = _resolve_project(project, allow_all=True)
    if include_hardcoded:
        from backend.exploit_chainer import synthesize_exploit_chains
        result = synthesize_exploit_chains(project=target_project, min_confidence=min_confidence)
    else:
        from backend.chain_engine import synthesize_chains_from_rules
        result = synthesize_chains_from_rules(project=target_project, min_confidence=min_confidence)
    return json.dumps(result, separators=(",", ":"))


@proxsynth_tool(name="run_workflow_audit")
async def run_workflow_audit_tool(
    project: Optional[str] = None,
    target: Optional[str] = None,
    execute_logic_workers: bool = False,
    concurrency: int = 2
) -> str:
    """
    [CATEGORY: business_logic]
    Infers multi-step business workflows/state machines from observed HTTP traffic and
    endpoints, returns logic-flaw test candidates, and optionally runs the specialized
    BusinessLogicWorker swarm to execute numeric/workflow audits.
    """
    target_project = _resolve_project(project, allow_all=False)
    from backend.workflow_inferer import infer_workflow_state_machine
    result = infer_workflow_state_machine(project=target_project)
    if execute_logic_workers:
        from backend.worker_swarm import run_specialized_swarm
        targets = [target] if target else [target_project]
        swarm = await run_specialized_swarm(
            worker_type="business_logic",
            targets=targets,
            project=target_project,
            concurrency=concurrency
        )
        result["worker_swarm"] = swarm
    return json.dumps(result, separators=(",", ":"))
