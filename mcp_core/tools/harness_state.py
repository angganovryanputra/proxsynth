"""
PROXSYNTH AI HARNESS: STATE LEDGER TOOL
Allows autonomous AI pentesting agents to inspect the live attack frontier,
endpoint coverage, tested parameters, and verified findings with zero context waste.
"""

import json
from typing import Optional, Dict, Any, Literal
from mcp_core.server import proxsynth_tool
from mcp_core.gateway import _resolve_project
from backend.database import SessionLocal
from backend.harness_state_manager import get_agent_ledger_summary, record_endpoint_test_result
from backend.workflow_tracker import get_workflow_state, get_sniffed_token_for_host


def _emit(res: Any) -> str:
    return json.dumps(res, separators=(",", ":"), ensure_ascii=False)


@proxsynth_tool(name="proxsynth_harness_state")
async def proxsynth_harness_state(
    action: Literal["summary", "record_tested", "workflow_state"] = "summary",
    project: Optional[str] = None,
    endpoint_id: Optional[int] = None,
    status: str = "TESTED",
    parameter: Optional[str] = None,
    notes: str = "",
    host: Optional[str] = None
) -> str:
    """
    [HARNESS: STATE_LEDGER]
    Inspects or updates the live pentesting attack frontier.
    Actions:
    - 'summary': Returns dense ~150-token state ledger (tested/untested endpoints, findings, next priority target)
    - 'record_tested': Marks an endpoint and/or parameter as tested to prevent redundant AI queries and save tokens
    - 'workflow_state': Returns tracked workflow entities, endpoints, and passively sniffed auth tokens
    """
    proj = _resolve_project(project)
    clean_action = (action or "summary").strip().lower()
    db = SessionLocal()
    try:
        if clean_action == "record_tested":
            if not endpoint_id:
                return _emit({"status": "error", "message": "record_tested requires endpoint_id."})
            ok = record_endpoint_test_result(
                endpoint_id=endpoint_id,
                status=status,
                parameter=parameter,
                db=db,
                notes=notes
            )
            db.commit()
            return _emit({
                "status": "success" if ok else "not_found",
                "endpoint_id": endpoint_id,
                "recorded_status": status,
                "parameter": parameter,
                "notes": notes
            })
        elif clean_action == "workflow_state":
            wf_state = get_workflow_state(project=proj, host=host)
            hosts = [host] if host else wf_state.get("hosts", [])
            sniffed_tokens = {}
            for h in hosts:
                tok = get_sniffed_token_for_host(host=h, project=proj)
                if tok:
                    sniffed_tokens[h] = tok
            return _emit({
                "status": "success",
                "project": proj,
                "workflow_state": wf_state,
                "sniffed_tokens": sniffed_tokens
            })
        elif clean_action == "summary":
            summary = get_agent_ledger_summary(project=proj, db=db)
            return _emit(summary)
        else:
            return _emit({"status": "error", "message": f"Unknown action '{action}'. Valid actions: summary, record_tested, workflow_state."})
    except Exception as ex:
        return _emit({"status": "error", "message": f"Harness state error: {str(ex)}"})
    finally:
        db.close()
