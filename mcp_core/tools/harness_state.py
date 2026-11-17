"""
PROXSYNTH AI HARNESS: STATE LEDGER TOOL
Allows autonomous AI pentesting agents to inspect the live attack frontier,
endpoint coverage, tested parameters, and verified findings with zero context waste.
"""

import json
from typing import Optional, Dict, Any
from mcp_core.server import proxsynth_tool
from mcp_core.gateway import _resolve_project
from backend.database import SessionLocal
from backend.harness_state_manager import get_agent_ledger_summary, record_endpoint_test_result


def _emit(res: Any) -> str:
    return json.dumps(res, separators=(",", ":"), ensure_ascii=False)


@proxsynth_tool(name="proxsynth_harness_state")
async def proxsynth_harness_state(
    action: str = "summary",
    project: Optional[str] = None,
    endpoint_id: Optional[int] = None,
    status: str = "TESTED",
    parameter: Optional[str] = None
) -> str:
    """
    [HARNESS: STATE_LEDGER]
    Inspects or updates the live pentesting attack frontier.
    Actions:
    - 'summary': Returns dense ~150-token state ledger (tested/untested endpoints, findings, next priority target)
    - 'record_tested': Marks an endpoint and/or parameter as tested to prevent redundant AI queries and save tokens
    """
    proj = _resolve_project(project)
    clean_action = (action or "summary").strip().lower()
    db = SessionLocal()
    try:
        if clean_action == "record_tested":
            if not endpoint_id:
                return _emit({"status": "error", "message": "record_tested requires endpoint_id."})
            ok = record_endpoint_test_result(endpoint_id=endpoint_id, status=status, parameter=parameter, db=db)
            db.commit()
            return _emit({
                "status": "success" if ok else "not_found",
                "endpoint_id": endpoint_id,
                "recorded_status": status,
                "parameter": parameter
            })
        else:
            summary = get_agent_ledger_summary(project=proj, db=db)
            return _emit(summary)
    except Exception as ex:
        return _emit({"status": "error", "message": f"Harness state error: {str(ex)}"})
    finally:
        db.close()
