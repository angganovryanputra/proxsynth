"""Human-in-the-Loop (HITL) approval queue and Tier-2 custom tool install routes."""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel

router = APIRouter(tags=["hitl"])


class HitlCreateRequest(BaseModel):
    project: str = "default"
    action_type: str
    target: str = ""
    details: Optional[Dict[str, Any]] = None
    campaign_id: str = ""
    risk_level: str = "HIGH"
    requested_by: str = "agent"


class HitlDecideRequest(BaseModel):
    decision: str
    reason: str = ""
    actor: str = "operator"


class CustomToolInstallRequest(BaseModel):
    project: str = "default"
    package_name: Optional[str] = None
    package: Optional[str] = None
    source: str = "apt"
    reason: str = ""
    approval_id: Optional[str] = None


@router.get("/api/hitl/approvals")
def list_hitl_approvals(project: Optional[str] = None, status: Optional[str] = None, limit: int = 100):
    from backend.hitl import list_approvals
    return {"status": "success", "approvals": list_approvals(project=project, status=status, limit=limit)}


@router.post("/api/hitl/approvals")
async def create_hitl_approval(req: HitlCreateRequest):
    from backend.hitl import request_approval
    rec = request_approval(req.project, req.action_type, req.target, req.details or {},
                           campaign_id=req.campaign_id, risk_level=req.risk_level,
                           requested_by=req.requested_by)
    import backend.app as app_module
    await app_module.ws_manager.broadcast({"type": "HITL_APPROVAL_REQUIRED", "approval": rec})
    return {"status": "success", "approval": rec}


@router.post("/api/hitl/approvals/{request_id}/decide")
async def decide_hitl_approval(request_id: str, req: HitlDecideRequest):
    from backend.hitl import decide_approval
    res = decide_approval(request_id, req.decision, actor=req.actor, reason=req.reason)
    if res.get("status") == "success":
        import backend.app as app_module
        await app_module.ws_manager.broadcast({"type": "HITL_APPROVAL_DECIDED", "approval": res.get("approval")})
        return res
    raise HTTPException(status_code=400, detail=res.get("message", "decision failed"))


@router.post("/api/tools/custom-install")
async def custom_tool_install_endpoint(req: CustomToolInstallRequest):
    """Tier-2 HITL-gated custom package installation inside the Kali worker.

    Returns 400 on invalid package/source, 202 when awaiting operator approval
    (PENDING_HITL), and 200 for installed/executed results.
    """
    from backend.tool_provisioner import request_or_execute_custom_install
    pkg = req.package_name if req.package_name is not None else (req.package or "")
    res = request_or_execute_custom_install(
        project=req.project,
        package_name=pkg,
        source=req.source,
        reason=req.reason,
        approval_id=req.approval_id,
    )
    if res.get("status") == "error":
        raise HTTPException(status_code=400, detail=res.get("message") or res.get("error") or "invalid install request")
    if res.get("status") == "PENDING_HITL":
        return JSONResponse(status_code=202, content=res)
    return res
