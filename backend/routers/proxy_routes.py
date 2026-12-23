"""Forward proxy capabilities and visual WebSocket intercept queue routes."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

router = APIRouter(tags=["proxy"])


class WsInterceptToggleRequest(BaseModel):
    enabled: bool = False


class WsInterceptResolveRequest(BaseModel):
    action: str = "forward"
    payload: Optional[str] = None


@router.get("/api/proxy/capabilities")
def get_proxy_capabilities_endpoint():
    from backend import forward_proxy
    return forward_proxy.get_proxy_capabilities()


@router.get("/api/ws-intercept/status")
def get_ws_intercept_status_endpoint():
    from backend import forward_proxy
    return {"status": "success", **forward_proxy.get_ws_intercept_status()}


@router.post("/api/ws-intercept/toggle")
async def toggle_ws_intercept_endpoint(req: WsInterceptToggleRequest):
    from backend import forward_proxy
    enabled = forward_proxy.set_ws_intercept_enabled(bool(req.enabled))
    return {"status": "success", "enabled": enabled,
            "ws_intercept": forward_proxy.get_ws_intercept_status()}


@router.get("/api/ws-intercept/pending")
def list_ws_intercept_pending_endpoint():
    from backend import forward_proxy
    frames = forward_proxy.get_ws_intercept_pending()
    return {"status": "success", "count": len(frames), "frames": frames, "pending": frames,
            "enabled": forward_proxy.is_ws_intercept_enabled(),
            "timeout_seconds": forward_proxy.get_ws_intercept_status().get("timeout_seconds")}


@router.post("/api/ws-intercept/{frame_id}/resolve")
async def resolve_ws_intercept_endpoint(frame_id: str, req: WsInterceptResolveRequest):
    from backend import forward_proxy
    action = (req.action or "forward").strip().lower()
    if action not in ("forward", "drop"):
        raise HTTPException(status_code=400, detail="action must be 'forward' or 'drop'")
    resolved = forward_proxy.resolve_ws_intercept_frame(frame_id, action=action, payload=req.payload)
    if resolved is None:
        raise HTTPException(status_code=404, detail="Pending WebSocket frame not found")
    out = {"status": "success", "resolved": resolved,
           "pending_count": forward_proxy.get_ws_intercept_status().get("pending_count", 0)}
    for k, v in resolved.items():
        out.setdefault(k, v)
    return out
