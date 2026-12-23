"""Audit log, portable project bundle and WebSocket frame routes."""

from __future__ import annotations

import json
import re
from typing import Any, Dict, Optional

from fastapi import APIRouter, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel

router = APIRouter(tags=["audit", "bundle", "websockets"])


@router.get("/api/ws-frames")
def get_ws_frames_endpoint(
    project: str = "default",
    url: Optional[str] = None,
    search: Optional[str] = None,
    direction: Optional[str] = None,
    opcode: Optional[str] = None,
    limit: int = 200,
):
    """Retrieves logged WebSocket frames scoped by project with optional filters."""
    from backend.ws_manager import list_ws_frames
    frames = list_ws_frames(
        project=project, url=url, limit=limit,
        search=search, direction=direction, opcode=opcode,
    )
    return {"status": "success", "project": (project or "default").strip().lower(),
            "count": len(frames), "frames": frames}


class WsFrameRecordRequest(BaseModel):
    project: str = "default"
    url: str = ""
    direction: str = "CLIENT_TO_SERVER"
    opcode: str = "TEXT"
    payload: str = ""


@router.post("/api/ws-frames")
async def record_ws_frame_endpoint(req: WsFrameRecordRequest):
    """Persists a MITM-captured WebSocket frame and broadcasts it to the dashboard."""
    from backend.ws_manager import record_ws_frame
    frame = record_ws_frame(
        project=req.project, url=req.url, direction=req.direction,
        opcode=req.opcode, payload=req.payload,
    )
    import backend.app as app_module
    await app_module.ws_manager.broadcast({"type": "WS_FRAME", "frame": frame})
    return {"status": "success", "frame": frame}


@router.get("/api/audit/log")
def get_audit_log_endpoint(project: str = "default", limit: int = 200):
    from backend.audit_log import list_entries, verify_chain
    return {"status": "success", "project": project.strip().lower(),
            "integrity": verify_chain(project), "entries": list_entries(project, limit=limit)}


@router.post("/api/audit/log/verify")
def verify_audit_log_endpoint(project: str = Query("default")):
    from backend.audit_log import verify_chain
    return {"status": "success", "integrity": verify_chain(project)}


@router.get("/api/projects/{name}/bundle/export")
def export_project_bundle_endpoint(name: str, include_http_logs: bool = False, format: str = "json"):
    fmt = (format or "json").strip().lower()
    if fmt in ("zip", "application/zip"):
        from backend.project_bundle import export_bundle_zip
        zip_bytes = export_bundle_zip(name, include_http_logs=include_http_logs)
        try:
            from backend.audit_log import append_entry
            append_entry(name, "OPERATOR", "api", "BUNDLE_EXPORTED", "project", name,
                         {"include_http_logs": include_http_logs, "format": "zip", "bytes": len(zip_bytes)})
        except Exception:
            pass
        safe_name = re.sub(r"[^a-zA-Z0-9._-]+", "_", (name or "default").strip().lower()).strip("._") or "default"
        return Response(content=zip_bytes, media_type="application/zip",
                        headers={"Content-Disposition": f'attachment; filename="proxsynth-bundle-{safe_name}.zip"'})
    if fmt not in ("json", "application/json", ""):
        raise HTTPException(status_code=400, detail="format must be json or zip")
    from backend.project_bundle import export_bundle
    data = export_bundle(name, include_http_logs=include_http_logs)
    try:
        from backend.audit_log import append_entry
        append_entry(name, "OPERATOR", "api", "BUNDLE_EXPORTED", "project", name,
                     {"include_http_logs": include_http_logs, "counts": data.get("counts", {})})
    except Exception:
        pass
    body = json.dumps(data, default=str, indent=2)
    safe_name = re.sub(r"[^a-zA-Z0-9._-]+", "_", (name or "default").strip().lower()).strip("._") or "default"
    return Response(content=body, media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="proxsynth-bundle-{safe_name}.json"'})


class ProjectBundleImportRequest(BaseModel):
    bundle: Dict[str, Any]
    project: Optional[str] = None


@router.post("/api/projects/bundle/import")
async def import_project_bundle_endpoint(req: ProjectBundleImportRequest):
    from backend.project_bundle import import_bundle
    res = import_bundle(req.bundle, project_override=req.project)
    if res.get("status") == "error":
        raise HTTPException(status_code=400, detail=res.get("message"))
    import backend.app as app_module
    await app_module.ws_manager.broadcast({"type": "PROJECT_BUNDLE_IMPORTED", "project": res.get("project")})
    return res


@router.post("/api/projects/bundle/import-zip")
async def import_project_bundle_zip_endpoint(
    file: UploadFile = File(...),
    project: Optional[str] = Form(None),
):
    """Imports a secure .zip bundle (bundle.json + confined/hash-verified evidence)."""
    from backend.project_bundle import import_bundle_zip, _zip_limits
    max_bytes = _zip_limits()["max_compressed"]
    chunks = []
    total = 0
    while True:
        chunk = await file.read(1024 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(status_code=400, detail="Zip bundle exceeds maximum compressed size")
        chunks.append(chunk)
    raw = b"".join(chunks)
    res = import_bundle_zip(raw, project_override=(project or None))
    if res.get("status") == "error":
        raise HTTPException(status_code=400, detail=res.get("message") or "Zip bundle import failed")
    try:
        from backend.audit_log import append_entry
        append_entry(
            res.get("project") or (project or "default").lower(),
            "OPERATOR", "bundle_import_zip", "BUNDLE_IMPORTED", "project", res.get("project"),
            {
                "format": "zip", "findings": res.get("findings_imported", 0),
                "evidence": res.get("evidence_imported", 0),
                "extracted_evidence": res.get("extracted_evidence", 0),
                "hash_mismatch": res.get("hash_mismatch", 0),
                "skipped_evidence": res.get("skipped_evidence", 0),
                "rejected_entries": res.get("rejected_entries", 0),
            },
        )
    except Exception:
        pass
    import backend.app as app_module
    await app_module.ws_manager.broadcast({
        "type": "PROJECT_BUNDLE_IMPORTED",
        "project": res.get("project"),
        "format": "zip",
        "summary": {
            "findings_imported": res.get("findings_imported", 0),
            "evidence_imported": res.get("evidence_imported", 0),
            "extracted_evidence": res.get("extracted_evidence", 0),
        },
    })
    return res
