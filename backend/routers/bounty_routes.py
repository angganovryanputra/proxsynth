"""Bug bounty program scope, duplicate detection, reports, and per-project custom header routes."""

from __future__ import annotations

import math
from typing import Any, Dict, List, Optional, Union

from fastapi import APIRouter, Body, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.database import Finding, get_db
from backend.finding_store import resolve_finding_project

router = APIRouter(tags=["bounty"])


# ==============================================================================
# Per-Project Custom Headers (Bug Bounty / Program Headers)
# ==============================================================================

class ProjectHeaderCreateRequest(BaseModel):
    name: str
    value: str
    host_patterns: Optional[Union[List[str], str]] = None
    match_patterns: Optional[Union[List[str], str]] = None
    is_secret: Optional[bool] = None
    enabled: Optional[bool] = None
    priority: Optional[int] = None


class ProjectHeaderUpdateRequest(BaseModel):
    name: Optional[str] = None
    value: Optional[str] = None
    host_patterns: Optional[Union[List[str], str]] = None
    match_patterns: Optional[Union[List[str], str]] = None
    is_secret: Optional[bool] = None
    enabled: Optional[bool] = None
    priority: Optional[int] = None


def _audit_header_metadata(header: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": header.get("id"),
        "name": header.get("name"),
        "host_patterns": header.get("host_patterns", []),
        "is_secret": bool(header.get("is_secret")),
        "enabled": bool(header.get("enabled")),
        "priority": header.get("priority"),
    }


@router.get("/api/projects/{name}/headers")
def list_project_headers_endpoint(name: str):
    from backend.custom_headers import list_project_headers, normalize_project
    proj = normalize_project(name)
    return {"status": "success", "project": proj, "headers": list_project_headers(proj)}


@router.post("/api/projects/{name}/headers")
async def upsert_project_header_endpoint(name: str, req: ProjectHeaderCreateRequest):
    from backend.custom_headers import upsert_project_header, normalize_project
    proj = normalize_project(name)
    patterns = req.host_patterns if req.host_patterns is not None else req.match_patterns
    try:
        header = upsert_project_header(
            proj,
            req.name,
            req.value,
            match_patterns=patterns,
            is_secret=req.is_secret,
            enabled=req.enabled,
            priority=req.priority,
        )
    except ValueError as ex:
        raise HTTPException(status_code=400, detail=str(ex))
    try:
        from backend.audit_log import append_entry
        append_entry(proj, "OPERATOR", "api", "CUSTOM_HEADER_UPDATED", "project_header",
                     str(header.get("id") or ""), _audit_header_metadata(header))
    except Exception:
        pass
    return {"status": "success", "project": proj, "header": header}


@router.put("/api/projects/{name}/headers/{header_id}")
async def update_project_header_endpoint(name: str, header_id: int, req: ProjectHeaderUpdateRequest):
    from backend.custom_headers import update_project_header
    fields: Dict[str, Any] = {}
    if req.name is not None:
        fields["name"] = req.name
    if req.value is not None:
        fields["value"] = req.value
    if req.host_patterns is not None:
        fields["host_patterns"] = req.host_patterns
    elif req.match_patterns is not None:
        fields["host_patterns"] = req.match_patterns
    if req.is_secret is not None:
        fields["is_secret"] = req.is_secret
    if req.enabled is not None:
        fields["enabled"] = req.enabled
    if req.priority is not None:
        fields["priority"] = req.priority
    try:
        header = update_project_header(name, header_id, **fields)
    except ValueError as ex:
        raise HTTPException(status_code=400, detail=str(ex))
    if header is None:
        raise HTTPException(status_code=404, detail="Header not found for project")
    try:
        from backend.audit_log import append_entry
        append_entry(header["project"], "OPERATOR", "api", "CUSTOM_HEADER_UPDATED", "project_header",
                     str(header.get("id") or ""), _audit_header_metadata(header))
    except Exception:
        pass
    return {"status": "success", "project": header["project"], "header": header}


@router.delete("/api/projects/{name}/headers/{header_id}")
async def delete_project_header_endpoint(name: str, header_id: int):
    from backend.custom_headers import delete_project_header, list_project_headers, normalize_project
    proj = normalize_project(name)
    existing = next((h for h in list_project_headers(proj) if h.get("id") == header_id), None)
    deleted = delete_project_header(proj, header_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Header not found for project")
    try:
        from backend.audit_log import append_entry
        meta = _audit_header_metadata(existing or {"id": header_id})
        append_entry(proj, "OPERATOR", "api", "CUSTOM_HEADER_DELETED", "project_header",
                     str(header_id), meta)
    except Exception:
        pass
    return {"status": "deleted", "id": header_id, "project": proj}


# ==============================================================================
# Bug Bounty Program Scope Importer, Duplicate Detection & Program Reports
# ==============================================================================

def _bounty_project_name(name: Optional[str]) -> str:
    p = (name or "default").strip().lower()
    if not p or p in ("all", "*", "any", "global"):
        return "default"
    return p


def _parse_bounty_threshold(raw: Any, default: float = 0.62) -> float:
    if raw is None:
        return default
    if isinstance(raw, bool):
        raise HTTPException(status_code=400, detail="Invalid threshold")
    if isinstance(raw, (int, float)):
        val = float(raw)
    elif isinstance(raw, str):
        s = raw.strip().lower()
        if not s or s in ("true", "false", "yes", "no"):
            raise HTTPException(status_code=400, detail="Invalid threshold")
        try:
            val = float(s)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid threshold") from None
    else:
        raise HTTPException(status_code=400, detail="Invalid threshold")
    if not math.isfinite(val) or val <= 0 or val > 1:
        raise HTTPException(status_code=400, detail="threshold must be finite and 0 < threshold <= 1")
    return val


class BountyProgramImportRequest(BaseModel):
    data: Any = None
    platform: str = "auto"
    program_name: str = ""
    program_url: str = ""
    filename: str = ""
    merge: bool = False
    strict_mode: bool = True


@router.get("/api/projects/{name}/program")
def get_bounty_program_endpoint(name: str):
    from backend.bounty_program import get_program
    proj = _bounty_project_name(name)
    return {"status": "success", "project": proj, "program": get_program(proj)}


@router.post("/api/projects/{name}/program/import")
def import_bounty_program_endpoint(name: str, req: BountyProgramImportRequest):
    from backend.bounty_program import import_program_scope
    proj = _bounty_project_name(name)
    try:
        result = import_program_scope(
            proj,
            req.data,
            platform=req.platform or "auto",
            program_name=req.program_name or "",
            program_url=req.program_url or "",
            filename=req.filename or "",
            merge=bool(req.merge),
            strict_mode=bool(req.strict_mode),
        )
    except ValueError as ex:
        raise HTTPException(status_code=400, detail=str(ex))
    return result


@router.get("/api/projects/{name}/program/report")
def get_bounty_program_report_endpoint(
    name: str,
    finding_ids: Optional[str] = None,
    format: str = "markdown",
):
    from backend.bounty_program import build_program_report
    proj = _bounty_project_name(name)
    ids: Optional[List[int]] = None
    if finding_ids is not None and str(finding_ids).strip():
        ids = []
        for token in str(finding_ids).split(","):
            tok = token.strip()
            if not tok:
                continue
            try:
                ids.append(int(tok))
            except ValueError:
                raise HTTPException(status_code=400, detail=f"Invalid finding_id: {tok}")
    result = build_program_report(proj, finding_ids=ids, fmt=format)
    fmt_norm = (format or "markdown").strip().lower()
    if fmt_norm in ("markdown", "text"):
        media = "text/markdown" if fmt_norm == "markdown" else "text/plain"
        return PlainTextResponse(result["markdown"], media_type=media)
    return result


@router.get("/api/findings/{finding_id}/duplicates")
def get_finding_duplicates_endpoint(
    finding_id: int,
    project: Optional[str] = None,
    threshold: str = Query(default="0.62"),
    db: Session = Depends(get_db),
):
    from backend.bounty_program import find_duplicate_findings, _finding_belongs_to_project
    threshold_val = _parse_bounty_threshold(threshold)
    finding = db.query(Finding).filter(Finding.id == finding_id).first()
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    proj = _bounty_project_name(project) if project else _bounty_project_name(resolve_finding_project(db, finding))
    if project and not _finding_belongs_to_project(db, finding, proj):
        raise HTTPException(status_code=404, detail="Finding not found for project")
    duplicates = find_duplicate_findings(proj, finding_id, threshold=threshold_val)
    return {
        "status": "success",
        "project": proj,
        "finding_id": finding_id,
        "threshold": threshold_val,
        "duplicates": duplicates,
    }


@router.post("/api/projects/{name}/program/duplicates")
def analyze_bounty_program_duplicates_endpoint(
    name: str,
    threshold: Optional[str] = Query(default=None),
    body: Optional[Dict[str, Any]] = Body(default=None),
):
    from backend.bounty_program import analyze_project_duplicates
    proj = _bounty_project_name(name)
    raw_threshold: Any = threshold
    if raw_threshold is None and isinstance(body, dict):
        raw_threshold = body.get("threshold")
    effective = _parse_bounty_threshold(raw_threshold)
    return analyze_project_duplicates(proj, threshold=effective)
