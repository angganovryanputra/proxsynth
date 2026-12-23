"""Multi-domain reports, artifact uploads and evidence/read routes."""

from __future__ import annotations

import json
import os
from typing import Optional

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["domains"])


@router.post("/api/engagements/upload")
async def upload_engagement_artifact(
    request: Request,
    project: str = Query("default"),
    filename: str = Query("artifact.bin"),
    platform: str = Query("auto"),
    campaign_id: str = Query(""),
):
    """Uploads an APK/IPA/firmware/PCAP artifact into the evidence store and classifies it."""
    body = await request.body()
    if not body:
        raise HTTPException(status_code=400, detail="Empty upload body.")
    from backend.evidence_store import store_blob
    from backend.target_classifier import classify_target
    from backend.database import EngagementInput, SessionLocal
    from backend.scope_policy import check as scope_check

    tclass = classify_target(filename, platform=platform)
    if tclass["platform"] == "firmware":
        scope_res = scope_check(project, filename, "firmware",
                                firmware_hash=__import__("hashlib").sha256(body).hexdigest())
    else:
        # Artifact upload itself is not execution; package/hash scope is enforced when analyzing.
        scope_res = scope_check(project, filename, "package", package=None)
    if not scope_res.get("allowed"):
        raise HTTPException(status_code=403, detail=scope_res.get("reason"))
    try:
        ev = store_blob(
            project=project, kind="FILE_ARTIFACT", content=body, filename=filename,
            campaign_id=campaign_id or "upload", platform=tclass["platform"].upper(),
            target_ref=filename, summary={"uploaded": True, "classification": tclass},
            created_by="upload",
        )
    except ValueError as ex:
        raise HTTPException(status_code=413, detail=str(ex))
    db = SessionLocal()
    try:
        row = EngagementInput(
            project=project.strip().lower() or "default", campaign_id=campaign_id,
            input_type=tclass.get("mode") or tclass["platform"], path_or_uri=filename,
            sha256=ev["sha256"], size_bytes=len(body),
            metadata_json=json.dumps({"classification": tclass, "evidence_id": ev["evidence_id"], "path": ev["path"]}),
            scope_checked=True,
        )
        db.add(row)
        db.commit()
    finally:
        db.close()
    return {
        "status": "success",
        "evidence_id": ev["evidence_id"],
        "sha256": ev["sha256"],
        "size_bytes": len(body),
        "classification": tclass,
        "engage_with": {
            "tool": "proxsynth_autonomous_step",
            "arguments": {"action": "engage", "target": ev["path"], "project": project, "platform": tclass["platform"]},
        },
    }


@router.get("/api/engagements/{campaign_id}/domain-summary")
def get_engagement_domain_summary(campaign_id: str, project: str = Query("default")):
    from backend.domain_report import build_domain_report
    return build_domain_report(project=project, campaign_id=campaign_id)


@router.get("/api/engagements/{campaign_id}/report/sarif")
def get_engagement_sarif(campaign_id: str, project: str = Query("default")):
    from backend.domain_report import build_sarif_multidomain
    return build_sarif_multidomain(project)


@router.get("/api/engagements/{campaign_id}/report/markdown")
def get_engagement_markdown(campaign_id: str, project: str = Query("default")):
    from backend.domain_report import build_markdown_multidomain
    return PlainTextResponse(build_markdown_multidomain(project), media_type="text/markdown")


@router.get("/api/domains/summary")
def get_domains_summary(project: str = Query("default")):
    """Multi-domain summary for the dashboard (latest engagement / project wide)."""
    from backend.domain_report import build_domain_report
    return build_domain_report(project=project)


@router.get("/api/domains/sarif")
def get_domains_sarif(project: str = Query("default")):
    from backend.domain_report import build_sarif_multidomain
    return build_sarif_multidomain(project)


@router.get("/api/evidence/{evidence_id}")
def get_evidence_endpoint(evidence_id: str):
    from backend.evidence_store import get_evidence, verify_evidence
    from backend.database import SessionLocal
    db = SessionLocal()
    try:
        rec = get_evidence(evidence_id, db=db)
        if not rec:
            raise HTTPException(status_code=404, detail="Evidence not found")
        out = rec.to_dict(include_excerpt=True)
        out["verification"] = verify_evidence(evidence_id, db=db)
        return out
    finally:
        db.close()


@router.post("/api/evidence/prune")
def prune_evidence_endpoint(
    project: Optional[str] = None,
    max_age_days: Optional[float] = None,
    max_total_mb: Optional[float] = None,
    dry_run: bool = True,
):
    """Prunes evidence artifacts by age/size (see backend.evidence_retention)."""
    try:
        from backend.evidence_retention import prune_evidence
    except Exception as ex:
        raise HTTPException(status_code=501, detail=f"Evidence retention unavailable: {ex}")
    return prune_evidence(project=project, max_age_days=max_age_days,
                          max_total_mb=max_total_mb, dry_run=dry_run)


@router.get("/api/evidence/screenshot/{filename}")
def get_evidence_screenshot(filename: str):
    from pathlib import Path
    safe = os.path.basename(filename or "")
    if not safe.lower().endswith(".png") or ".." in (filename or ""):
        raise HTTPException(status_code=400, detail="Invalid screenshot filename")
    roots = [Path(os.getcwd()) / "evidence", Path(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))) / "evidence"]
    for root in roots:
        for cand in root.rglob(safe):
            try:
                cand.resolve().relative_to(root.resolve())
                return FileResponse(str(cand), media_type="image/png")
            except Exception:
                continue
    raise HTTPException(status_code=404, detail="Screenshot not found")
