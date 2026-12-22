"""
Proxsynth Domain Intake — platform-aware recon/audit/surface helpers used by MCP super-tools.
"""

from __future__ import annotations

import importlib
import os
from typing import Any, Dict, List, Optional

from backend.target_classifier import classify_target
from backend.tool_catalog import capability_plan, capabilities_for_platform

_DOMAIN_MODULES = {
    "network": "backend.domain_network",
    "ad": "backend.ad_graph",
    "mobile": "backend.mobile_static",
    "firmware": "backend.firmware_pipeline",
    "ot": "backend.domain_ot",
}


def resolve_platform(target: str, platform: Optional[str] = None) -> Dict[str, Any]:
    return classify_target(target or "", platform=platform)


def _module_for(platform: str):
    return importlib.import_module(_DOMAIN_MODULES[platform])


def recon_for_platform(platform: str, target: str, project: str) -> Dict[str, Any]:
    p = (platform or "").strip().lower()
    tclass = classify_target(target, p)
    if p in ("auto", "web"):
        p = tclass.get("platform", "web")
    out: Dict[str, Any] = {
        "status": "success",
        "facet": "recon",
        "platform": p,
        "target": target,
        "classification": tclass,
        "capability_plan": capability_plan(p) if p != "web" else {},
        "capabilities": capabilities_for_platform(p) if p != "web" else [],
    }
    if p not in _DOMAIN_MODULES:
        return out
    try:
        mod = _module_for(p)
        specs = mod.build_plan(project, "recon", target)
        out["planned_tasks"] = [
            {"role": s.get("role"), "objective": s.get("objective"), "dedupe_key": s.get("dedupe_key")}
            for s in (specs or [])
        ]
        out["planned_count"] = len(specs or [])
        out["exposed_assets"] = surface_for_platform(p, project)
        out["next_action"] = {
            "tool": "proxsynth_autonomous_step",
            "arguments": {"action": "engage", "target": target, "project": project, "platform": p},
            "reason": f"Run the {p} domain pack engagement to execute the planned roles.",
        }
    except Exception as ex:
        out["plan_error"] = str(ex)
    return out


async def run_domain_audit(
    platform: str,
    target: str,
    project: str,
    category: Optional[str] = None,
) -> Dict[str, Any]:
    p = (platform or "").strip().lower()
    if p in ("auto", "web"):
        p = classify_target(target, p).get("platform", "web")
    if p not in _DOMAIN_MODULES:
        return {"status": "error", "message": f"Unknown domain platform '{platform}'"}
    out: Dict[str, Any] = {"status": "success", "facet": "audit", "platform": p, "target": target, "results": []}
    try:
        mod = _module_for(p)
        specs = mod.build_plan(project, "audit", target) or []
    except Exception as ex:
        return {"status": "error", "platform": p, "message": f"build_plan failed: {ex}"}
    cat_u = (category or "").upper().strip() if category else ""
    for s in specs:
        role = s.get("role", "")
        inputs = dict(s.get("inputs") or {})
        if cat_u:
            tasks_cats = [str(c).upper() for c in (inputs.get("categories") or [])]
            if tasks_cats and cat_u not in tasks_cats and cat_u not in role.upper():
                continue
        try:
            res = await mod.execute_role(role=role, inputs=inputs, project=project, campaign_id="audit")
        except Exception as ex:
            res = {"status": "FAILED", "role": role, "error": str(ex)}
        out["results"].append({"role": role, "status": res.get("status"), "summary": {
            k: v for k, v in res.items() if k in ("findings", "cells_updated", "count", "evidence_id", "status", "reason", "error")
        }})
    out["tasks_run"] = len(out["results"])
    out["exposed_assets"] = surface_for_platform(p, project)
    return out


def surface_for_platform(platform: str, project: str) -> Dict[str, Any]:
    p = (platform or "").strip().lower()
    out: Dict[str, Any] = {"platform": p, "project": project}
    try:
        from backend.domain_coverage import domain_coverage_score
        out["coverage"] = domain_coverage_score(project, domain=p.upper())
    except Exception as ex:
        out["coverage_error"] = str(ex)
    try:
        from backend.database import SessionLocal, EvidenceRecord
        db = SessionLocal()
        try:
            ev = db.query(EvidenceRecord).filter(
                EvidenceRecord.project == project,
                EvidenceRecord.platform == p.upper(),
            ).order_by(EvidenceRecord.id.desc()).limit(20).all()
            out["recent_evidence"] = [
                {"evidence_id": e.evidence_id, "kind": e.kind, "target_ref": e.target_ref,
                 "sha256": e.sha256, "tool": e.tool}
                for e in ev
            ]
        finally:
            db.close()
    except Exception as ex:
        out["evidence_error"] = str(ex)
    # Platform-specific summary blocks
    try:
        from backend.database import SessionLocal
        db = SessionLocal()
        try:
            if p == "ad":
                from backend.database import ADObject, ADEdge, ADCertificateTemplate
                out["ad"] = {
                    "objects": db.query(ADObject).filter(ADObject.project == project).count(),
                    "edges": db.query(ADEdge).filter(ADEdge.project == project).count(),
                    "templates": db.query(ADCertificateTemplate).filter(ADCertificateTemplate.project == project).count(),
                }
                try:
                    adg = importlib.import_module("backend.ad_graph")
                    out["ad"]["shortest_path_to_da"] = adg.shortest_path_to_da(project, db=db)
                except Exception:
                    pass
            elif p == "mobile":
                from backend.database import MobileApp, MobileComponent
                apps = db.query(MobileApp).filter(MobileApp.project == project).all()
                out["mobile"] = {
                    "apps": [a.to_dict() for a in apps],
                    "components": db.query(MobileComponent).filter(MobileComponent.project == project).count(),
                }
            elif p == "firmware":
                from backend.database import FirmwareImage, FirmwareComponent, FirmwareSecret, FirmwareVulnerability
                out["firmware"] = {
                    "images": [i.to_dict() for i in db.query(FirmwareImage).filter(FirmwareImage.project == project).limit(10).all()],
                    "components": db.query(FirmwareComponent).filter(FirmwareComponent.project == project).count(),
                    "secrets": db.query(FirmwareSecret).filter(FirmwareSecret.project == project).count(),
                    "vulnerabilities": db.query(FirmwareVulnerability).filter(FirmwareVulnerability.project == project).count(),
                }
            elif p == "ot":
                from backend.database import OTDevice, OTFlow, OTEndpoint
                out["ot"] = {
                    "devices": [d.to_dict() for d in db.query(OTDevice).filter(OTDevice.project == project).limit(30).all()],
                    "endpoints": db.query(OTEndpoint).filter(OTEndpoint.project == project).count(),
                    "flows": [f.to_dict() for f in db.query(OTFlow).filter(OTFlow.project == project).limit(30).all()],
                }
            elif p == "network":
                from backend.database import TargetAsset, TargetService
                out["network"] = {
                    "assets": db.query(TargetAsset).filter(TargetAsset.project == project).count(),
                    "services": db.query(TargetService).count(),
                }
        finally:
            db.close()
    except Exception as ex:
        out["detail_error"] = str(ex)
    return out
