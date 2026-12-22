"""
Proxsynth Multi-Domain Reporting — SARIF / Markdown / CycloneDX / standard mappings
across web, network, AD, mobile, firmware, and OT findings.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from backend.database import (
    SessionLocal, Finding, EvidenceRecord, HttpLog, DomainCoverageCell,
    ADObject, ADEdge, ADCertificateTemplate, MobileApp, MobileComponent,
    FirmwareImage, FirmwareComponent, FirmwareVulnerability, FirmwareSecret,
    OTDevice, OTFlow, TargetService, TargetAsset,
)
from backend.domain_coverage import domain_coverage_score
from backend.coverage_taxonomy import std_control

_PLATFORM_STANDARDS = {
    "AD": "MITRE ATT&CK",
    "MOBILE": "OWASP MASVS/MSTG",
    "FIRMWARE": "CWE / CycloneDX SBOM",
    "OT": "IEC 62443 / Purdue",
    "NETWORK": "CWE",
    "WEB": "OWASP / CWE",
}


def _project_findings(db, project: str, platform: Optional[str] = None) -> List[Finding]:
    from sqlalchemy import or_
    ev_ids = [r[0] for r in db.query(EvidenceRecord.evidence_id).filter(EvidenceRecord.project == project).all()]
    log_ids = [r[0] for r in db.query(HttpLog.id).filter(HttpLog.project == project).all()]
    conds = []
    if ev_ids:
        conds.append(Finding.evidence_id.in_(ev_ids))
    if log_ids:
        conds.append(Finding.log_id.in_(log_ids))
    if not conds:
        return []
    q = db.query(Finding).filter(or_(*conds))
    if platform:
        q = q.filter(Finding.platform == platform.upper())
    return q.order_by(Finding.id.desc()).all()


def build_domain_report(project: str = "default", campaign_id: Optional[str] = None) -> Dict[str, Any]:
    proj = (project or "default").strip().lower() or "default"
    db = SessionLocal()
    try:
        findings = _project_findings(db, proj)
        by_platform: Dict[str, List[Dict[str, Any]]] = {}
        for f in findings:
            plat = (f.platform or "WEB").upper()
            by_platform.setdefault(plat, []).append({
                "id": f.id,
                "title": f.title,
                "severity": f.severity,
                "category": f.category,
                "verification_status": f.verification_status,
                "oracle_name": f.oracle_name,
                "oracle_verdict": f.oracle_verdict,
                "evidence_id": f.evidence_id,
                "control_ref": f.control_ref or std_control(plat, f.category),
                "mitre_attack_id": f.mitre_attack_id,
                "iec62443_ref": f.iec62443_ref,
            })
        cov = domain_coverage_score(proj)
        out: Dict[str, Any] = {
            "project": proj,
            "campaign_id": campaign_id or "",
            "findings_total": len(findings),
            "by_platform": {
                p: {
                    "count": len(items),
                    "standards": _PLATFORM_STANDARDS.get(p, "CWE"),
                    "findings": items,
                }
                for p, items in by_platform.items()
            },
            "coverage": cov,
        }
        # Platform-specific summaries
        ad_objects = db.query(ADObject).filter(ADObject.project == proj).all()
        ad_edges = db.query(ADEdge).filter(ADEdge.project == proj).all()
        templates = db.query(ADCertificateTemplate).filter(ADCertificateTemplate.project == proj).all()
        if ad_objects or ad_edges:
            out["ad"] = {
                "objects": len(ad_objects),
                "edges": len(ad_edges),
                "templates": [
                    {"name": t.name, "esc_flags": t.esc_flags} for t in templates
                ],
                "attack_paths": [e.to_dict() for e in ad_edges if e.relation in (
                    "GenericAll", "GenericWrite", "WriteDacl", "WriteOwner", "ForceChangePassword",
                    "DCSync", "Owns", "AllExtendedRights", "AddKeyCredentialLink",
                )][:100],
                "mitre_mapping": _PLATFORM_STANDARDS["AD"],
            }
        apps = db.query(MobileApp).filter(MobileApp.project == proj).all()
        if apps:
            out["mobile"] = {
                "apps": [a.to_dict() for a in apps],
                "components": db.query(MobileComponent).filter(MobileComponent.project == proj).count(),
                "masvs_mapping": _PLATFORM_STANDARDS["MOBILE"],
            }
        images = db.query(FirmwareImage).filter(FirmwareImage.project == proj).all()
        if images:
            out["firmware"] = {
                "images": [i.to_dict() for i in images],
                "components": db.query(FirmwareComponent).filter(FirmwareComponent.project == proj).count(),
                "vulnerabilities": [
                    v.to_dict() for v in db.query(FirmwareVulnerability).filter(FirmwareVulnerability.project == proj).limit(500).all()
                ],
                "secrets": db.query(FirmwareSecret).filter(FirmwareSecret.project == proj).count(),
                "cyclonedx": _cyclonedx_for_project(db, proj, images),
            }
        ot_devices = db.query(OTDevice).filter(OTDevice.project == proj).all()
        if ot_devices:
            flows = db.query(OTFlow).filter(OTFlow.project == proj).all()
            out["ot"] = {
                "devices": [d.to_dict() for d in ot_devices],
                "purdue": {
                    (d.purdue_level or "UNKNOWN"): sum(1 for x in ot_devices if (x.purdue_level or "UNKNOWN") == (d.purdue_level or "UNKNOWN"))
                    for d in ot_devices
                },
                "flows": [f.to_dict() for f in flows[:200]],
                "iec62443_mapping": _PLATFORM_STANDARDS["OT"],
            }
        services = db.query(TargetService).join(TargetAsset).filter(TargetAsset.project == proj).all()
        if services:
            out["network"] = {
                "services": [s.to_dict() for s in services[:500]],
                "cwe_mapping": _PLATFORM_STANDARDS["NETWORK"],
            }
        return out
    finally:
        db.close()


def _cyclonedx_for_project(db, project: str, images) -> Dict[str, Any]:
    components = []
    seen = set()
    for img in images:
        try:
            mod = __import__("backend.firmware_pipeline", fromlist=["to_cyclonedx"])
            cx = mod.to_cyclonedx(project, img.id, db=db)
            for c in cx.get("components", []):
                key = (c.get("name"), c.get("version"))
                if key in seen:
                    continue
                seen.add(key)
                components.append(c)
        except Exception:
            for comp in db.query(FirmwareComponent).filter(
                    FirmwareComponent.project == project, FirmwareComponent.image_id == img.id).all():
                key = (comp.name, comp.version)
                if key in seen:
                    continue
                seen.add(key)
                components.append({"type": "library", "name": comp.name, "version": comp.version or "",
                                   "cpe": comp.cpe or ""})
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": components}


def build_sarif_multidomain(project: str = "default") -> Dict[str, Any]:
    """SARIF 2.1.0 export including non-HTTP findings with control references."""
    rep = build_domain_report(project)
    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    for plat, block in rep.get("by_platform", {}).items():
        for f in block.get("findings", []):
            rule_id = f"{plat}_{f.get('category', 'GENERAL')}".replace(" ", "_")
            if rule_id not in rules:
                rules[rule_id] = {
                    "id": rule_id,
                    "name": f"{plat} {f.get('category')}",
                    "shortDescription": {"text": f"{plat} check: {f.get('category')}"},
                    "properties": {
                        "platform": plat,
                        "standards": block.get("standards", ""),
                        "control_ref": f.get("control_ref", ""),
                        "tags": [plat.lower()] + ([f.get("mitre_attack_id")] if f.get("mitre_attack_id") else []),
                    },
                }
            level = "error" if str(f.get("severity", "")).upper() in ("HIGH", "CRITICAL") else (
                "warning" if str(f.get("severity", "")).upper() == "MEDIUM" else "note")
            results.append({
                "ruleId": rule_id,
                "level": level,
                "message": {"text": f"{f.get('title')} [{f.get('verification_status')}] "
                                    f"evidence={f.get('evidence_id') or ''}"},
                "properties": {
                    "finding_id": f.get("id"),
                    "platform": plat,
                    "severity": f.get("severity"),
                    "evidence_id": f.get("evidence_id"),
                    "verification_status": f.get("verification_status"),
                    "control_ref": f.get("control_ref", ""),
                    "mitre_attack_id": f.get("mitre_attack_id", ""),
                    "iec62443_ref": f.get("iec62443_ref", ""),
                },
            })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Proxsynth Multi-Domain", "version": "0.4.0",
                                 "rules": list(rules.values())}},
            "results": results,
        }],
    }


def build_markdown_multidomain(project: str = "default") -> str:
    rep = build_domain_report(project)
    lines = [f"# Proxsynth Multi-Domain Report — {rep.get('project')}", ""]
    lines.append(f"Total findings: **{rep.get('findings_total', 0)}**")
    cov = rep.get("coverage") or {}
    if cov.get("total_cells"):
        lines.append(f"Coverage: **{cov.get('coverage_percentage', 0)}%** "
                     f"({cov.get('tested_cells', 0)}/{cov.get('total_cells', 0)} domain cells)")
    lines.append("")
    for plat, block in rep.get("by_platform", {}).items():
        lines.append(f"## {plat} ({block.get('count', 0)}) — {block.get('standards', '')}")
        for f in block.get("findings", []):
            lines.append(f"- **{f.get('severity')}** {f.get('title')} "
                         f"(`{f.get('category')}`, {f.get('verification_status')}, "
                         f"control: {f.get('control_ref') or '-'}; evidence: `{f.get('evidence_id') or '-'}`)")
        lines.append("")
    if rep.get("ad"):
        lines.append(f"## AD Graph\n- objects: {rep['ad'].get('objects')}, edges: {rep['ad'].get('edges')}, "
                     f"abuse edges: {len(rep['ad'].get('attack_paths', []))}")
        lines.append("")
    if rep.get("firmware"):
        lines.append(f"## Firmware\n- images: {len(rep['firmware'].get('images', []))}, "
                     f"components: {rep['firmware'].get('components')}, CVEs: {len(rep['firmware'].get('vulnerabilities', []))}, "
                     f"secrets: {rep['firmware'].get('secrets')}")
        lines.append("")
    if rep.get("ot"):
        lines.append(f"## OT / Purdue\n- devices: {len(rep['ot'].get('devices', []))}, "
                     f"levels: {rep['ot'].get('purdue')}, flows: {len(rep['ot'].get('flows', []))}")
        lines.append("")
    return "\n".join(lines)
