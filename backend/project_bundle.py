"""
Proxsynth Project Bundle Export/Import — portable JSON bundle for handoff/archival.

Contains project settings, EngagementScope, findings, evidence metadata/hashes,
and optionally HTTP logs. Evidence artifact blobs stay in evidence/; hashes and paths
are preserved so the recipient can verify provenance.
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Dict, Optional

from backend.database import (
    SessionLocal, Project, EngagementScope, Finding, EvidenceRecord, HttpLog,
    DomainCoverageCell, TargetAsset, TargetService, TargetEndpoint,
    EngagementInput, HitlApproval, EngagementAuditLog,
)
from backend.evidence_store import is_safe_evidence_path


def _row_dicts(db, model, project: str):
    rows = db.query(model).filter(model.project == project).all()
    out = []
    for r in rows:
        if hasattr(r, "to_dict"):
            out.append(r.to_dict())
        else:
            out.append({c.name: getattr(r, c.name) for c in r.__table__.columns})
    return out


def export_bundle(project: str, include_http_logs: bool = False, db=None) -> Dict[str, Any]:
    proj = (project or "default").strip().lower() or "default"
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        p = db.query(Project).filter(Project.name == proj).first()
        scope = db.query(EngagementScope).filter(EngagementScope.project == proj).first()
        ev_rows = db.query(EvidenceRecord).filter(EvidenceRecord.project == proj).all()
        ev_ids = [e.evidence_id for e in ev_rows]
        findings = []
        if ev_ids:
            findings.extend(db.query(Finding).filter(Finding.evidence_id.in_(ev_ids)).all())
        log_rows = db.query(HttpLog).filter(HttpLog.project == proj).all()
        log_ids = [l.id for l in log_rows]
        if log_ids:
            findings.extend(db.query(Finding).filter(Finding.log_id.in_(log_ids)).all())
        # dedupe findings (including manual/operator findings stored with explicit project)
        seen = set()
        f_out = []
        for f in findings:
            if f.id in seen:
                continue
            seen.add(f.id)
            f_out.append(f.to_dict())
        for f in db.query(Finding).filter(Finding.project == proj).all():
            if f.id in seen:
                continue
            seen.add(f.id)
            f_out.append(f.to_dict())
        bundle: Dict[str, Any] = {
            "format": "proxsynth-project-bundle",
            "version": 1,
            "exported_at": datetime.now().isoformat(),
            "project": p.to_dict() if p else {"name": proj, "description": ""},
            "engagement_scope": scope.to_dict() if scope else None,
            "findings": f_out,
            "evidence": [e.to_dict(include_excerpt=False) for e in ev_rows],
            "domain_coverage": _row_dicts(db, DomainCoverageCell, proj),
            "engagement_inputs": _row_dicts(db, EngagementInput, proj),
            "hitl_approvals": _row_dicts(db, HitlApproval, proj),
            "audit_log": _row_dicts(db, EngagementAuditLog, proj),
            "http_logs": ([l.to_dict() for l in log_rows] if include_http_logs else []),
            "counts": {
                "findings": len(f_out), "evidence": len(ev_rows),
                "http_logs": len(log_rows) if include_http_logs else 0,
            },
        }
        return bundle
    finally:
        if close_db:
            db.close()


def import_bundle(bundle: Any, project_override: Optional[str] = None, db=None) -> Dict[str, Any]:
    if isinstance(bundle, str):
        bundle = json.loads(bundle)
    if not isinstance(bundle, dict) or bundle.get("format") != "proxsynth-project-bundle":
        return {"status": "error", "message": "Invalid Proxsynth project bundle format"}
    pdata = dict(bundle.get("project") or {})
    proj = (project_override or pdata.get("name") or "default").strip().lower()
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        p = db.query(Project).filter(Project.name == proj).first()
        if not p:
            p = Project(name=proj, description=pdata.get("description", ""))
            db.add(p)
        p.description = pdata.get("description", p.description or "")
        # Fail-closed defaults: import as strict unless the bundle explicitly says otherwise.
        strict_mode = bool(pdata.get("strict_mode", True))
        lab_permissive = bool(pdata.get("lab_permissive", False))
        p.strict_mode = strict_mode
        p.lab_permissive = lab_permissive
        p.scope_enabled = bool(pdata.get("scope_enabled", strict_mode))
        if "allowed_hosts" in pdata:
            p.allowed_hosts = json.dumps(pdata.get("allowed_hosts") or [])
        else:
            p.allowed_hosts = json.dumps([] if strict_mode else ["*"])
        p.blocked_patterns = json.dumps(pdata.get("blocked_patterns") or [])
        db.flush()
        sc = bundle.get("engagement_scope")
        if isinstance(sc, dict):
            sc_row = db.query(EngagementScope).filter(EngagementScope.project == proj).first()
            if not sc_row:
                sc_row = EngagementScope(project=proj)
                db.add(sc_row)
            for k in ("allowed_cidrs", "denied_cidrs", "allowed_ports", "allowed_domains",
                      "allowed_sid_prefixes", "allowed_packages", "allowed_package_cert_hashes",
                      "allowed_firmware_hashes", "allowed_ot_endpoints", "ot_register_ranges",
                      "device_serials"):
                if k in sc:
                    val = sc.get(k)
                    if not isinstance(val, list):
                        val = [] if val in (None, "") else [val]
                    setattr(sc_row, k, json.dumps(val))
            if "ot_write_policy" in sc:
                pol = str(sc.get("ot_write_policy") or "read_only").strip().lower()
                sc_row.ot_write_policy = pol if pol in ("read_only", "allowlist") else "read_only"
            if "strict_mode" in sc or "default_policy" in sc:
                strict = bool(sc.get("strict_mode")) if "strict_mode" in sc else str(sc.get("default_policy") or "").lower() in ("deny", "strict", "fail_closed")
                sc_row.strict_mode = strict
                sc_row.default_policy = "deny" if strict else "allow"
            db.flush()
        ev_imported = 0
        ev_ids = set()
        for e in bundle.get("evidence") or []:
            eid = e.get("evidence_id")
            if not eid or db.query(EvidenceRecord).filter(EvidenceRecord.evidence_id == eid).first():
                continue
            raw_path = e.get("path", "") or ""
            safe_rel_path = ""
            path_reject_reason = ""
            if raw_path:
                safe_ok, resolved_or_reason = is_safe_evidence_path(raw_path, project=proj, require_relative=True)
                if safe_ok:
                    # Keep a normalized relative path inside the project's evidence directory.
                    try:
                        from pathlib import Path as _Path
                        from backend.evidence_store import EVIDENCE_ROOT as _EV_ROOT
                        safe_rel_path = str(_Path(resolved_or_reason).relative_to(_EV_ROOT.resolve())).replace("\\", "/")
                    except Exception:
                        safe_rel_path = ""
                        path_reject_reason = "path_normalization_failed"
                else:
                    path_reject_reason = str(resolved_or_reason or "path_rejected")
            summary_obj = e.get("summary")
            if not isinstance(summary_obj, dict):
                summary_obj = {"summary": summary_obj} if summary_obj is not None else {}
            if raw_path and not safe_rel_path:
                summary_obj = dict(summary_obj)
                summary_obj["_import_external_metadata"] = True
                summary_obj["_import_path_rejected"] = path_reject_reason
            db.add(EvidenceRecord(
                evidence_id=eid, project=proj, campaign_id=e.get("campaign_id", ""),
                kind=e.get("kind", "TOOL_OUTPUT"), platform=e.get("platform", "WEB"),
                target_ref=e.get("target_ref", ""), sha256=e.get("sha256", ""),
                path=safe_rel_path, size_bytes=e.get("size_bytes", 0),
                mime=e.get("mime", "text/plain"),
                summary_json=json.dumps(summary_obj, default=str),
                raw_excerpt=e.get("raw_excerpt", ""),
                tool=e.get("tool", ""), tool_version=e.get("tool_version", ""),
                created_by=e.get("created_by", "bundle_import"),
            ))
            ev_ids.add(eid)
            ev_imported += 1
        logs_imported = 0
        log_map = {}
        for l in bundle.get("http_logs") or []:
            old_id = l.get("id")
            existing = None
            row = HttpLog(
                project=proj, agent_id=l.get("agent_id", "primary_agent"),
                source=l.get("source", "HTTP_CLIENT"), method=l.get("method", "GET"),
                url=l.get("url", ""), host=l.get("host", ""), path=l.get("path", "/"),
                request_headers=json.dumps(l.get("request_headers") or {}) if not isinstance(l.get("request_headers"), str) else l.get("request_headers", "{}"),
                request_body=l.get("request_body", "") or "",
                response_headers=json.dumps(l.get("response_headers") or {}) if not isinstance(l.get("response_headers"), str) else l.get("response_headers", "{}"),
                response_body=l.get("response_body", "") or "",
                status_code=l.get("status_code", 0) or 0, duration_ms=l.get("duration_ms", 0) or 0,
                flag_status=l.get("flag_status", "CLEAN") or "CLEAN",
                reasoning=l.get("reasoning", "") or "",
            )
            db.add(row)
            db.flush()
            log_map[old_id] = row.id
            logs_imported += 1
        f_imported = 0
        for f in bundle.get("findings") or []:
            ev_id = f.get("evidence_id") if (f.get("evidence_id") in ev_ids or not f.get("evidence_id")) else f.get("evidence_id")
            log_id = log_map.get(f.get("log_id")) if f.get("log_id") else None
            dup = None
            if ev_id:
                dup = db.query(Finding).filter(Finding.evidence_id == ev_id, Finding.title == f.get("title")).first()
            elif log_id:
                dup = db.query(Finding).filter(Finding.log_id == log_id, Finding.title == f.get("title")).first()
            if dup is None and (ev_id or log_id):
                dup = db.query(Finding).filter(Finding.project == proj, Finding.title == f.get("title")).first()
            elif dup is None:
                dup = db.query(Finding).filter(Finding.project == proj, Finding.title == f.get("title")).first()
            if dup:
                continue
            db.add(Finding(
                log_id=log_id, evidence_id=ev_id or None,
                project=proj,
                platform=f.get("platform", "WEB"), control_ref=f.get("control_ref", ""),
                mitre_attack_id=f.get("mitre_attack_id", ""), iec62443_ref=f.get("iec62443_ref", ""),
                title=f.get("title", "Imported finding"), severity=f.get("severity", "MEDIUM"),
                category=f.get("category", "GENERAL"), evidence=f.get("evidence", ""),
                description=f.get("description", ""), remediation=f.get("remediation", ""),
                verification_status=f.get("verification_status", "UNVERIFIED"),
                oracle_name=f.get("oracle_name", "NONE"), oracle_verdict=f.get("oracle_verdict"),
                oracle_meta=json.dumps(f.get("oracle_meta") or {}) if isinstance(f.get("oracle_meta"), (dict, list)) else (f.get("oracle_meta") or None),
            ))
            f_imported += 1
        db.commit()
        try:
            from backend.audit_log import append_entry
            append_entry(proj, "OPERATOR", "bundle_import", "BUNDLE_IMPORTED",
                         "project", proj, {"findings": f_imported, "evidence": ev_imported, "http_logs": logs_imported}, db=db)
        except Exception:
            pass
        return {"status": "success", "project": proj, "findings_imported": f_imported,
                "evidence_imported": ev_imported, "http_logs_imported": logs_imported}
    except Exception as ex:
        db.rollback()
        return {"status": "error", "message": str(ex)}
    finally:
        if close_db:
            db.close()
