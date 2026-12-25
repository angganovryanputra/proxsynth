"""
Proxsynth Finding Store — creates non-HTTP findings bound to hash-verified evidence.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from backend.database import SessionLocal, Finding, EvidenceRecord, HttpLog


def resolve_finding_project(db, finding: Finding) -> str:
    """Resolve the owning project for a Finding (direct column, HttpLog, or EvidenceRecord)."""
    if getattr(finding, "project", ""):
        return finding.project
    if finding.log_id:
        log = db.query(HttpLog).filter(HttpLog.id == finding.log_id).first()
        if log:
            return log.project
    if finding.evidence_id:
        ev = db.query(EvidenceRecord).filter(EvidenceRecord.evidence_id == finding.evidence_id).first()
        if ev:
            return ev.project
    return "default"


def record_finding(
    project: str = "default",
    title: str = "",
    severity: str = "MEDIUM",
    category: str = "",
    platform: str = "NETWORK",
    evidence_id: str = "",
    *,
    log_id: Optional[int] = None,
    evidence_text: str = "",
    description: str = "",
    remediation: str = "",
    control_ref: str = "",
    mitre_attack_id: str = "",
    iec62443_ref: str = "",
    verification_status: str = "UNVERIFIED",
    oracle_name: str = "NONE",
    db=None,
) -> Dict[str, Any]:
    """Persists a Finding. Non-HTTP findings require an existing EvidenceRecord."""
    proj = (project or "default").strip().lower() or "default"
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        if evidence_id:
            ev = db.query(EvidenceRecord).filter(EvidenceRecord.evidence_id == evidence_id).first()
            if not ev:
                return {"status": "rejected", "error_code": "EVIDENCE_NOT_FOUND", "evidence_id": evidence_id}
            ev_proj = (ev.project or "default").strip().lower()
            if proj not in ("all", "*", "any", "global") and ev_proj not in ("all", "*", "any", "global") and ev_proj != proj:
                return {"status": "rejected", "error_code": "EVIDENCE_PROJECT_MISMATCH",
                        "evidence_id": evidence_id, "evidence_project": ev_proj, "project": proj}
        elif not log_id and (platform or "WEB").upper() != "WEB":
            return {"status": "rejected", "error_code": "ANTI_HALLUCINATION_GATE_REJECTED",
                    "message": "Non-HTTP findings require a verified evidence_id."}
        f = Finding(
            project=proj,
            log_id=log_id,
            evidence_id=evidence_id or None,
            platform=(platform or "WEB").upper(),
            title=(title or "Untitled finding")[:255],
            severity=(severity or "MEDIUM").upper()[:32],
            category=(category or "GENERAL")[:255],
            evidence=(evidence_text or "")[:8000],
            description=description or "",
            remediation=remediation or "",
            control_ref=control_ref or "",
            mitre_attack_id=mitre_attack_id or "",
            iec62443_ref=iec62443_ref or "",
            verification_status=verification_status,
            oracle_name=oracle_name,
        )
        db.add(f)
        db.commit()
        db.refresh(f)
        return {"status": "created", "finding": f.to_dict()}
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()
