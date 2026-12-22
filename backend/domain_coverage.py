"""
Proxsynth Domain Coverage — atomic per-domain/per-target/per-category coverage cells.

Cell lifecycle: UNTESTED -> TESTING (leased) -> TESTED | VULNERABLE | SKIPPED_NO_TOOL | SKIPPED_OUT_OF_SCOPE
"""

from __future__ import annotations

import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from backend.database import SessionLocal, DomainCoverageCell
from backend.coverage_taxonomy import DOMAIN_CATEGORIES, is_valid_category, std_control

_CELL_LOCK = threading.RLock()
CELL_CLAIM_TTL_SECONDS = 300
OPEN_STATUSES = ("UNTESTED", "TESTING", "SKIPPED_NO_TOOL")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _norm_project(project: Optional[str]) -> str:
    p = (project or "default").strip().lower()
    return p if p and p not in ("all", "*", "any", "global") else "default"


def ensure_cells(
    project: str,
    campaign_id: str,
    domain: str,
    target_id: str,
    target_kind: str = "",
    categories: Optional[List[str]] = None,
    db=None,
) -> int:
    """Idempotently seeds coverage cells for a target; returns number created."""
    proj = _norm_project(project)
    dom = (domain or "").upper()
    cats = [c.upper() for c in (categories or DOMAIN_CATEGORIES.get(dom, []))]
    close_db = db is None
    if db is None:
        db = SessionLocal()
    created = 0
    try:
        for cat in cats:
            if not is_valid_category(dom, cat):
                continue
            existing = (
                db.query(DomainCoverageCell)
                .filter(
                    DomainCoverageCell.project == proj,
                    DomainCoverageCell.domain == dom,
                    DomainCoverageCell.target_kind == (target_kind or ""),
                    DomainCoverageCell.target_id == str(target_id),
                    DomainCoverageCell.category == cat,
                )
                .first()
            )
            if existing:
                continue
            db.add(DomainCoverageCell(
                project=proj, campaign_id=campaign_id or "", domain=dom,
                target_id=str(target_id), target_kind=target_kind or "", category=cat,
                std_control=std_control(dom, cat), status="UNTESTED",
            ))
            created += 1
        db.commit()
        return created
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


def claim_domain_cell(
    project: str,
    campaign_id: str,
    domain: str,
    target_id: str,
    category: str,
    target_kind: str = "",
    claimed_by: str = "worker",
    lease_ttl: int = CELL_CLAIM_TTL_SECONDS,
    db=None,
) -> Dict[str, Any]:
    """Atomically leases an open coverage cell to one worker."""
    proj = _norm_project(project)
    dom = (domain or "").upper()
    cat = (category or "").upper().strip()
    if not is_valid_category(dom, cat):
        return {"claimed": False, "reason": f"Invalid category '{category}' for domain '{domain}'"}
    with _CELL_LOCK:
        close_db = db is None
        if db is None:
            db = SessionLocal()
        try:
            row = (
                db.query(DomainCoverageCell)
                .filter(
                    DomainCoverageCell.project == proj,
                    DomainCoverageCell.domain == dom,
                    DomainCoverageCell.target_kind == (target_kind or ""),
                    DomainCoverageCell.target_id == str(target_id),
                    DomainCoverageCell.category == cat,
                )
                .first()
            )
            if not row:
                row = DomainCoverageCell(
                    project=proj, campaign_id=campaign_id or "", domain=dom,
                    target_id=str(target_id), target_kind=target_kind or "", category=cat,
                    std_control=std_control(dom, cat), status="UNTESTED",
                )
                db.add(row)
                db.flush()
            st = (row.status or "UNTESTED").upper()
            if st not in OPEN_STATUSES:
                return {"claimed": False, "reason": f"Cell already concluded as {st}", "cell_status": st, "id": row.id}
            if st == "TESTING" and row.claimed_by and row.claimed_by != claimed_by:
                try:
                    exp = datetime.fromisoformat(row.lease_expires_at) if row.lease_expires_at else None
                except Exception:
                    exp = None
                if exp and exp > datetime.now(timezone.utc):
                    return {"claimed": False, "reason": f"Cell claimed by {row.claimed_by}", "cell_status": st, "id": row.id}
            row.status = "TESTING"
            row.campaign_id = campaign_id or row.campaign_id or ""
            row.claimed_by = claimed_by
            row.claimed_at = _now_iso()
            row.lease_expires_at = datetime.fromtimestamp(time.time() + max(5, lease_ttl), tz=timezone.utc).isoformat()
            row.attempts = int(row.attempts or 0) + 1
            db.commit()
            db.refresh(row)
            return {"claimed": True, "cell_id": row.id, "cell_status": "TESTING", "domain": dom,
                    "category": cat, "target_id": str(target_id), "attempts": row.attempts}
        except Exception:
            db.rollback()
            raise
        finally:
            if close_db:
                db.close()


def update_domain_cell(
    cell_id: Optional[int] = None,
    status: str = "TESTED",
    evidence_id: str = "",
    notes: str = "",
    *,
    project: Optional[str] = None,
    domain: Optional[str] = None,
    target_id: Optional[str] = None,
    category: Optional[str] = None,
    db=None,
) -> Dict[str, Any]:
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        row = None
        if cell_id:
            row = db.query(DomainCoverageCell).filter(DomainCoverageCell.id == int(cell_id)).first()
        if row is None and domain and target_id and category:
            q = db.query(DomainCoverageCell).filter(
                DomainCoverageCell.project == _norm_project(project),
                DomainCoverageCell.domain == (domain or "").upper(),
                DomainCoverageCell.target_id == str(target_id),
                DomainCoverageCell.category == (category or "").upper(),
            )
            row = q.first()
        if row is None:
            return {"updated": False, "reason": "CELL_NOT_FOUND"}
        row.status = (status or "TESTED").upper()
        if evidence_id:
            row.evidence_id = evidence_id
        if notes:
            row.notes = notes[:4000]
        row.claimed_by = ""
        row.lease_expires_at = ""
        db.commit()
        db.refresh(row)
        return {"updated": True, "cell": row.to_dict()}
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


def next_untested_domain_cells(project: str, domain: Optional[str] = None, limit: int = 50, db=None) -> List[Dict[str, Any]]:
    proj = _norm_project(project)
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        q = db.query(DomainCoverageCell).filter(
            DomainCoverageCell.project == proj,
            DomainCoverageCell.status.in_([s.lower() for s in OPEN_STATUSES] + list(OPEN_STATUSES)),
        )
        if domain:
            q = q.filter(DomainCoverageCell.domain == (domain or "").upper())
        rows = q.order_by(DomainCoverageCell.domain.asc(), DomainCoverageCell.id.asc()).limit(max(1, int(limit))).all()
        return [r.to_dict() for r in rows]
    finally:
        if close_db:
            db.close()


def domain_coverage_score(project: str, domain: Optional[str] = None, db=None) -> Dict[str, Any]:
    proj = _norm_project(project)
    all_mode = (project or "").strip().lower() in ("all", "*", "any", "global")
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        q = db.query(DomainCoverageCell)
        if not all_mode:
            q = q.filter(DomainCoverageCell.project == proj)
        if domain:
            q = q.filter(DomainCoverageCell.domain == (domain or "").upper())
        rows = q.all()
        by_domain: Dict[str, Dict[str, Any]] = {}
        for r in rows:
            d = by_domain.setdefault(r.domain, {"total": 0, "tested": 0, "vulnerable": 0,
                                                 "skipped_no_tool": 0, "out_of_scope": 0, "untested": 0})
            d["total"] += 1
            st = (r.status or "UNTESTED").upper()
            if st == "VULNERABLE":
                d["vulnerable"] += 1
                d["tested"] += 1
            elif st == "TESTED":
                d["tested"] += 1
            elif st == "SKIPPED_NO_TOOL":
                d["skipped_no_tool"] += 1
            elif st == "SKIPPED_OUT_OF_SCOPE":
                d["out_of_scope"] += 1
            else:
                d["untested"] += 1
        total = sum(d["total"] for d in by_domain.values())
        tested = sum(d["tested"] for d in by_domain.values())
        return {
            "project": (project or "default").strip().lower() if all_mode else proj,
            "total_cells": total,
            "tested_cells": tested,
            "coverage_percentage": round((tested / total * 100.0), 2) if total else 0.0,
            "by_domain": by_domain,
        }
    finally:
        if close_db:
            db.close()
