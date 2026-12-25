"""
Proxsynth HITL Approval Gate — human-in-the-loop approval queue for high-risk actions.

Default: high-risk actions require explicit operator approval unless
PROXSYNTH_AUTO_APPROVE_HIGH_RISK=true (CI/lab opt-in) or the caller supplies
`fixture=True` (offline deterministic fixture flows).

Approval matching is bound to a deterministic SHA-256 action fingerprint
(project + action_type + target + canonical details JSON) so approving one
action (e.g. OT write to register 100) can never approve a different action
(e.g. OT write to register 999). Approvals also expire after a short TTL
(`PROXSYNTH_HITL_TTL_SECONDS`, default 600s) and sensitive state-changing
actions (ot_write, modbus_write, ad_acl_write, tool_install) are single-use: consuming an
approval marks it CONSUMED so the next call requires fresh operator approval.
"""

from __future__ import annotations

import hashlib
import json
import os
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from backend.database import SessionLocal, HitlApproval

# Actions that change external state and must never reuse an approval.
_SINGLE_USE_ACTIONS = {"ot_write", "modbus_write", "ad_acl_write", "tool_install"}
_DEFAULT_TTL_SECONDS = 600


def _norm_project(project: Optional[str]) -> str:
    p = (project or "default").strip().lower()
    return p if p and p not in ("all", "*", "any", "global") else "default"


def _auto_approve() -> bool:
    return os.getenv("PROXSYNTH_AUTO_APPROVE_HIGH_RISK", "false").strip().lower() in ("1", "true", "yes", "on")


def _utcnow() -> datetime:
    """UTC timestamp stored as naive datetime (SQLite DateTime is naive)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _ttl_seconds() -> int:
    raw = os.getenv("PROXSYNTH_HITL_TTL_SECONDS", str(_DEFAULT_TTL_SECONDS)).strip()
    try:
        val = int(float(raw))
    except Exception:
        val = _DEFAULT_TTL_SECONDS
    return max(1, min(val, 86400))


def _canonical_details(details: Optional[Dict[str, Any]]) -> str:
    return json.dumps(details or {}, sort_keys=True, separators=(",", ":"), default=str)


def _loads_details(raw: Any) -> Dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    try:
        parsed = json.loads(raw or "{}")
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def action_fingerprint(
    project: str,
    action_type: str,
    target: str = "",
    details: Optional[Dict[str, Any]] = None,
) -> str:
    """Deterministic fingerprint binding an approval to the exact action payload."""
    payload = {
        "project": _norm_project(project),
        "action_type": (action_type or "").strip(),
        "target": (target or "").strip(),
        "details": details or {},
    }
    body = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(body.encode("utf-8", errors="replace")).hexdigest()


def _row_fingerprint(row: HitlApproval) -> str:
    stored = getattr(row, "action_fingerprint", "") or ""
    if stored:
        return stored
    # Backward-compatible computation for legacy rows created before fingerprinting.
    return action_fingerprint(
        row.project or "default",
        row.action_type or "",
        row.target or "",
        _loads_details(row.details_json),
    )


def _is_expired(row: HitlApproval, now: datetime) -> bool:
    expires = getattr(row, "expires_at", None)
    if expires is None:
        # Fail-closed for legacy approvals without an expiry window.
        return True
    if isinstance(expires, str):
        try:
            expires = datetime.fromisoformat(expires.replace("Z", ""))
        except Exception:
            return True
    if getattr(expires, "tzinfo", None) is not None:
        expires = expires.astimezone(timezone.utc).replace(tzinfo=None)
    return expires <= now


def request_approval(
    project: str,
    action_type: str,
    target: str = "",
    details: Optional[Dict[str, Any]] = None,
    campaign_id: str = "",
    risk_level: str = "HIGH",
    requested_by: str = "agent",
    db=None,
) -> Dict[str, Any]:
    """Creates (or returns an existing matching PENDING) approval request."""
    proj = _norm_project(project)
    det = dict(details or {})
    fp = action_fingerprint(proj, action_type, target, det)
    now = _utcnow()
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        pending_rows = (
            db.query(HitlApproval)
            .filter(
                HitlApproval.project == proj,
                HitlApproval.action_type == action_type,
                HitlApproval.target == (target or ""),
                HitlApproval.status == "PENDING",
            )
            .order_by(HitlApproval.id.desc())
            .all()
        )
        for existing in pending_rows:
            if _row_fingerprint(existing) != fp:
                continue
            if _is_expired(existing, now):
                existing.status = "EXPIRED"
                db.commit()
                continue
            return existing.to_dict()
        row = HitlApproval(
            request_id=str(uuid.uuid4()),
            project=proj,
            campaign_id=campaign_id or "",
            action_type=action_type,
            target=target or "",
            risk_level=(risk_level or "HIGH").upper(),
            details_json=_canonical_details(det),
            action_fingerprint=fp,
            status="PENDING",
            requested_by=requested_by,
            created_at=now,
            expires_at=now + timedelta(seconds=_ttl_seconds()),
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        return row.to_dict()
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


def decide_approval(
    request_id: str,
    decision: str,
    actor: str = "operator",
    reason: str = "",
    db=None,
) -> Dict[str, Any]:
    """Approves or denies a pending request. Returns the updated record or error dict."""
    dec = (decision or "").strip().upper()
    if dec not in ("APPROVED", "DENIED", "APPROVE", "DENY"):
        return {"status": "error", "message": "decision must be APPROVED or DENIED"}
    status = "APPROVED" if dec.startswith("APPROVE") else "DENIED"
    now = _utcnow()
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        row = db.query(HitlApproval).filter(HitlApproval.request_id == (request_id or "")).first()
        if not row:
            return {"status": "error", "message": "Approval request not found"}
        if row.status != "PENDING":
            return {"status": "error", "message": f"Approval request already {row.status}", "approval": row.to_dict()}
        row.status = status
        row.decided_by = actor or "operator"
        row.reason = reason or ""
        row.decided_at = now
        if not row.action_fingerprint:
            row.action_fingerprint = _row_fingerprint(row)
        if status == "APPROVED":
            row.expires_at = now + timedelta(seconds=_ttl_seconds())
        else:
            # Keep denials valid for the same bounded window.
            row.expires_at = now + timedelta(seconds=_ttl_seconds())
        try:
            from backend.audit_log import append_entry
            append_entry(
                project=row.project,
                actor_type="OPERATOR" if actor != "agent" else "AI_AGENT",
                actor_id=actor or "operator",
                action=f"HITL_{status}",
                resource_type="hitl_approval",
                resource_id=row.request_id,
                details={
                    "action_type": row.action_type,
                    "target": row.target,
                    "action_fingerprint": row.action_fingerprint,
                    "reason": reason or "",
                },
                db=db,
            )
        except Exception:
            pass
        db.commit()
        db.refresh(row)
        return {"status": "success", "approval": row.to_dict()}
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


def list_approvals(project: Optional[str] = None, status: Optional[str] = None, limit: int = 100, db=None) -> List[Dict[str, Any]]:
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        q = db.query(HitlApproval)
        if project and (project or "").strip().lower() not in ("all", "*", "any", "global"):
            q = q.filter(HitlApproval.project == _norm_project(project))
        if status:
            q = q.filter(HitlApproval.status == status.strip().upper())
        rows = q.order_by(HitlApproval.id.desc()).limit(max(1, min(int(limit or 100), 500))).all()
        return [r.to_dict() for r in rows]
    finally:
        if close_db:
            db.close()


def gate(
    project: str,
    action_type: str,
    target: str = "",
    details: Optional[Dict[str, Any]] = None,
    campaign_id: str = "",
    risk_level: str = "HIGH",
    fixture: bool = False,
    db=None,
) -> Dict[str, Any]:
    """Synchronous gate used by workers before executing high-risk actions.

    Returns {"approved": bool, "request_id": str, "status": ..., "reason": ...}.
    """
    det = dict(details or {})
    if fixture:
        return {"approved": True, "status": "APPROVED", "request_id": "", "reason": "FIXTURE_AUTO_APPROVED"}
    if _auto_approve():
        return {"approved": True, "status": "APPROVED", "request_id": "", "reason": "AUTO_APPROVE_ENV"}
    proj = _norm_project(project)
    fp = action_fingerprint(proj, action_type, target, det)
    now = _utcnow()
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        candidates = (
            db.query(HitlApproval)
            .filter(
                HitlApproval.project == proj,
                HitlApproval.action_type == action_type,
                HitlApproval.target == (target or ""),
                HitlApproval.status.in_(["APPROVED", "DENIED"]),
            )
            .order_by(HitlApproval.id.desc())
            .all()
        )
        expired_any = False
        for row in candidates:
            if _row_fingerprint(row) != fp:
                continue
            if _is_expired(row, now):
                # Mark stale approvals expired and require fresh approval.
                row.status = "EXPIRED"
                expired_any = True
                continue
            if row.status == "APPROVED":
                single_use = (action_type or "").strip().lower() in _SINGLE_USE_ACTIONS
                if single_use:
                    # Atomic single-use claim: concurrent gate() callers racing on the
                    # same APPROVED row can only have one winner (UPDATE ... WHERE status).
                    updated = (
                        db.query(HitlApproval)
                        .filter(
                            HitlApproval.id == row.id,
                            HitlApproval.status == "APPROVED",
                        )
                        .update(
                            {HitlApproval.status: "CONSUMED", HitlApproval.consumed_at: now},
                            synchronize_session=False,
                        )
                    )
                    if updated != 1:
                        db.rollback()
                        continue
                    try:
                        from backend.audit_log import append_entry
                        append_entry(
                            project=proj,
                            actor_type="SYSTEM",
                            actor_id="hitl_gate",
                            action="HITL_CONSUMED",
                            resource_type="hitl_approval",
                            resource_id=row.request_id,
                            details={
                                "action_type": action_type,
                                "target": target or "",
                                "action_fingerprint": fp,
                            },
                            db=db,
                        )
                    except Exception:
                        pass
                    db.commit()
                    db.refresh(row)
                    return {
                        "approved": True,
                        "status": "APPROVED",
                        "request_id": row.request_id,
                        "reason": "OPERATOR_APPROVED_SINGLE_USE_CONSUMED",
                        "consumed": True,
                        "single_use": True,
                        "expires_at": row.expires_at.isoformat() if row.expires_at else None,
                    }
                return {
                    "approved": True,
                    "status": "APPROVED",
                    "request_id": row.request_id,
                    "reason": "OPERATOR_APPROVED",
                    "consumed": False,
                    "single_use": False,
                    "expires_at": row.expires_at.isoformat() if row.expires_at else None,
                }
            return {
                "approved": False,
                "status": "DENIED",
                "request_id": row.request_id,
                "reason": row.reason or "OPERATOR_DENIED",
            }
        if expired_any:
            db.commit()
        pend = request_approval(project, action_type, target, det, campaign_id=campaign_id,
                                risk_level=risk_level, db=db)
        return {
            "approved": False,
            "status": "PENDING_APPROVAL",
            "request_id": pend["request_id"],
            "reason": "HITL_APPROVAL_REQUIRED",
            "approval": pend,
        }
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
        raise
    finally:
        if close_db:
            db.close()


# Backwards-friendly alias
require_approval = gate
