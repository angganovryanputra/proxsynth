"""
Proxsynth Immutable Engagement Audit Log — append-only SHA-256 hash chain per project.

Concurrency: append_entry() serializes writers per process with a re-entrant
lock and takes an atomic SQLite write transaction (BEGIN IMMEDIATE) when it owns
the session, so two threads/workers can never read the same prev_hash and fork
the chain. Timestamps are recorded in UTC (stored as naive UTC because the
SQLite DateTime column is timezone-naive).
"""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import text

from backend.database import SessionLocal, EngagementAuditLog

_APPEND_LOCK = threading.RLock()


def _canonical(payload: Dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def _utcnow() -> datetime:
    """UTC timestamp normalized to naive UTC for the SQLite DateTime column."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _compute_hash(prev_hash: str, entry: Dict[str, Any]) -> str:
    body = _canonical({
        "prev_hash": prev_hash,
        "project": entry.get("project", ""),
        "actor_type": entry.get("actor_type", ""),
        "actor_id": entry.get("actor_id", ""),
        "action": entry.get("action", ""),
        "resource_type": entry.get("resource_type", ""),
        "resource_id": entry.get("resource_id", ""),
        "details": entry.get("details", {}),
        "ts": entry.get("created_at", ""),
    })
    return hashlib.sha256(body.encode("utf-8", errors="replace")).hexdigest()


def append_entry(
    project: str,
    actor_type: str,
    actor_id: str,
    action: str,
    resource_type: str = "",
    resource_id: str = "",
    details: Optional[Dict[str, Any]] = None,
    db=None,
) -> Dict[str, Any]:
    proj = (project or "default").strip().lower() or "default"
    with _APPEND_LOCK:
        close_db = db is None
        if db is None:
            db = SessionLocal()
        begin_immediate = False
        try:
            if close_db:
                # Atomic write transaction: acquire SQLite RESERVED lock before reading prev_hash.
                try:
                    db.execute(text("BEGIN IMMEDIATE"))
                    begin_immediate = True
                except Exception:
                    try:
                        db.rollback()
                    except Exception:
                        pass
            last = (
                db.query(EngagementAuditLog)
                .filter(EngagementAuditLog.project == proj)
                .order_by(EngagementAuditLog.id.desc())
                .first()
            )
            prev_hash = last.entry_hash if last else "GENESIS"
            payload = {
                "project": proj,
                "actor_type": actor_type or "SYSTEM",
                "actor_id": actor_id or "system",
                "action": action or "",
                "resource_type": resource_type or "",
                "resource_id": str(resource_id or ""),
                "details": details or {},
            }
            now = _utcnow()
            row = EngagementAuditLog(
                project=proj,
                actor_type=payload["actor_type"],
                actor_id=payload["actor_id"],
                action=payload["action"],
                resource_type=payload["resource_type"],
                resource_id=payload["resource_id"],
                details_json=_canonical(payload["details"]),
                prev_hash=prev_hash,
                entry_hash="",
            )
            row.created_at = now
            payload["created_at"] = now.isoformat()
            row.entry_hash = _compute_hash(prev_hash, payload)
            db.add(row)
            db.commit()
            db.refresh(row)
            return row.to_dict()
        except Exception:
            try:
                db.rollback()
            except Exception:
                pass
            raise
        finally:
            if close_db:
                db.close()


def list_entries(project: str, limit: int = 200, db=None) -> List[Dict[str, Any]]:
    proj = (project or "default").strip().lower() or "default"
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        rows = (
            db.query(EngagementAuditLog)
            .filter(EngagementAuditLog.project == proj)
            .order_by(EngagementAuditLog.id.asc())
            .limit(max(1, min(int(limit or 200), 2000)))
            .all()
        )
        return [r.to_dict() for r in rows]
    finally:
        if close_db:
            db.close()


def verify_chain(project: str, db=None) -> Dict[str, Any]:
    proj = (project or "default").strip().lower() or "default"
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        rows = (
            db.query(EngagementAuditLog)
            .filter(EngagementAuditLog.project == proj)
            .order_by(EngagementAuditLog.id.asc())
            .all()
        )
        prev = "GENESIS"
        problems = []
        for r in rows:
            try:
                details = json.loads(r.details_json or "{}")
            except Exception:
                details = {}
            expected = _compute_hash(prev, {
                "project": r.project,
                "actor_type": r.actor_type,
                "actor_id": r.actor_id,
                "action": r.action,
                "resource_type": r.resource_type,
                "resource_id": r.resource_id,
                "details": details,
                "created_at": r.created_at.isoformat() if r.created_at else "",
            })
            if (r.prev_hash or "") != prev or expected != (r.entry_hash or ""):
                problems.append({"id": r.id, "reason": "HASH_CHAIN_MISMATCH"})
            prev = r.entry_hash or ""
        return {
            "project": proj,
            "entries": len(rows),
            "valid": len(problems) == 0,
            "problems": problems[:20],
            "last_hash": prev if rows else "",
        }
    finally:
        if close_db:
            db.close()
