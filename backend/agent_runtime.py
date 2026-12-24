"""
PROXSYNTH - Autonomous Agent Runtime (task graph + blackboard over SQLite)

Durable work graph used by the engagement orchestrator to fan out pentest work
to sub-agents (in-process workers or host-delegated LLM sub-agents):

- AgentTask rows are claimed atomically with a lease (lease_owner + lease_expires_at);
  expired leases are requeued automatically so crashed workers do not wedge a campaign.
- AgentArtifact rows store outputs (surface snapshot, behavior baseline, plan, ...).
- Dedupe keys make task planning idempotent (resume safe).
"""

from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from sqlalchemy import func

from backend.database import SessionLocal, AgentTask, AgentArtifact

_TASK_LOCK = threading.RLock()

TERMINAL_STATUSES = ("DONE", "FAILED", "CANCELLED")

DELEGABLE_ROLES_PREFIX = "delegate:"

# Role -> tool grant a host LLM sub-agent is allowed to call for that task.
ROLE_TOOL_GRANTS: Dict[str, List[str]] = {
    "vuln": ["proxsynth_audit", "proxsynth_traffic", "proxsynth_verify_and_export"],
    "feature_audit": ["proxsynth_recon", "proxsynth_traffic", "proxsynth_audit", "proxsynth_verify_and_export"],
    "behavior": ["proxsynth_traffic", "proxsynth_context", "proxsynth_audit"],
    "verify": ["proxsynth_verify_and_export"],
    "chain": ["proxsynth_verify_and_export", "proxsynth_audit"],
    "report": ["proxsynth_verify_and_export"],
    "recon": ["proxsynth_recon"],
    "net": ["proxsynth_recon", "proxsynth_audit", "proxsynth_verify_and_export"],
    "ad": ["proxsynth_recon", "proxsynth_audit", "proxsynth_execute", "proxsynth_verify_and_export"],
    "mobile": ["proxsynth_recon", "proxsynth_audit", "proxsynth_execute", "proxsynth_verify_and_export"],
    "fw": ["proxsynth_recon", "proxsynth_audit", "proxsynth_execute", "proxsynth_verify_and_export"],
    "ot": ["proxsynth_recon", "proxsynth_audit", "proxsynth_execute", "proxsynth_verify_and_export"],
}


def _now() -> datetime:
    return datetime.now()


def _new_task_id() -> str:
    return f"task_{uuid.uuid4().hex[:12]}"


def _loads(raw: Any, fallback: Any) -> Any:
    try:
        if not raw:
            return fallback
        val = json.loads(raw)
        return val
    except Exception:
        return fallback


def _clean_project(project: Optional[str]) -> str:
    return (project or "default").strip().lower()


def tool_grant_for_role(role: str) -> List[str]:
    r = (role or "").strip().lower()
    if r.startswith("vuln:") or r == "vuln":
        return ROLE_TOOL_GRANTS["vuln"]
    if r.startswith(DELEGABLE_ROLES_PREFIX):
        base = r[len(DELEGABLE_ROLES_PREFIX):]
        if base.startswith("vuln"):
            return ROLE_TOOL_GRANTS["vuln"]
        if ":" in base:
            prefix = base.split(":", 1)[0]
            if prefix in ROLE_TOOL_GRANTS:
                return ROLE_TOOL_GRANTS[prefix]
        return ROLE_TOOL_GRANTS.get(base, ["proxsynth_traffic"])
    if ":" in r:
        prefix = r.split(":", 1)[0]
        if prefix in ROLE_TOOL_GRANTS:
            return ROLE_TOOL_GRANTS[prefix]
    return ROLE_TOOL_GRANTS.get(r, ["proxsynth_traffic"])


def create_task(
    campaign_id: str,
    project: str,
    role: str,
    objective: str,
    inputs: Optional[Dict[str, Any]] = None,
    dedupe_key: str = "",
    parent_id: Optional[str] = None,
    priority: int = 50,
    max_attempts: int = 2,
    db=None,
) -> Optional[Dict[str, Any]]:
    """Creates one durable task. Returns the existing task when dedupe_key collides."""
    clean_proj = _clean_project(project)
    close_db = False
    if db is None:
        db = SessionLocal()
        close_db = True
    try:
        with _TASK_LOCK:
            if dedupe_key:
                existing = (
                    db.query(AgentTask)
                    .filter(
                        AgentTask.campaign_id == campaign_id,
                        AgentTask.dedupe_key == dedupe_key,
                    )
                    .first()
                )
                if existing and existing.status != "CANCELLED":
                    return existing.to_dict()
            task = AgentTask(
                task_id=_new_task_id(),
                campaign_id=campaign_id,
                parent_id=parent_id,
                project=clean_proj,
                role=(role or "recon").strip(),
                objective=objective or "",
                dedupe_key=dedupe_key or "",
                inputs_json=json.dumps(inputs or {}, default=str),
                status="PENDING",
                priority=int(priority or 50),
                attempts=0,
                max_attempts=max(1, int(max_attempts or 1)),
                result_json="{}",
            )
            db.add(task)
            db.commit()
            db.refresh(task)
            return task.to_dict()
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


def bulk_create_tasks(
    campaign_id: str,
    project: str,
    specs: List[Dict[str, Any]],
    db=None,
) -> Dict[str, Any]:
    """Creates many tasks idempotently. Returns counts and created/existing task ids."""
    close_db = False
    if db is None:
        db = SessionLocal()
        close_db = True
    created = 0
    skipped = 0
    task_ids: List[str] = []
    try:
        for spec in specs:
            before = None
            if spec.get("dedupe_key"):
                before = (
                    db.query(AgentTask)
                    .filter(
                        AgentTask.campaign_id == campaign_id,
                        AgentTask.dedupe_key == spec["dedupe_key"],
                    )
                    .first()
                )
            row = create_task(
                campaign_id=campaign_id,
                project=project,
                role=spec.get("role", "recon"),
                objective=spec.get("objective", ""),
                inputs=spec.get("inputs") or {},
                dedupe_key=spec.get("dedupe_key", ""),
                parent_id=spec.get("parent_id"),
                priority=spec.get("priority", 50),
                max_attempts=spec.get("max_attempts", 2),
                db=db,
            )
            if row:
                task_ids.append(row["task_id"])
                if before is None:
                    created += 1
                else:
                    skipped += 1
        return {"created": created, "skipped": skipped, "task_ids": task_ids, "total": len(task_ids)}
    finally:
        if close_db:
            db.close()


def requeue_expired(lease_grace_seconds: int = 0, db=None) -> int:
    """Returns RUNNING tasks whose lease expired back to PENDING (or FAILED if out of attempts)."""
    close_db = False
    if db is None:
        db = SessionLocal()
        close_db = True
    try:
        cutoff = _now() - timedelta(seconds=max(0, int(lease_grace_seconds)))
        with _TASK_LOCK:
            rows = (
                db.query(AgentTask)
                .filter(
                    AgentTask.status == "RUNNING",
                    AgentTask.lease_expires_at.isnot(None),
                    AgentTask.lease_expires_at < cutoff,
                )
                .all()
            )
            count = 0
            for row in rows:
                if (row.attempts or 0) >= (row.max_attempts or 1):
                    row.status = "FAILED"
                    row.result_json = json.dumps({
                        "error": "lease_expired",
                        "attempts": row.attempts,
                    })
                    row.completed_at = _now()
                else:
                    row.status = "PENDING"
                row.lease_owner = None
                row.lease_expires_at = None
                count += 1
            if count:
                db.commit()
            return count
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


def claim_next_task(
    campaign_id: Optional[str] = None,
    role: Optional[str] = None,
    owner: str = "worker",
    lease_seconds: int = 180,
    roles: Optional[List[str]] = None,
    project: Optional[str] = None,
    db=None,
) -> Optional[Dict[str, Any]]:
    """Atomically leases the highest-priority PENDING task for a worker.

    Uses a conditional UPDATE (compare-and-swap on status='PENDING') so two
    processes racing on the same row cannot both claim it.
    """
    close_db = False
    if db is None:
        db = SessionLocal()
        close_db = True
    try:
        requeue_expired(0, db=db)
        with _TASK_LOCK:
            def _pending_query():
                q = db.query(AgentTask).filter(AgentTask.status == "PENDING")
                if campaign_id:
                    q = q.filter(AgentTask.campaign_id == campaign_id)
                if project:
                    q = q.filter(AgentTask.project == _clean_project(project))
                if role:
                    q = q.filter(AgentTask.role == role)
                elif roles:
                    q = q.filter(AgentTask.role.in_(list(roles)))
                else:
                    # Host-delegated work stays PENDING for delegation_block(); the
                    # in-process worker pool must not re-claim it.
                    q = q.filter(~AgentTask.role.like(f"{DELEGABLE_ROLES_PREFIX}%"))
                return q

            tried: List[str] = []
            for _attempt in range(8):
                q = _pending_query()
                if tried:
                    q = q.filter(~AgentTask.task_id.in_(tried))
                task = q.order_by(AgentTask.priority.desc(), AgentTask.id.asc()).first()
                if not task:
                    return None
                now = _now()
                lease_until = now + timedelta(seconds=max(5, int(lease_seconds)))
                updated = (
                    db.query(AgentTask)
                    .filter(AgentTask.task_id == task.task_id, AgentTask.status == "PENDING")
                    .update(
                        {
                            AgentTask.status: "RUNNING",
                            AgentTask.lease_owner: owner,
                            AgentTask.lease_expires_at: lease_until,
                            AgentTask.attempts: func.coalesce(AgentTask.attempts, 0) + 1,
                            AgentTask.started_at: func.coalesce(AgentTask.started_at, now),
                        },
                        synchronize_session=False,
                    )
                )
                if updated == 1:
                    db.commit()
                    row = db.query(AgentTask).filter(AgentTask.task_id == task.task_id).first()
                    return row.to_dict() if row else None
                db.rollback()
                tried.append(task.task_id)
            return None
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


def complete_task(
    task_id: str,
    result: Optional[Dict[str, Any]] = None,
    status: str = "DONE",
    db=None,
) -> Optional[Dict[str, Any]]:
    """Marks a claimed task terminal and stores its structured result."""
    if status not in TERMINAL_STATUSES:
        status = "DONE"
    close_db = False
    if db is None:
        db = SessionLocal()
        close_db = True
    try:
        with _TASK_LOCK:
            task = db.query(AgentTask).filter(AgentTask.task_id == task_id).first()
            if not task:
                return None
            task.status = status
            task.result_json = json.dumps(result or {}, default=str)
            task.lease_owner = None
            task.lease_expires_at = None
            task.completed_at = _now()
            db.commit()
            db.refresh(task)
            return task.to_dict()
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


def defer_task(
    task_id: str,
    reason: str = "",
    result: Optional[Dict[str, Any]] = None,
    db=None,
) -> Optional[Dict[str, Any]]:
    """Returns a task to PENDING under the ``delegate:`` prefix for host sub-agents.

    Used when an in-process worker cannot execute a role (e.g. feature audit
    without URL or unknown role). The in-process pool skips delegate-prefixed
    tasks; ``delegation_block`` / ``complete_delegated_task`` handle them.
    """
    close_db = False
    if db is None:
        db = SessionLocal()
        close_db = True
    try:
        with _TASK_LOCK:
            task = db.query(AgentTask).filter(AgentTask.task_id == task_id).first()
            if not task:
                return None
            role = str(task.role or "recon").strip()
            if not role.lower().startswith(DELEGABLE_ROLES_PREFIX):
                task.role = f"{DELEGABLE_ROLES_PREFIX}{role}"
            task.status = "PENDING"
            task.lease_owner = None
            task.lease_expires_at = None
            # The claim incremented attempts; deferring is not a failed attempt.
            task.attempts = max(0, int(task.attempts or 0) - 1)
            payload = dict(result or {})
            if reason:
                payload["deferred_reason"] = reason
            payload["deferred_for_delegation"] = True
            task.result_json = json.dumps(payload, default=str)
            task.completed_at = None
            db.commit()
            db.refresh(task)
            return task.to_dict()
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


def fail_task(
    task_id: str,
    error: str,
    result: Optional[Dict[str, Any]] = None,
    db=None,
) -> Optional[Dict[str, Any]]:
    """Records failure; requeues while attempts remain, else marks FAILED."""
    return_requeue = True
    close_db = False
    if db is None:
        db = SessionLocal()
        close_db = True
    try:
        with _TASK_LOCK:
            task = db.query(AgentTask).filter(AgentTask.task_id == task_id).first()
            if not task:
                return None
            payload = dict(result or {})
            payload["error"] = error
            if int(task.attempts or 0) < int(task.max_attempts or 1) and return_requeue:
                task.status = "PENDING"
                task.lease_owner = None
                task.lease_expires_at = None
                task.result_json = json.dumps(payload, default=str)
            else:
                task.status = "FAILED"
                task.result_json = json.dumps(payload, default=str)
                task.lease_owner = None
                task.lease_expires_at = None
                task.completed_at = _now()
            db.commit()
            db.refresh(task)
            return task.to_dict()
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


def cancel_campaign_tasks(campaign_id: str, db=None) -> int:
    """Cancels PENDING/RUNNING tasks of a campaign and clears their leases."""
    close_db = False
    if db is None:
        db = SessionLocal()
        close_db = True
    try:
        with _TASK_LOCK:
            rows = (
                db.query(AgentTask)
                .filter(
                    AgentTask.campaign_id == campaign_id,
                    AgentTask.status.in_(["PENDING", "RUNNING"]),
                )
                .all()
            )
            for row in rows:
                row.status = "CANCELLED"
                row.lease_owner = None
                row.lease_expires_at = None
                row.completed_at = _now()
            if rows:
                db.commit()
            return len(rows)
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


def task_counts(campaign_id: str, db=None) -> Dict[str, Any]:
    """Returns status and role counts for a campaign's task graph."""
    close_db = False
    if db is None:
        db = SessionLocal()
        close_db = True
    try:
        rows = db.query(AgentTask).filter(AgentTask.campaign_id == campaign_id).all()
        by_status: Dict[str, int] = {}
        by_role: Dict[str, int] = {}
        for r in rows:
            by_status[r.status] = by_status.get(r.status, 0) + 1
            by_role[r.role] = by_role.get(r.role, 0) + 1
        return {"total": len(rows), "by_status": by_status, "by_role": by_role}
    finally:
        if close_db:
            db.close()


def list_tasks(
    campaign_id: str,
    status: Optional[str] = None,
    role: Optional[str] = None,
    limit: int = 200,
    include_inputs: bool = False,
    db=None,
) -> List[Dict[str, Any]]:
    close_db = False
    if db is None:
        db = SessionLocal()
        close_db = True
    try:
        q = db.query(AgentTask).filter(AgentTask.campaign_id == campaign_id)
        if status:
            q = q.filter(AgentTask.status == status.upper())
        if role:
            q = q.filter(AgentTask.role == role)
        rows = q.order_by(AgentTask.priority.desc(), AgentTask.id.asc()).limit(max(1, min(limit, 500))).all()
        return [r.to_dict(include_inputs=include_inputs) for r in rows]
    finally:
        if close_db:
            db.close()


def task_tree(campaign_id: str, db=None) -> List[Dict[str, Any]]:
    """Returns parent->children tree of tasks for a campaign."""
    close_db = False
    if db is None:
        db = SessionLocal()
        close_db = True
    try:
        rows = (
            db.query(AgentTask)
            .filter(AgentTask.campaign_id == campaign_id)
            .order_by(AgentTask.priority.desc(), AgentTask.id.asc())
            .all()
        )
        nodes: Dict[str, Dict[str, Any]] = {}
        for r in rows:
            d = r.to_dict(include_inputs=False)
            d["children"] = []
            nodes[d["task_id"]] = d
        roots: List[Dict[str, Any]] = []
        for d in nodes.values():
            pid = d.get("parent_id")
            if pid and pid in nodes:
                nodes[pid]["children"].append(d)
            else:
                roots.append(d)
        return roots
    finally:
        if close_db:
            db.close()


def add_artifact(
    campaign_id: str,
    kind: str,
    payload: Dict[str, Any],
    project: str = "default",
    task_id: Optional[str] = None,
    db=None,
) -> Dict[str, Any]:
    close_db = False
    if db is None:
        db = SessionLocal()
        close_db = True
    try:
        art = AgentArtifact(
            campaign_id=campaign_id,
            task_id=task_id,
            project=_clean_project(project),
            kind=kind,
            payload_json=json.dumps(payload or {}, default=str),
        )
        db.add(art)
        db.commit()
        db.refresh(art)
        return art.to_dict()
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


def list_artifacts(
    campaign_id: str,
    kind: Optional[str] = None,
    limit: int = 50,
    db=None,
) -> List[Dict[str, Any]]:
    close_db = False
    if db is None:
        db = SessionLocal()
        close_db = True
    try:
        q = db.query(AgentArtifact).filter(AgentArtifact.campaign_id == campaign_id)
        if kind:
            q = q.filter(AgentArtifact.kind == kind)
        rows = q.order_by(AgentArtifact.id.desc()).limit(max(1, min(limit, 200))).all()
        return [r.to_dict() for r in rows]
    finally:
        if close_db:
            db.close()


def latest_artifact(campaign_id: str, kind: str, db=None) -> Optional[Dict[str, Any]]:
    rows = list_artifacts(campaign_id, kind=kind, limit=1, db=db)
    return rows[0] if rows else None


def delegation_block(campaign_id: str, limit: int = 25, db=None) -> List[Dict[str, Any]]:
    """Builds the structured `delegate` spec a host LLM runtime can execute as sub-agents.

    Each entry is self-contained: role, objective, inputs, allowed MCP tools, expected
    output schema, and the completion endpoint to report the result back.
    """
    pending = list_tasks(campaign_id, status="PENDING", limit=limit, include_inputs=True, db=db)
    blocks: List[Dict[str, Any]] = []
    for t in pending:
        role = t.get("role") or "recon"
        blocks.append({
            "task_id": t["task_id"],
            "campaign_id": t["campaign_id"],
            "role": role,
            "objective": t["objective"],
            "inputs": t.get("inputs") or {},
            "allowed_tools": tool_grant_for_role(role),
            "context_ref": f"resource://campaigns/{campaign_id}/status",
            "expected_output": {
                "type": "object",
                "properties": {
                    "summary": {"type": "string"},
                    "findings": {"type": "array"},
                    "artifacts": {"type": "array"},
                },
            },
            "budget": {"max_tool_calls": 25, "max_seconds": 300},
            "complete_with": {
                "tool": "proxsynth_autonomous_step",
                "arguments": {"action": "complete_task", "task_id": t["task_id"]},
            },
        })
    return blocks


# ---------------------------------------------------------------------------
# Planning: turn the current attack surface into a task DAG
# ---------------------------------------------------------------------------
def plan_tasks(
    campaign_id: str,
    project: str,
    goal: str = "full_coverage",
    max_cells: int = 40,
    max_features: int = 15,
    max_tasks: int = 80,
    db=None,
    platform: str = "auto",
    target: Optional[str] = None,
) -> Dict[str, Any]:
    """Builds the fan-out task set for an engagement from coverage, features and workflows.

    Roles produced:
    - `vuln:<CATEGORY>` for open (endpoint, category) coverage cells (priority inherited)
    - `feature_audit` for mapped feature nodes (AUTH/ADMIN/WORKFLOW/API) needing manual logic review
    - `behavior` per host to baseline/anomaly-check observed traffic
    - `verify` for unverified findings (POTENTIAL/CONFIRMED without oracle verdict)
    - `chain` and `report` terminal tasks (parent = orchestrator)
    """
    from backend.coverage_matrix import next_untested_cells
    from backend.feature_graph_builder import get_feature_graph
    from backend.database import Finding, HttpLog

    clean_proj = _clean_project(project)
    specs: List[Dict[str, Any]] = []
    goal_l = (goal or "full_coverage").strip().lower()

    # 0. Domain pack planning (network / ad / mobile / firmware / ot)
    try:
        from backend.target_classifier import classify_target
        tclass = classify_target(target or "", platform=platform)
        resolved_platform = (tclass.get("platform") or "web").lower()
    except Exception:
        resolved_platform = (platform or "auto").lower()
    if resolved_platform in ("network", "ad", "mobile", "firmware", "ot"):
        dom_mod_map = {
            "network": "backend.domain_network",
            "ad": "backend.ad_graph",
            "mobile": "backend.mobile_static",
            "firmware": "backend.firmware_pipeline",
            "ot": "backend.domain_ot",
        }
        plan_error = ""
        try:
            import importlib
            mod = importlib.import_module(dom_mod_map[resolved_platform])
            dspecs = mod.build_plan(clean_proj, campaign_id, target or "")
            if not isinstance(dspecs, list):
                dspecs = []
            specs.extend(dspecs)
        except Exception as ex:
            plan_error = str(ex)
            specs = []
        specs.append({
            "role": "report",
            "objective": f"Compile {resolved_platform} engagement summary and deliverable index.",
            "dedupe_key": "report:terminal",
            "priority": 5,
            "inputs": {"kind": "report", "platform": resolved_platform},
        })
        specs = specs[:max(1, int(max_tasks))]
        created_d = bulk_create_tasks(campaign_id, clean_proj, specs, db=db)
        out = {
            "platform": resolved_platform,
            "planned": len(specs),
            "created": created_d.get("created", 0),
            "skipped": created_d.get("skipped", 0),
            "total_tasks": created_d.get("total", 0),
            "by_role": _count_specs_by_role(specs),
        }
        if plan_error:
            out["error"] = plan_error
        return out

    # 1. Coverage cells -> vuln:<category> workers
    if goal_l in ("full_coverage", "auto", "coverage", "deep"):
        cells = next_untested_cells(clean_proj, limit=max(1, int(max_cells)), db=db)
        for cell in cells:
            specs.append({
                "role": f"vuln:{cell['category']}",
                "objective": (
                    f"Audit {cell.get('method', 'GET')} {cell.get('path', '/')} "
                    f"on {cell.get('host', '')} for {cell['category']} and update the coverage cell."
                ),
                "dedupe_key": f"cell:{cell.get('endpoint_id')}:{cell.get('category')}",
                "priority": int(cell.get("priority", 0)) + 20,
                "inputs": {
                    "kind": "coverage_cell",
                    "category": cell.get("category"),
                    "endpoint_id": cell.get("endpoint_id"),
                    "url": cell.get("url"),
                    "host": cell.get("host"),
                    "method": cell.get("method"),
                    "path": cell.get("path"),
                },
            })

    # 2. Feature graph -> feature_audit tasks for high-value features
    fg = get_feature_graph(project=clean_proj)
    features = (fg.get("features") or [])[:max(1, int(max_features))]
    for feat in features:
        fkey = feat.get("feature_key") or feat.get("key") or ""
        if not fkey:
            continue
        kind = (feat.get("kind") or "API").upper()
        prio = 55 if kind in ("AUTH", "ADMIN", "WORKFLOW") else 40
        specs.append({
            "role": "feature_audit",
            "objective": f"Independently analyze behavior and access control of {kind} feature {fkey}.",
            "dedupe_key": f"feature:{fkey}",
            "priority": prio,
            "inputs": {
                "kind": "feature",
                "feature_key": fkey,
                "feature_kind": kind,
                "name": feat.get("name"),
                "path": feat.get("route") or feat.get("path") or "",
                "method": feat.get("method"),
                "host": feat.get("host"),
                "confidence": feat.get("confidence"),
            },
        })

    # 2b. Business-logic workflow mutation tasks (persisted WorkflowRecord candidates)
    try:
        from backend.workflow_inferer import sync_workflows
        sync_workflows(clean_proj)
    except Exception:
        pass
    try:
        from backend.workflow_executor import plan_bizlogic_task_specs
        specs.extend(plan_bizlogic_task_specs(clean_proj, max_candidates=8))
    except Exception:
        pass

    # 3. Behavior baseline per host observed in traffic
    hosts = set()
    for feat in features:
        if feat.get("host"):
            hosts.add(feat["host"])
    q = db.query(HttpLog).filter(HttpLog.project == clean_proj) if db is not None else None
    if q is not None:
        for (h,) in q.with_entities(HttpLog.host).distinct().limit(10).all():
            if h:
                hosts.add(h)
    for host in sorted(hosts)[:5]:
        specs.append({
            "role": "behavior",
            "objective": f"Baseline application behavior on {host} and flag status/length/timing anomalies.",
            "dedupe_key": f"behavior:{host}",
            "priority": 35,
            "inputs": {"kind": "behavior", "host": host},
        })

    # 4. Verification tasks for findings without oracle verdict
    if db is not None:
        try:
            fq = (
                db.query(Finding)
                .join(HttpLog)
                .filter(HttpLog.project == clean_proj)
                .order_by(Finding.id.desc())
                .limit(30)
                .all()
            )
            for f in fq:
                if getattr(f, "verification_status", None) == "VERIFIED_BY_ORACLE":
                    continue
                specs.append({
                    "role": "verify",
                    "objective": f"Run deterministic oracle verification for finding #{f.id} ({f.title}).",
                    "dedupe_key": f"verify:{f.id}",
                    "priority": 70,
                    "inputs": {"kind": "verify", "finding_id": f.id, "severity": f.severity},
                })
        except Exception:
            pass

    # 5. Chain + report terminal tasks
    specs.append({
        "role": "chain",
        "objective": "Synthesize multi-hop exploit chains from verified findings.",
        "dedupe_key": "chain:terminal",
        "priority": 10,
        "inputs": {"kind": "chain"},
    })
    specs.append({
        "role": "report",
        "objective": "Compile engagement summary and deliverable index.",
        "dedupe_key": "report:terminal",
        "priority": 5,
        "inputs": {"kind": "report"},
    })

    # Reserve terminal chain/report specs so body tasks can never crowd them out.
    limit = max(1, int(max_tasks))
    terminal_keys = ("chain:terminal", "report:terminal")
    terminal_specs = [s for s in specs if s.get("dedupe_key") in terminal_keys]
    body_specs = [s for s in specs if s.get("dedupe_key") not in terminal_keys]
    if terminal_specs and limit < len(terminal_specs):
        specs = terminal_specs
    else:
        specs = body_specs[:max(0, limit - len(terminal_specs))] + terminal_specs
    created = bulk_create_tasks(campaign_id, clean_proj, specs, db=db)
    return {
        "planned": len(specs),
        "created": created.get("created", 0),
        "skipped": created.get("skipped", 0),
        "total_tasks": created.get("total", 0),
        "by_role": _count_specs_by_role(specs),
    }


def _count_specs_by_role(specs: List[Dict[str, Any]]) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for s in specs:
        role_group = "vuln" if str(s.get("role", "")).startswith("vuln:") else s.get("role", "other")
        out[role_group] = out.get(role_group, 0) + 1
    return out


# Service fingerprint -> NETWORK audit categories for discovery fan-out.
def _network_categories_for_service(service_name: Any, port: Any, tls: bool = False) -> List[str]:
    cats: List[str] = []

    def add(c: str) -> None:
        if c in DOMAIN_CATEGORIES_NETWORK and c not in cats:
            cats.append(c)

    svc = str(service_name or "").strip().lower()
    try:
        p = int(port or 0)
    except Exception:
        p = 0
    if svc in ("smb", "microsoft-ds", "netbios-ssn") or p in (139, 445):
        add("SMB_SIGNING")
        add("NULL_SESSION")
    if svc in ("snmp", "snmp-trap") or p in (161, 162):
        add("SNMP_COMMUNITY")
    if svc in ("nfs", "nfs_acl") or p == 2049:
        add("NFS_EXPORT")
    if svc in ("https", "ssl", "tls", "https-alt") or p in (443, 8443, 9443) or tls:
        add("TLS_WEAK")
    if svc in ("domain", "dns", "dns-tcp") or p == 53:
        add("DNS_ZONE_TRANSFER")
    if svc in ("ms-wbt-server", "rdp") or p == 3389:
        add("RDP_EXPOSURE")
    if svc in ("ms-sql-s", "mysql", "postgresql", "redis", "mongodb", "elasticsearch", "memcached") or p in (
        1433, 3306, 5432, 6379, 27017, 9200, 11211
    ):
        add("DEFAULT_CREDS")
    if svc in ("ssh", "telnet") or p in (22, 23):
        add("MANAGEMENT_PORT")
    if svc in ("http", "http-proxy", "http-alt", "http-mgmt") or p in (80, 8000, 8080, 8888, 8008, 8081):
        add("UNAUTH_SERVICE")
    return cats


try:
    from backend.coverage_taxonomy import DOMAIN_CATEGORIES as _DOMAIN_CATEGORIES_REF
    DOMAIN_CATEGORIES_NETWORK = set(_DOMAIN_CATEGORIES_REF.get("NETWORK", []))
except Exception:
    DOMAIN_CATEGORIES_NETWORK = {
        "SERVICE_EXPOSURE", "DEFAULT_CREDS", "UNAUTH_SERVICE", "SMB_SIGNING",
        "NULL_SESSION", "SNMP_COMMUNITY", "NFS_EXPORT", "RDP_EXPOSURE", "TLS_WEAK",
        "DNS_ZONE_TRANSFER", "UDP_EXPOSURE", "IPV6_RA", "MANAGEMENT_PORT",
    }


def plan_discovered_targets(
    campaign_id: str,
    project: str,
    platform: str = "auto",
    target: str = "",
    max_tasks: int = 80,
    db=None,
) -> Dict[str, Any]:
    """Re-plans follow-up tasks from hosts/services discovered after initial planning.

    - Every newly discovered in-scope host gets a ``net:neighbors`` task.
    - Open services map to targeted ``net:service_audit`` tasks by fingerprint.
    - SMB hosts get ``net:smb_relations`` (sessions/shares).
    - In-scope neighbor hosts referenced by graph edges but missing from the
      inventory are registered and queued for ``net:discover``.
    Idempotent via dedupe keys; respects scope_policy fail-closed rules.
    """
    from backend.database import TargetAsset, GraphEdge
    from backend import graph_store

    clean_proj = _clean_project(project)
    plat = (platform or "auto").strip().lower()
    if plat == "auto":
        try:
            from backend.target_classifier import classify_target
            plat = (classify_target(target or "", platform="auto").get("platform") or "web").lower()
        except Exception:
            plat = "web"
    if plat != "network":
        return {
            "platform": plat, "created": 0, "skipped": 0, "total_tasks": 0,
            "hosts": [], "by_role": {},
        }

    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        from backend import scope_policy
        original_host = graph_store.normalize_host(target or "")
        original_is_cidr = "/" in str(target or "")
        if original_is_cidr:
            original_host = ""

        specs: List[Dict[str, Any]] = []
        hosts_planned: List[str] = []
        scope_skipped: List[str] = []
        assets = (
            db.query(TargetAsset)
            .filter(TargetAsset.project == clean_proj)
            .order_by(TargetAsset.id.asc())
            .all()
        )
        known_hosts = set()
        known_ips = set()
        for a in assets:
            h = str(a.host or "").strip().lower()
            if h:
                known_hosts.add(h)
            if a.ip:
                known_ips.add(str(a.ip).strip().lower())

        for a in assets:
            host = str(a.host or "").strip().lower()
            if not host or host == "unknown" or "/" in host:
                continue
            # Skip the original target (its plan tasks were created up front).
            same_as_target = bool(original_host) and (
                host == original_host
                or str(a.ip or "").strip().lower() == original_host
            )
            if not same_as_target and original_host and not original_is_cidr:
                try:
                    import ipaddress as _ipaddr
                    _ipaddr.ip_address(host)
                    _ipaddr.ip_address(original_host)
                    host_is_ip = True
                except Exception:
                    host_is_ip = False
                if not host_is_ip and "." in host and "." in original_host:
                    same_as_target = host.split(".")[0] == original_host.split(".")[0]
            if same_as_target:
                continue
            sc = scope_policy.check(clean_proj, host, "network_discover")
            if not sc.get("allowed"):
                scope_skipped.append(host)
                continue
            hosts_planned.append(host)
            services = [s for s in (a.services or []) if str(s.state or "open").lower() != "closed"]
            smb_present = False
            for s in services:
                svc_name = str(s.service_name or "").strip().lower()
                port = int(s.port or 0)
                if svc_name in ("smb", "microsoft-ds", "netbios-ssn") or port in (139, 445):
                    smb_present = True
                cats = _network_categories_for_service(svc_name, port, tls=bool(s.tls))
                for cat in cats:
                    if cat == "TLS_WEAK":
                        role = "net:tls_audit"
                    elif cat == "DNS_ZONE_TRANSFER":
                        role = "net:zone_audit"
                    else:
                        role = "net:service_audit"
                    specs.append({
                        "role": role,
                        "objective": f"Audit {cat} exposure on discovered {host}:{port or 'default'} ({svc_name or 'service'}).",
                        "dedupe_key": f"net:discovered:{clean_proj}:{host}:{port}:{cat}",
                        "priority": 2 if cat in ("DEFAULT_CREDS", "UNAUTH_SERVICE") else 3,
                        "inputs": {
                            "host": host, "port": port or None, "service": svc_name or cat.lower(),
                            "category": cat, "categories": [cat], "target": host,
                            "discovered": True,
                        },
                    })
            if not services:
                specs.append({
                    "role": "net:discover",
                    "objective": f"Discover exposed TCP/UDP services on newly found host {host}.",
                    "dedupe_key": f"net:discover:graph:{clean_proj}:{host}",
                    "priority": 5,
                    "inputs": {"host": host, "target": host, "discovered": True},
                })
            if smb_present:
                specs.append({
                    "role": "net:smb_relations",
                    "objective": f"Enumerate SMB shares and sessions on {host} (read-only).",
                    "dedupe_key": f"net:smb_relations:{clean_proj}:{host}",
                    "priority": 2,
                    "inputs": {"host": host, "port": 445, "discovered": True},
                })
            specs.append({
                "role": "net:neighbors",
                "objective": f"Discover adjacent hosts/neighbors of {host} via SNMP ARP/LLDP (scope-guarded).",
                "dedupe_key": f"net:neighbors:{clean_proj}:{host}",
                "priority": 4,
                "inputs": {"host": host, "discovered": True},
            })

        # Neighbor hosts referenced by collected graph edges (e.g. Server A -> Server B).
        edge_rows = db.query(GraphEdge).filter(GraphEdge.project == clean_proj).all()
        candidate_neighbors: List[str] = []
        for e in edge_rows:
            rel = str(e.relation or "").upper()
            if rel not in graph_store.HOST_RELATIONS:
                continue
            try:
                md = json.loads(e.metadata_json) if e.metadata_json else {}
            except Exception:
                md = {}
            if isinstance(md, dict) and md.get("in_scope") is False:
                continue
            for key in (e.src_key, e.dst_key):
                if not key.startswith("host:"):
                    continue
                nb = graph_store.normalize_host(key.split(":", 1)[1])
                if not nb or nb == original_host or nb in (hosts_planned + scope_skipped):
                    continue
                if nb in known_hosts or nb in known_ips:
                    # Known asset that was skipped as original target: skip.
                    continue
                if nb not in candidate_neighbors:
                    candidate_neighbors.append(nb)

        for nb in candidate_neighbors:
            if len(specs) >= max(1, int(max_tasks)):
                break
            sc = scope_policy.check(clean_proj, nb, "network_discover")
            if not sc.get("allowed"):
                scope_skipped.append(nb)
                continue
            try:
                from backend.target_manager import upsert_target_asset
                nb_asset = upsert_target_asset(
                    project=clean_proj, host=nb,
                    notes="Discovered via graph edge (neighbor discovery)",
                )
                try:
                    from backend.database import SessionLocal as _SL, TargetAsset as _TA
                    _rdb = _SL()
                    try:
                        row = _rdb.query(_TA).filter(_TA.id == int(nb_asset["id"])).first()
                        if row is not None:
                            row.asset_type = "NETWORK"
                            row.platform = "NETWORK"
                            _rdb.commit()
                    finally:
                        _rdb.close()
                except Exception:
                    pass
            except Exception:
                pass
            hosts_planned.append(nb)
            specs.append({
                "role": "net:discover",
                "objective": f"Discover exposed services on graph-discovered neighbor host {nb}.",
                "dedupe_key": f"net:discover:graph:{clean_proj}:{nb}",
                "priority": 5,
                "inputs": {"host": nb, "target": nb, "discovered": True, "discovered_via": "graph_edge"},
            })

        specs = specs[:max(1, int(max_tasks))]
        if not specs:
            return {
                "platform": plat, "created": 0, "skipped": 0, "total_tasks": 0,
                "hosts": hosts_planned, "hosts_skipped_out_of_scope": scope_skipped,
                "by_role": {},
            }
        created = bulk_create_tasks(campaign_id, clean_proj, specs, db=db)
        return {
            "platform": plat,
            "created": created.get("created", 0),
            "skipped": created.get("skipped", 0),
            "total_tasks": created.get("total", 0),
            "hosts": hosts_planned,
            "hosts_skipped_out_of_scope": scope_skipped,
            "by_role": _count_specs_by_role(specs),
        }
    finally:
        if close_db:
            db.close()
