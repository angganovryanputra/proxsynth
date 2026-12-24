"""
PROXSYNTH - Autonomous Engagement Orchestrator (8-phase sub-agent harness)

Turns a single "pentest <target>" request into an unattended, multi-agent style
engagement:

  Phase 0  classify_target_input      -> target strategy
  Phase 1  recon seeding              -> spider/domain/openapi via recon_intent_router
  Phase 2  surface model              -> feature graph + workflow state machine + attack path
  Phase 3  behavior baseline          -> per-route status/length/timing profile + soft-error anomalies
  Phase 4  plan_tasks()               -> durable task DAG (AgentTask rows)
  Phase 5  parallel worker pool       -> atomic task leases; coverage / behavior / feature / verify workers
  Phase 6  verification pass          -> deterministic oracle gate for all unverified findings
  Phase 7  chain + report             -> exploit chains, deliverable index, residual gaps

Engagement runs in the background (asyncio task) and returns a campaign_id immediately;
persist state goes through CampaignRecord (same table as campaign_orchestrator) plus
AgentTask/AgentArtifact rows for the work graph and blackboard.
"""

from __future__ import annotations

import asyncio
import json
import re
import sys
import time
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional

from backend.agent_runtime import (
    add_artifact,
    cancel_campaign_tasks,
    claim_next_task,
    complete_task,
    defer_task,
    delegation_block,
    fail_task,
    list_artifacts,
    plan_discovered_targets,
    plan_tasks,
    requeue_expired,
    task_counts,
    task_tree,
)
from backend.database import SessionLocal, Finding, HttpLog, TargetAsset, TargetEndpoint, AgentTask

# In-memory engagement state (mirrors CampaignRecord for live polling)
ENGAGEMENT_REGISTRY: Dict[str, Dict[str, Any]] = {}
# Live asyncio tasks for cancellation
_ENGAGEMENT_ASYNCIO: Dict[str, asyncio.Task] = {}
# Operator-paused engagements (worker loops idle until resumed)
PAUSED_ENGAGEMENTS: set = set()


async def _wait_if_paused(campaign_id: str) -> None:
    while campaign_id in PAUSED_ENGAGEMENTS:
        await asyncio.sleep(0.25)


def _now_iso() -> str:
    return datetime.now().isoformat()


def _clean_project(project: Optional[str]) -> str:
    return (project or "default").strip().lower()


async def _broadcast(event: Dict[str, Any]) -> None:
    """Best-effort dashboard telemetry; no-op when backend.app is not loaded."""
    try:
        app_mod = sys.modules.get("backend.app")
        if not app_mod:
            return
        ws = getattr(app_mod, "ws_manager", None)
        if ws is None or not getattr(ws, "active_connections", None):
            return
        await ws.broadcast({"type": "engagement_event", "timestamp": _now_iso(), **event})
    except Exception:
        pass


# Tracks operator steering notes already applied to task priorities (per campaign).
_STEER_APPLIED: Dict[str, set] = {}
_STEER_STOPWORDS = {
    "focus", "focused", "please", "the", "and", "for", "with", "this", "that",
    "from", "into", "only", "also", "then", "more", "less", "prioritize",
    "priority", "check", "look", "audit", "scan", "target", "targets", "note",
}


def apply_operator_steer(campaign_id: str, project: Optional[str] = None) -> Dict[str, Any]:
    """Consumes new operator steering notes by boosting matching PENDING task priorities.

    Idempotent: each operator_note artifact is applied once per campaign.
    """
    cid = (campaign_id or "").strip()
    if not cid:
        return {"applied_notes": 0, "tasks_boosted": 0, "task_ids": []}
    applied = _STEER_APPLIED.setdefault(cid, set())
    try:
        artifacts = list_artifacts(cid, kind="operator_note", limit=50)
    except Exception:
        return {"applied_notes": 0, "tasks_boosted": 0, "task_ids": []}
    notes: List[tuple] = []
    for art in reversed(artifacts):  # oldest -> newest
        aid = art.get("id")
        key = str(aid if aid is not None else f"{art.get('created_at')}:{art.get('payload')}")
        if key in applied:
            continue
        payload = art.get("payload") or {}
        note = str(payload.get("note") if isinstance(payload, dict) else payload or "").strip()
        if not note:
            applied.add(key)
            continue
        tokens = {
            t for t in re.findall(r"[a-z0-9_./:-]{3,}", note.lower())
            if t not in _STEER_STOPWORDS
        }
        if not tokens:
            applied.add(key)
            continue
        notes.append((key, note, tokens))
    if not notes:
        return {"applied_notes": 0, "tasks_boosted": 0, "task_ids": [], "pending_notes": 0}

    boosted_ids: List[str] = []
    applied_notes = 0
    db = SessionLocal()
    try:
        from backend.database import AgentTask
        clean_proj = _clean_project(project) if project else ""
        q = db.query(AgentTask).filter(AgentTask.campaign_id == cid, AgentTask.status == "PENDING")
        if clean_proj:
            q = q.filter(AgentTask.project == clean_proj)
        tasks = q.all()
        for key, note, tokens in notes:
            hit_any = False
            for t in tasks:
                haystack = f"{t.objective or ''} {t.role or ''} {t.inputs_json or ''}".lower()
                if any(tok in haystack for tok in tokens):
                    old_prio = int(t.priority or 0)
                    t.priority = min(99, old_prio + 25)
                    hit_any = True
                    if t.task_id not in boosted_ids:
                        boosted_ids.append(t.task_id)
            if hit_any:
                applied.add(key)
                applied_notes += 1
            else:
                # No current task matched; mark applied so we do not loop forever.
                applied.add(key)
        if boosted_ids:
            db.commit()
        return {
            "applied_notes": applied_notes,
            "tasks_boosted": len(boosted_ids),
            "task_ids": boosted_ids[:25],
        }
    except Exception:
        db.rollback()
        return {"applied_notes": 0, "tasks_boosted": 0, "task_ids": []}
    finally:
        db.close()


def _report_skeleton(campaign_id: str, target: str, project: str, goal: str) -> Dict[str, Any]:
    return {
        "campaign_id": campaign_id,
        "kind": "engagement",
        "project": project,
        "target_input": target,
        "goal": goal,
        "status": "RUNNING",
        "current_phase": "INITIALIZING",
        "phases_executed": [],
        "started_at": _now_iso(),
        "completed_at": None,
        "elapsed_seconds": 0.0,
        "target_classification": {},
        "metrics": {
            "endpoints_mapped": 0,
            "features_mapped": 0,
            "workflows_inferred": 0,
            "workflows_mapped": 0,
            "bizlogic_candidates": 0,
            "tasks_planned": 0,
            "tasks_done": 0,
            "tasks_failed": 0,
            "findings_recorded": 0,
            "findings_oracle_verified": 0,
            "behavior_anomalies": 0,
        },
        "task_counts": {},
        "behavior_anomalies": [],
        "residual_gaps": [],
        "findings": [],
        "chains": [],
        "autonomous_decisions": [],
        "report_summary": "",
        "next_action": None,
    }


def _persist(report: Dict[str, Any]) -> None:
    """Persists engagement state into CampaignRecord (async-safe, best effort)."""
    try:
        from backend.campaign_orchestrator import _persist_campaign_to_db
        _persist_campaign_to_db(report)
    except Exception:
        pass


def _set_phase(report: Dict[str, Any], phase: str) -> None:
    report["current_phase"] = phase
    if phase not in report.setdefault("phases_executed", []):
        report["phases_executed"].append(phase)
    _persist(report)


def _record_decision(report: Dict[str, Any], phase: str, decision: str) -> None:
    report.setdefault("autonomous_decisions", []).append({
        "phase": phase,
        "decision": decision,
        "timestamp": _now_iso(),
    })


# ---------------------------------------------------------------------------
# Behavior baseline (Phase 3)
# ---------------------------------------------------------------------------
def build_behavior_baseline(project: str, host: Optional[str] = None, limit: int = 600) -> Dict[str, Any]:
    """Builds a per-route behavior baseline from captured traffic and flags anomalies.

    Flags:
    - soft_error: body matches Soft-403/Soft-404 heuristics (detect_soft_errors)
    - server_error: 5xx responses
    - length_variance: same route+status with response lengths differing > 35%
      (potential data exposure / IDOR / logic inconsistency)
    - timing_outlier: duration > 4x route median
    """
    clean_proj = _clean_project(project)
    from backend.diff_engine import detect_soft_errors

    db = SessionLocal()
    try:
        q = db.query(HttpLog).filter(HttpLog.project == clean_proj)
        if host:
            q = q.filter(HttpLog.host == host)
        logs = q.order_by(HttpLog.id.desc()).limit(max(1, min(limit, 2000))).all()
    finally:
        db.close()

    routes: Dict[str, List[Dict[str, Any]]] = {}
    for log in logs:
        path = (log.path or "/").split("?")[0]
        key = f"{(log.method or 'GET').upper()} {path}"
        routes.setdefault(key, []).append({
            "id": log.id,
            "status": log.status_code or 0,
            "len": len(log.response_body or ""),
            "dur": int(log.duration_ms or 0),
            "body": (log.response_body or "")[:4000],
            "url": log.url,
        })

    route_profiles: Dict[str, Any] = {}
    anomalies: List[Dict[str, Any]] = []
    for key, rows in routes.items():
        statuses: Dict[str, int] = {}
        lens: List[int] = []
        durs: List[int] = []
        for r in rows:
            statuses[str(r["status"])] = statuses.get(str(r["status"]), 0) + 1
            lens.append(r["len"])
            durs.append(r["dur"])
            soft = detect_soft_errors(r["status"], r["body"])
            if soft.get("is_soft_403") or soft.get("is_soft_404"):
                anomalies.append({
                    "route": key, "log_id": r["id"], "type": "soft_error",
                    "detail": soft, "url": r["url"],
                })
            if r["status"] >= 500:
                anomalies.append({
                    "route": key, "log_id": r["id"], "type": "server_error",
                    "detail": {"status": r["status"]}, "url": r["url"],
                })
        avg_len = int(sum(lens) / max(1, len(lens)))
        sorted_durs = sorted(durs)
        median_dur = sorted_durs[(len(sorted_durs) - 1) // 2] if sorted_durs else 0
        if lens and max(lens) > 0 and (max(lens) - min(lens)) / max(1, max(lens)) > 0.35:
            anomalies.append({
                "route": key, "log_id": rows[0]["id"], "type": "length_variance",
                "detail": {"min_len": min(lens), "max_len": max(lens), "samples": len(lens)},
            })
        if median_dur > 0 and max(durs) > median_dur * 4:
            anomalies.append({
                "route": key, "log_id": rows[0]["id"], "type": "timing_outlier",
                "detail": {"median_ms": median_dur, "max_ms": max(durs)},
            })
        route_profiles[key] = {
            "samples": len(rows),
            "statuses": statuses,
            "avg_len": avg_len,
            "min_len": min(lens) if lens else 0,
            "max_len": max(lens) if lens else 0,
            "median_ms": median_dur,
        }

    return {
        "project": clean_proj,
        "host": host or "",
        "routes_profiled": len(route_profiles),
        "logs_analyzed": len(logs),
        "route_profiles": route_profiles,
        "anomaly_count": len(anomalies),
        "anomalies": anomalies[:100],
    }


# ---------------------------------------------------------------------------
# Task executors (Phase 5)
# ---------------------------------------------------------------------------
async def _execute_task(task: Dict[str, Any], project: str) -> Dict[str, Any]:
    """Dispatches one claimed AgentTask to the matching in-process role worker."""
    role = str(task.get("role") or "").lower()
    inputs = task.get("inputs") or {}
    owner = task.get("lease_owner") or "worker"
    clean_proj = _clean_project(task.get("project") or project)
    task_id = task["task_id"]

    # Domain pack executors (network / ad / mobile / fw / ot)
    if ":" in role:
        _prefix = role.split(":", 1)[0]
        _dom_mods = {
            "net": "backend.domain_network",
            "ad": "backend.ad_graph",
            "mobile": "backend.mobile_static",
            "mobile_dyn": "backend.mobile_dynamic",
            "fw": "backend.firmware_pipeline",
            "ot": "backend.domain_ot",
        }
        if _prefix in _dom_mods:
            try:
                import importlib
                mod = importlib.import_module(_dom_mods[_prefix])
                res = await mod.execute_role(role=role, inputs=inputs, project=clean_proj, campaign_id=task.get("campaign_id", ""))
                return res if isinstance(res, dict) else {"status": "DONE", "result": res}
            except Exception as ex:
                return {"status": "FAILED", "role": role, "error": str(ex)}

    # Per-domain adaptive rate limiting for network-touching tasks
    domain = inputs.get("url") or inputs.get("host") or ""
    if domain:
        try:
            from backend.adaptive_limiter import get_domain_rate_limiter
            await get_domain_rate_limiter().acquire(domain)
        except Exception:
            pass

    if role.startswith("bizlogic:"):
        mutation = role.split(":", 1)[1].strip()
        from backend.workflow_executor import run_workflow_audit
        res = await run_workflow_audit(
            clean_proj,
            str(inputs.get("workflow_id") or ""),
            mutation,
            campaign_id=task.get("campaign_id", ""),
            fixture=inputs.get("fixture"),
        )
        return res

    if role.startswith("vuln:"):
        from backend.worker_swarm import CoverageCategoryWorker

        category = role.split(":", 1)[1].upper().strip()
        worker = CoverageCategoryWorker(
            target=inputs.get("url") or "",
            project=clean_proj,
            category=category,
            endpoint_id=inputs.get("endpoint_id"),
            claim_owner=owner,
        )
        report = await worker.run(mock_mode=False)
        details = report.get("details") or {}
        return {
            "status": report.get("status", "SUCCESS"),
            "worker_type": report.get("worker_type", "COVERAGE_CATEGORY"),
            "findings_found": report.get("findings_found", 0),
            "claimed": bool(details.get("claimed")),
            "cell_status": details.get("cell_status"),
            "category": category,
            "endpoint_id": inputs.get("endpoint_id"),
        }

    if role == "behavior":
        host = inputs.get("host")
        baseline = build_behavior_baseline(clean_proj, host=host)
        add_artifact(
            campaign_id=task["campaign_id"],
            kind="behavior_baseline",
            payload={
                "host": host,
                "routes_profiled": baseline["routes_profiled"],
                "anomaly_count": baseline["anomaly_count"],
                "anomalies": baseline["anomalies"][:25],
            },
            project=clean_proj,
            task_id=task_id,
        )
        return {
            "status": "DONE",
            "host": host,
            "routes_profiled": baseline["routes_profiled"],
            "anomalies": baseline["anomaly_count"],
        }

    if role == "feature_audit":
        url = inputs.get("url") or ""
        if not url and inputs.get("host") and inputs.get("path"):
            url = f"http://{inputs['host']}{inputs['path']}"
        if not url:
            return {"status": "NEEDS_DELEGATION", "reason": "feature has no URL; host sub-agent should analyze from feature graph"}
        from backend.cognitive_hexagon import audit_intent_router
        res = await audit_intent_router(
            target_url=url,
            vuln_focus="auto",
            project=clean_proj,
        )
        out: Dict[str, Any] = {
            "status": "DONE",
            "feature_key": inputs.get("feature_key"),
            "feature_kind": inputs.get("feature_kind"),
            "audit_summary": {
                k: res.get(k) for k in ("status", "engine", "vulnerable", "findings", "summary") if k in res
            },
        }
        try:
            from backend.business_logic_context import build_business_logic_context
            bl_hint = build_business_logic_context(
                clean_proj,
                feature_key=inputs.get("feature_key"),
                budget_tokens=400,
            )
            if isinstance(bl_hint, dict) and bl_hint.get("status") == "success":
                out["business_logic"] = bl_hint
        except Exception:
            pass
        return out

    if role == "verify":
        finding_id = inputs.get("finding_id")
        if not finding_id:
            return {"status": "SKIPPED", "reason": "missing finding_id"}
        from backend.cognitive_hexagon import verify_export_intent_router
        res = await verify_export_intent_router(
            finding_id=int(finding_id),
            format="verify",
            project=clean_proj,
        )
        return {"status": "DONE", "finding_id": finding_id, "verify": res}

    if role == "chain":
        from backend.exploit_chainer import synthesize_exploit_chains
        res = synthesize_exploit_chains(project=clean_proj)
        add_artifact(
            campaign_id=task["campaign_id"],
            kind="exploit_chains",
            payload=res if isinstance(res, dict) else {"raw": str(res)},
            project=clean_proj,
            task_id=task_id,
        )
        return {"status": "DONE", "chains": res}

    if role == "report":
        platform = str(inputs.get("platform") or "").strip().upper()
        if platform in ("NETWORK", "AD", "MOBILE", "FIRMWARE", "OT"):
            from backend.domain_coverage import domain_coverage_score
            from backend.database import EvidenceRecord
            db = SessionLocal()
            try:
                ev_ids = [r[0] for r in db.query(EvidenceRecord.evidence_id).filter(
                    EvidenceRecord.project == clean_proj).all()]
                findings_n = db.query(Finding).filter(Finding.evidence_id.in_(ev_ids)).count() if ev_ids else 0
                cov = domain_coverage_score(clean_proj, domain=platform)
            finally:
                db.close()
            summary = {
                "platform": platform,
                "coverage": cov,
                "findings_recorded": findings_n,
                "generated_at": _now_iso(),
            }
        else:
            from backend.coverage_matrix import coverage_score
            cov = coverage_score(clean_proj)
            db = SessionLocal()
            try:
                findings_n = (
                    db.query(Finding)
                    .join(HttpLog)
                    .filter(HttpLog.project == clean_proj)
                    .count()
                )
            finally:
                db.close()
            summary = {
                "coverage": cov,
                "findings_recorded": findings_n,
                "generated_at": _now_iso(),
            }
        add_artifact(
            campaign_id=task["campaign_id"],
            kind="engagement_report",
            payload=summary,
            project=clean_proj,
            task_id=task_id,
        )
        return {"status": "DONE", "summary": summary}

    return {"status": "NEEDS_DELEGATION", "reason": f"NO_IN_PROCESS_EXECUTOR:{role}",
            "note": f"No in-process executor for role '{role}'; available for host delegation."}


def _count_pending_vuln_tasks(campaign_id: str) -> int:
    db = SessionLocal()
    try:
        return (
            db.query(AgentTask)
            .filter(
                AgentTask.campaign_id == campaign_id,
                AgentTask.status == "PENDING",
                AgentTask.role.like("vuln:%"),
            )
            .count()
        )
    finally:
        db.close()


async def _worker_loop(
    campaign_id: str,
    project: str,
    worker_id: str,
    lease_seconds: int,
    budget_tasks: int,
    budget_counter: List[int],
) -> Dict[str, Any]:
    """One worker coroutine: claim -> execute -> complete until queue empty or budget hit."""
    processed = 0
    failed = 0
    while budget_counter[0] < budget_tasks:
        await _wait_if_paused(campaign_id)
        # Consume new operator steering notes before each claim (idempotent).
        try:
            apply_operator_steer(campaign_id, project)
        except Exception:
            pass
        task = claim_next_task(
            campaign_id=campaign_id,
            owner=worker_id,
            lease_seconds=lease_seconds,
        )
        if not task:
            break
        budget_counter[0] += 1
        processed += 1
        try:
            await _broadcast({
                "event": "task_started",
                "campaign_id": campaign_id,
                "task_id": task["task_id"],
                "role": task["role"],
                "worker": worker_id,
            })
            result = await _execute_task(task, project)
            res_status = str((result or {}).get("status", "")).upper()
            if res_status in ("NEEDS_DELEGATION", "NO_IN_PROCESS_EXECUTOR", "DEFERRED_FOR_DELEGATION"):
                # Hand the task to host sub-agents: keep it PENDING under the
                # delegate: prefix so delegation_block() surfaces it.
                deferred = defer_task(
                    task["task_id"],
                    reason=str((result or {}).get("reason") or res_status),
                    result=result or {},
                )
                await _broadcast({
                    "event": "task_delegated",
                    "campaign_id": campaign_id,
                    "task_id": task["task_id"],
                    "role": (deferred or {}).get("role", task["role"]),
                    "worker": worker_id,
                    "reason": str((result or {}).get("reason") or res_status),
                })
            elif res_status in ("FAILED", "ERROR"):
                failed += 1
                fail_task(
                    task["task_id"],
                    error=str((result or {}).get("error") or (result or {}).get("reason") or "task returned FAILED"),
                )
            else:
                complete_task(task["task_id"], result=result, status="DONE")
            await _broadcast({
                "event": "task_done",
                "campaign_id": campaign_id,
                "task_id": task["task_id"],
                "role": task["role"],
                "worker": worker_id,
                "result_status": result.get("status"),
            })
        except Exception as ex:
            failed += 1
            fail_task(task["task_id"], error=str(ex))
            await _broadcast({
                "event": "task_failed",
                "campaign_id": campaign_id,
                "task_id": task["task_id"],
                "role": task["role"],
                "worker": worker_id,
                "error": str(ex),
            })
    return {"worker": worker_id, "processed": processed, "failed": failed}


async def _run_worker_pool(
    campaign_id: str,
    project: str,
    concurrency: int,
    budget_tasks: int,
    lease_seconds: int = 180,
) -> Dict[str, Any]:
    workers = max(1, min(int(concurrency or 1), 8))
    budget_counter = [0]
    results = await asyncio.gather(
        *[
            _worker_loop(
                campaign_id, project, f"worker-{i + 1}",
                lease_seconds, budget_tasks, budget_counter,
            )
            for i in range(workers)
        ],
        return_exceptions=True,
    )
    processed = 0
    failed = 0
    for r in results:
        if isinstance(r, dict):
            processed += r.get("processed", 0)
            failed += r.get("failed", 0)
    return {"workers": workers, "processed": processed, "failed": failed, "budget_used": budget_counter[0]}


async def _verify_unverified_findings(campaign_id: str, project: str, limit: int = 20) -> Dict[str, Any]:
    """Phase 6: deterministic oracle verification for any finding created during the run."""
    from backend.cognitive_hexagon import verify_export_intent_router

    db = SessionLocal()
    try:
        rows = (
            db.query(Finding)
            .join(HttpLog)
            .filter(HttpLog.project == project)
            .order_by(Finding.id.desc())
            .limit(limit * 2)
            .all()
        )
        candidate_ids = [
            f.id for f in rows
            if (f.verification_status or "") != "VERIFIED_BY_ORACLE"
        ][:limit]
    finally:
        db.close()

    verified = 0
    errors = 0
    for fid in candidate_ids:
        try:
            res = await verify_export_intent_router(finding_id=fid, format="verify", project=project)
            if isinstance(res, dict) and str(res.get("verification_status", "")).upper() == "VERIFIED_BY_ORACLE":
                verified += 1
        except Exception:
            errors += 1
    return {"candidates": len(candidate_ids), "verified": verified, "errors": errors}


# ---------------------------------------------------------------------------
# Main 8-phase pipeline
# ---------------------------------------------------------------------------
async def _finish_domain_engagement(
    report: Dict[str, Any],
    campaign_id: str,
    target: str,
    clean_proj: str,
    eng_platform: str,
    goal: str,
    concurrency: int,
    budget_tasks: int,
    auto_verify: bool,
    start: float,
    campaign_target: str = "",
) -> Dict[str, Any]:
    """Planning -> worker pool -> verification -> reporting for non-web platforms."""
    # ---------------- PLANNING ----------------
    _set_phase(report, "PLANNING")
    db = SessionLocal()
    try:
        plan = plan_tasks(
            campaign_id=campaign_id,
            project=clean_proj,
            goal=goal,
            max_tasks=budget_tasks,
            db=db,
            platform=eng_platform,
            target=target,
        )
    except Exception as ex:
        plan = {"platform": eng_platform, "planned": 0, "created": 0, "total_tasks": 0, "error": str(ex)}
    finally:
        db.close()
    report["metrics"]["tasks_planned"] = plan.get("total_tasks", 0)
    report["plan_summary"] = plan
    add_artifact(campaign_id, "plan", plan, project=clean_proj)
    await _broadcast({"event": "phase", "campaign_id": campaign_id, "phase": "PLANNING",
                      "tasks": plan.get("total_tasks", 0)})
    try:
        steer_res = apply_operator_steer(campaign_id, clean_proj)
        if steer_res.get("tasks_boosted"):
            report["operator_steering"] = steer_res
    except Exception:
        pass

    # ---------------- WORKER POOL (with discovery-driven replanning) ----------------
    _set_phase(report, "WORKER_POOL")
    total_processed = 0
    total_failed = 0
    workers_used = 0
    rounds_meta: List[Dict[str, Any]] = []
    budget_remaining = max(1, int(budget_tasks or 1))
    for _round_idx in range(3):
        pool_res = await _run_worker_pool(
            campaign_id=campaign_id, project=clean_proj,
            concurrency=concurrency, budget_tasks=budget_remaining,
        )
        workers_used = max(workers_used, int(pool_res.get("workers", 0) or 0))
        total_processed += int(pool_res.get("processed", 0) or 0)
        total_failed += int(pool_res.get("failed", 0) or 0)
        budget_remaining = max(0, budget_remaining - int(pool_res.get("processed", 0) or 0))
        rounds_meta.append({
            "round": _round_idx + 1,
            "processed": pool_res.get("processed", 0),
            "failed": pool_res.get("failed", 0),
        })
        if budget_remaining <= 0:
            break
        try:
            disc = plan_discovered_targets(
                campaign_id=campaign_id, project=clean_proj,
                platform=eng_platform, target=target, max_tasks=budget_remaining,
            )
        except Exception as ex:
            disc = {"created": 0, "error": str(ex)}
        report["discovered_expansion"] = disc
        if not disc.get("created"):
            break
        _record_decision(
            report, "DISCOVERY_REPLAN",
            f"Discovery fan-out created {disc.get('created', 0)} task(s) for "
            f"{len(disc.get('hosts') or [])} host(s).",
        )
        await _broadcast({
            "event": "phase", "campaign_id": campaign_id, "phase": "DISCOVERY_REPLAN",
            "tasks_created": disc.get("created", 0),
        })

    pool_res = {
        "workers": workers_used,
        "processed": total_processed,
        "failed": total_failed,
        "budget_used": max(0, int(budget_tasks or 1) - budget_remaining),
        "rounds": rounds_meta,
    }
    report["worker_pool"] = pool_res
    _record_decision(
        report, "WORKER_POOL",
        f"{pool_res.get('workers', 0)} worker(s) processed {pool_res.get('processed', 0)} task(s), "
        f"{pool_res.get('failed', 0)} failed.",
    )

    # ---------------- VERIFICATION ----------------
    await _wait_if_paused(campaign_id)
    _set_phase(report, "VERIFICATION")
    vres = {"candidates": 0, "verified": 0, "inconclusive": 0}
    if auto_verify:
        try:
            from backend.oracles.registry import verify_finding
            from sqlalchemy import or_ as _or
            from backend.database import EvidenceRecord
            db = SessionLocal()
            try:
                ev_ids = [r[0] for r in db.query(EvidenceRecord.evidence_id).filter(EvidenceRecord.project == clean_proj).all()]
                if ev_ids:
                    cands = (
                        db.query(Finding)
                        .filter(Finding.evidence_id.in_(ev_ids))
                        .filter(Finding.verification_status != "VERIFIED_BY_ORACLE")
                        .order_by(Finding.id.desc())
                        .limit(100)
                        .all()
                    )
                    for f in cands:
                        vres["candidates"] += 1
                        r = verify_finding(finding_id=f.id, db=db)
                        if str(r.get("verdict", "")).upper().startswith("VERIFIED"):
                            vres["verified"] += 1
                        else:
                            vres["inconclusive"] += 1
            finally:
                db.close()
        except Exception as ex:
            vres["error"] = str(ex)
    report["verification"] = vres
    _record_decision(report, "VERIFICATION",
                     f"Verified {vres.get('verified', 0)} of {vres.get('candidates', 0)} domain finding(s).")

    # ---------------- REPORTING ----------------
    _set_phase(report, "REPORTING")
    findings_list: List[Dict[str, Any]] = []
    try:
        from sqlalchemy import or_ as _or
        from backend.database import EvidenceRecord
        from backend.domain_coverage import domain_coverage_score
        db = SessionLocal()
        try:
            ev_ids = [r[0] for r in db.query(EvidenceRecord.evidence_id).filter(EvidenceRecord.project == clean_proj).all()]
            log_ids = [r[0] for r in db.query(HttpLog.id).filter(HttpLog.project == clean_proj).all()]
            conds = []
            if ev_ids:
                conds.append(Finding.evidence_id.in_(ev_ids))
            if log_ids:
                conds.append(Finding.log_id.in_(log_ids))
            fq = db.query(Finding).filter(_or(*conds)).order_by(Finding.id.desc()).limit(100).all() if conds else []
            findings_list = [f.to_dict() for f in fq]
            dom_cov = domain_coverage_score(clean_proj, domain=eng_platform.upper())
        finally:
            db.close()
    except Exception as ex:
        dom_cov = {"error": str(ex)}
    verified_count = sum(1 for f in findings_list if f.get("verification_status") == "VERIFIED_BY_ORACLE")
    counts = task_counts(campaign_id)
    report["metrics"]["tasks_done"] = counts.get("by_status", {}).get("DONE", 0)
    report["metrics"]["tasks_failed"] = counts.get("by_status", {}).get("FAILED", 0)
    report["metrics"]["findings_recorded"] = len(findings_list)
    report["metrics"]["findings_oracle_verified"] = verified_count
    report["task_counts"] = counts
    report["findings"] = findings_list[:50]
    report["domain_coverage"] = dom_cov
    report["coverage"] = dom_cov
    report["residual_gaps"] = []
    report["report_summary"] = (
        f"{eng_platform.upper()} engagement on {target or clean_proj}: "
        f"{counts.get('total', 0)} task(s) ({counts.get('by_status', {}).get('DONE', 0)} done, "
        f"{counts.get('by_status', {}).get('FAILED', 0)} failed); {len(findings_list)} finding(s) "
        f"({verified_count} oracle-verified); coverage {dom_cov.get('coverage_percentage', 0)}% "
        f"({dom_cov.get('tested_cells', 0)}/{dom_cov.get('total_cells', 0)} cells)."
    )
    report["status"] = "COMPLETED"
    report["current_phase"] = "COMPLETED"
    report["completed_at"] = _now_iso()
    report["elapsed_seconds"] = round(time.time() - start, 2)
    _record_decision(report, "COMPLETED", report["report_summary"])
    _persist(report)
    await _broadcast({"event": "engagement_completed", "campaign_id": campaign_id,
                      "status": "COMPLETED", "metrics": report["metrics"]})
    return report


async def _execute_engagement(
    campaign_id: str,
    target: str,
    project: str,
    goal: str,
    concurrency: int,
    max_pages: int,
    max_depth: int,
    max_cells: int,
    budget_tasks: int,
    auto_verify: bool,
    max_steps: int,
    platform: str = "auto",
) -> Dict[str, Any]:
    start = time.time()
    report = ENGAGEMENT_REGISTRY.get(campaign_id) or _report_skeleton(campaign_id, target, project, goal)
    clean_proj = _clean_project(project)
    report["status"] = "RUNNING"
    _persist(report)

    try:
        # ---------------- Phase 0: classify target ----------------
        _set_phase(report, "TARGET_CLASSIFICATION")
        from backend.campaign_orchestrator import classify_target_input
        try:
            tinfo = classify_target_input(target) if target else {"category": "UNKNOWN"}
        except Exception as ex:
            tinfo = {"category": "UNKNOWN", "error": str(ex)}
        try:
            from backend.target_classifier import classify_target
            pclass = classify_target(target or "", platform=platform)
        except Exception:
            pclass = {"platform": "web", "mode": "web", "normalized": target or "", "reason": "fallback"}
        report["platform"] = pclass.get("platform", "web")
        report["platform_classification"] = pclass
        report["target_classification"] = tinfo
        _record_decision(
            report, "TARGET_CLASSIFICATION",
            f"Classified as {tinfo.get('category', 'UNKNOWN')} / platform {report['platform']}; strategy "
            f"{(tinfo.get('autonomous_strategy') or {}).get('decision_reason', 'default')}",
        )
        await _broadcast({"event": "phase", "campaign_id": campaign_id, "phase": "TARGET_CLASSIFICATION"})

        eng_platform = (report.get("platform") or "web").lower()
        is_domain_platform = eng_platform in ("network", "ad", "mobile", "firmware", "ot")

        # ---------------- Phase 0.5: capability preflight ----------------
        if is_domain_platform:
            _set_phase(report, "CAPABILITY_PREFLIGHT")
            try:
                from backend.tool_provisioner import ensure_capabilities
                cap_res = ensure_capabilities(eng_platform, project=clean_proj, campaign_id=campaign_id)
            except Exception as ex:
                cap_res = {"platform": eng_platform, "error": str(ex), "gaps": []}
            report["capability_plan"] = {
                "platform": cap_res.get("platform"),
                "total": cap_res.get("total", 0),
                "ready": cap_res.get("ready", 0),
                "gaps": cap_res.get("gaps", []),
                "fallback": cap_res.get("fallback", []),
            }
            _record_decision(
                report, "CAPABILITY_PREFLIGHT",
                f"{cap_res.get('ready', 0)}/{cap_res.get('total', 0)} capabilities ready; "
                f"{len(cap_res.get('gaps', []))} gap(s), {len(cap_res.get('fallback', []))} fallback.",
            )
            await _broadcast({"event": "phase", "campaign_id": campaign_id, "phase": "CAPABILITY_PREFLIGHT"})

            # Register engagement input for file/URI targets
            try:
                from backend.database import EngagementInput
                import hashlib as _hl, os as _os
                norm_t = pclass.get("normalized") or (target or "")
                in_path = norm_t if _os.path.exists(norm_t) else ""
                in_sha = ""
                if in_path:
                    with open(in_path, "rb") as _fh:
                        in_sha = _hl.sha256(_fh.read()).hexdigest()
                e_in = EngagementInput(
                    project=clean_proj, campaign_id=campaign_id,
                    input_type=pclass.get("mode", "") or eng_platform,
                    path_or_uri=target or "", sha256=in_sha,
                    size_bytes=(_os.path.getsize(in_path) if in_path else 0),
                    metadata_json=json.dumps(pclass),
                    scope_checked=True,
                )
                _db_in = SessionLocal()
                try:
                    _db_in.add(e_in); _db_in.commit()
                finally:
                    _db_in.close()
            except Exception:
                pass
            return await _finish_domain_engagement(
                report=report, campaign_id=campaign_id, target=target, clean_proj=clean_proj,
                eng_platform=eng_platform, goal=goal, concurrency=concurrency,
                budget_tasks=budget_tasks, auto_verify=auto_verify, start=start,
            )

        # ---------------- Phase 1: recon seeding ----------------
        if not is_domain_platform:
            _set_phase(report, "RECON_SEEDING")
        if target and target.strip():
            from backend.cognitive_hexagon import recon_intent_router
            recon_target, recon_mode, hops = target.strip(), "auto", 0
            while hops < 3:
                try:
                    res = await recon_intent_router(
                        target=recon_target,
                        mode=recon_mode,
                        project=clean_proj,
                        max_pages=max(1, min(int(max_pages or 15), 25)),
                        max_depth=max_depth,
                    )
                except Exception as ex:
                    res = {"status": "error", "message": str(ex)}
                na = res.get("next_action") or {}
                if na.get("tool") == "proxsynth_recon":
                    args = na.get("arguments", {})
                    recon_target = args.get("target") or recon_target
                    recon_mode = args.get("mode", "spider")
                    hops += 1
                    continue
                break
            _record_decision(report, "RECON_SEEDING", f"Recon completed with {hops} handoff hop(s).")

        # ---------------- Phase 2: surface model ----------------
        _set_phase(report, "SURFACE_MODEL")
        from backend.feature_graph_builder import build_feature_graph, get_feature_graph
        from backend.workflow_inferer import infer_workflow_state_machine
        from backend.attack_path import build_attack_path_graph

        surface: Dict[str, Any] = {}
        try:
            build_feature_graph(project=clean_proj)
            fg = get_feature_graph(project=clean_proj)
            surface["feature_graph"] = {
                "feature_count": fg.get("feature_count", 0),
                "edge_count": fg.get("edge_count", 0),
                "features": (fg.get("features") or [])[:100],
                "edges": (fg.get("edges") or [])[:100],
            }
        except Exception as ex:
            surface["feature_graph"] = {"error": str(ex)}
        try:
            from backend.workflow_inferer import sync_workflows
            from backend.business_logic_context import build_business_logic_context
            sync_res = sync_workflows(clean_proj) or {}
            bl_ctx = build_business_logic_context(clean_proj, budget_tokens=800) or {}
            bl_summary = bl_ctx.get("summary") or {}
            workflow_count = int(bl_summary.get("workflow_count") or sync_res.get("workflow_count") or 0)
            candidate_count = int(bl_summary.get("candidate_count") or sync_res.get("candidate_count") or 0)
            pending_count = int(bl_summary.get("pending_count") or 0)
            suggested_compact = []
            for sc in (bl_ctx.get("suggested_candidates") or [])[:5]:
                if not isinstance(sc, dict):
                    continue
                suggested_compact.append({
                    "workflow_id": sc.get("workflow_id") or "",
                    "candidate_id": sc.get("candidate_id") or "",
                    "mutation": sc.get("mutation") or "",
                    "title": sc.get("title") or "",
                    "priority": int(sc.get("priority") or 0),
                    "status": sc.get("status") or "PENDING",
                    "invariant": sc.get("invariant") or "",
                    "target_url": sc.get("target_url") or "",
                    "feature_key": sc.get("feature_key") or "",
                })
            surface["business_logic"] = {
                "workflow_count": workflow_count,
                "candidate_count": candidate_count,
                "pending_count": pending_count,
                "suggested_candidates": suggested_compact,
            }
            report["metrics"]["workflows_mapped"] = workflow_count
            report["metrics"]["bizlogic_candidates"] = candidate_count
        except Exception as ex:
            surface["business_logic"] = {"error": str(ex)}
        try:
            wf = infer_workflow_state_machine(project=clean_proj)
            surface["workflows"] = {
                "workflow_count": wf.get("workflow_count", 0),
                "workflows": (wf.get("workflows") or [])[:20],
                "test_candidates": (wf.get("test_candidates") or [])[:20],
            }
        except Exception as ex:
            surface["workflows"] = {"error": str(ex)}
        try:
            ap = build_attack_path_graph(project=clean_proj)
            surface["attack_path"] = {
                "total_nodes": ap.get("total_nodes", 0),
                "total_edges": ap.get("total_edges", 0),
                "total_chains": ap.get("total_chains", 0),
                "critical_chains": (ap.get("critical_chains") or [])[:10],
            }
        except Exception as ex:
            surface["attack_path"] = {"error": str(ex)}

        add_artifact(campaign_id, "surface_model", surface, project=clean_proj)
        report["metrics"]["features_mapped"] = surface.get("feature_graph", {}).get("feature_count", 0)
        report["metrics"]["workflows_inferred"] = surface.get("workflows", {}).get("workflow_count", 0)
        _record_decision(
            report, "SURFACE_MODEL",
            f"Mapped {report['metrics']['features_mapped']} feature(s), "
            f"{report['metrics']['workflows_inferred']} workflow(s).",
        )

        # ---------------- Phase 3: behavior baseline ----------------
        _set_phase(report, "BEHAVIOR_BASELINE")
        try:
            baseline = build_behavior_baseline(clean_proj)
        except Exception as ex:
            baseline = {"routes_profiled": 0, "anomaly_count": 0, "anomalies": [], "error": str(ex)}
        add_artifact(
            campaign_id, "behavior_baseline",
            {
                "routes_profiled": baseline.get("routes_profiled", 0),
                "logs_analyzed": baseline.get("logs_analyzed", 0),
                "anomaly_count": baseline.get("anomaly_count", 0),
                "anomalies": (baseline.get("anomalies") or [])[:50],
            },
            project=clean_proj,
        )
        report["behavior_anomalies"] = (baseline.get("anomalies") or [])[:50]
        report["metrics"]["behavior_anomalies"] = baseline.get("anomaly_count", 0)
        _record_decision(
            report, "BEHAVIOR_BASELINE",
            f"Profiled {baseline.get('routes_profiled', 0)} route(s), {baseline.get('anomaly_count', 0)} anomaly(ies).",
        )

        # ---------------- Phase 4: plan tasks ----------------
        _set_phase(report, "PLANNING")
        db = SessionLocal()
        try:
            plan = plan_tasks(
                campaign_id=campaign_id,
                project=clean_proj,
                goal=goal,
                max_cells=max_cells,
                max_tasks=budget_tasks,
                db=db,
            )
        finally:
            db.close()
        report["metrics"]["tasks_planned"] = plan.get("total_tasks", 0)
        report["plan_summary"] = plan
        add_artifact(campaign_id, "plan", plan, project=clean_proj)
        await _broadcast({
            "event": "phase", "campaign_id": campaign_id, "phase": "PLANNING",
            "tasks": plan.get("total_tasks", 0),
        })
        try:
            steer_res = apply_operator_steer(campaign_id, clean_proj)
            if steer_res.get("tasks_boosted"):
                report["operator_steering"] = steer_res
        except Exception:
            pass

        # ---------------- Phase 5: parallel worker pool ----------------
        _set_phase(report, "WORKER_POOL")
        pool_res = await _run_worker_pool(
            campaign_id=campaign_id,
            project=clean_proj,
            concurrency=concurrency,
            budget_tasks=budget_tasks,
        )
        report["worker_pool"] = pool_res
        _record_decision(
            report, "WORKER_POOL",
            f"{pool_res.get('workers', 0)} worker(s) processed {pool_res.get('processed', 0)} task(s), "
            f"{pool_res.get('failed', 0)} failed.",
        )

        # Overflow drain: if the task budget was exhausted while coverage-cell tasks remain,
        # hand the remaining open matrix cells to the coverage swarm (atomic cell claims).
        leftover_vuln = _count_pending_vuln_tasks(campaign_id)
        if leftover_vuln > 0 and pool_res.get("budget_used", 0) >= budget_tasks:
            try:
                from backend.worker_swarm import run_coverage_swarm
                cov_res = await run_coverage_swarm(
                    project=clean_proj,
                    concurrency=concurrency,
                    max_cells=min(leftover_vuln, max_cells),
                )
                report["coverage_swarm"] = {
                    "cells_targeted": cov_res.get("cells_targeted", 0),
                    "claimed_count": cov_res.get("claimed_count", 0),
                    "executed_count": cov_res.get("executed_count", 0),
                }
                _record_decision(
                    report, "COVERAGE_SWARM",
                    f"Budget exhausted; coverage swarm audited {cov_res.get('claimed_count', 0)} open cell(s).",
                )
            except Exception as ex:
                report["coverage_swarm"] = {"error": str(ex)}

        # ---------------- Phase 6: verification pass ----------------
        await _wait_if_paused(campaign_id)
        _set_phase(report, "VERIFICATION")
        if auto_verify:
            verify_res = await _verify_unverified_findings(campaign_id, clean_proj, limit=20)
        else:
            verify_res = {"candidates": 0, "verified": 0, "errors": 0, "skipped": True}
        report["verification"] = verify_res
        _record_decision(
            report, "VERIFICATION",
            f"Verified {verify_res.get('verified', 0)} of {verify_res.get('candidates', 0)} candidate finding(s).",
        )

        # ---------------- Phase 7: chain + report aggregation ----------------
        _set_phase(report, "REPORTING")
        chains: List[Any] = []
        try:
            from backend.exploit_chainer import synthesize_exploit_chains
            ch_res = synthesize_exploit_chains(project=clean_proj)
            if isinstance(ch_res, dict):
                chains = ch_res.get("chains") or ch_res.get("exploit_chains") or []
                report["chain_synthesis"] = ch_res
            else:
                chains = ch_res if isinstance(ch_res, list) else []
        except Exception as ex:
            report["chain_synthesis"] = {"error": str(ex)}
        report["chains"] = chains

        # Refresh metrics from DB
        db = SessionLocal()
        try:
            endpoints_mapped = (
                db.query(TargetEndpoint)
                .join(TargetAsset)
                .filter(TargetAsset.project == clean_proj)
                .count()
            )
            from backend.graph_builder import project_findings
            findings = project_findings(db, clean_proj)[:100]
            findings_list = [f.to_dict() for f in findings]
        finally:
            db.close()
        verified_count = sum(
            1 for f in findings_list
            if isinstance(f, dict) and (
                f.get("verification_status") == "VERIFIED_BY_ORACLE"
                or "[ORACLE VERDICT: VERIFIED" in str(f.get("evidence", ""))
            )
        )
        counts = task_counts(campaign_id)
        report["metrics"]["endpoints_mapped"] = endpoints_mapped
        report["metrics"]["tasks_done"] = counts.get("by_status", {}).get("DONE", 0)
        report["metrics"]["tasks_failed"] = counts.get("by_status", {}).get("FAILED", 0)
        report["metrics"]["findings_recorded"] = len(findings_list)
        report["metrics"]["findings_oracle_verified"] = verified_count
        report["task_counts"] = counts
        report["findings"] = findings_list[:50]

        try:
            from backend.coverage_matrix import coverage_score
            cov = coverage_score(clean_proj)
        except Exception:
            cov = {}
        try:
            from backend.cognitive_hexagon import _residual_coverage_gaps
            gaps = _residual_coverage_gaps(clean_proj)
        except Exception:
            gaps = {"open_gaps": []}
        report["coverage"] = cov
        report["residual_gaps"] = gaps.get("open_gaps", [])

        try:
            from backend.workflow_inferer import list_workflows
            wfs = list_workflows(clean_proj) or []
            status_counts: Dict[str, int] = {}
            confirmed: List[Dict[str, Any]] = []
            for wf_row in wfs:
                if not isinstance(wf_row, dict):
                    continue
                wf_id_val = str(wf_row.get("workflow_id") or "")
                for cand_row in wf_row.get("candidates") or []:
                    if not isinstance(cand_row, dict):
                        continue
                    st = str(cand_row.get("status") or "PENDING").strip().upper()
                    status_counts[st] = status_counts.get(st, 0) + 1
                    if st == "CONFIRMED" and len(confirmed) < 20:
                        confirmed.append({
                            "workflow_id": cand_row.get("workflow_id") or wf_id_val,
                            "mutation": cand_row.get("mutation") or "",
                            "title": cand_row.get("title") or "",
                            "verdict": cand_row.get("verdict"),
                            "finding_id": cand_row.get("finding_id"),
                            "evidence_id": cand_row.get("evidence_id"),
                        })
            report["business_logic_summary"] = {
                "workflow_count": len(wfs),
                "candidate_counts_by_status": status_counts,
                "confirmed_candidates": confirmed[:20],
            }
        except Exception as ex:
            report["business_logic_summary"] = {"error": str(ex)}

        report["report_summary"] = (
            f"Engagement on {target or clean_proj}: mapped {endpoints_mapped} endpoint(s) and "
            f"{report['metrics']['features_mapped']} feature(s); {counts.get('total', 0)} task(s) "
            f"({counts.get('by_status', {}).get('DONE', 0)} done, {counts.get('by_status', {}).get('FAILED', 0)} failed); "
            f"{len(findings_list)} finding(s) ({verified_count} oracle-verified), "
            f"{len(chains)} exploit chain(s), {len(report['residual_gaps'])} residual gap(s)."
        )
        report["status"] = "COMPLETED"
        report["current_phase"] = "COMPLETED"
        report["completed_at"] = _now_iso()
        report["elapsed_seconds"] = round(time.time() - start, 2)
        _record_decision(report, "COMPLETED", report["report_summary"])
        _persist(report)
        await _broadcast({
            "event": "engagement_completed",
            "campaign_id": campaign_id,
            "status": "COMPLETED",
            "metrics": report["metrics"],
        })
        return report

    except Exception as ex:
        report["status"] = "FAILED"
        report["error"] = str(ex)
        report["completed_at"] = _now_iso()
        report["elapsed_seconds"] = round(time.time() - start, 2)
        report["current_phase"] = "FAILED"
        _persist(report)
        return report
    finally:
        _ENGAGEMENT_ASYNCIO.pop(campaign_id, None)


async def run_engagement(
    target: str,
    project: str = "default",
    goal: str = "full_coverage",
    concurrency: int = 4,
    max_pages: int = 25,
    max_depth: int = 2,
    max_cells: int = 40,
    budget_tasks: int = 80,
    wait_for_completion: bool = False,
    campaign_id: Optional[str] = None,
    auto_verify: bool = True,
    max_steps: int = 20,
    platform: str = "auto",
) -> Dict[str, Any]:
    """Starts an autonomous engagement. Returns immediately unless wait_for_completion=True."""
    clean_proj = _clean_project(project)
    cid = campaign_id or f"eng_{uuid.uuid4().hex[:10]}"
    report = ENGAGEMENT_REGISTRY.get(cid) or _report_skeleton(cid, target, clean_proj, goal)
    report["status"] = "RUNNING"
    report["target_input"] = target or report.get("target_input", "")
    if (platform or "auto").strip().lower() != "auto" or not report.get("platform"):
        try:
            from backend.target_classifier import classify_target
            pc = classify_target(target or "", platform=platform)
            report["platform"] = pc.get("platform", report.get("platform", "web"))
            report["platform_classification"] = pc
        except Exception:
            report.setdefault("platform", "web")
    ENGAGEMENT_REGISTRY[cid] = report
    _persist(report)

    coro = _execute_engagement(
        campaign_id=cid,
        target=target,
        project=clean_proj,
        goal=goal,
        concurrency=concurrency,
        max_pages=max_pages,
        max_depth=max_depth,
        max_cells=max_cells,
        budget_tasks=budget_tasks,
        auto_verify=auto_verify,
        max_steps=max_steps,
        platform=platform,
    )
    if wait_for_completion:
        return await coro

    task = asyncio.create_task(coro)
    _ENGAGEMENT_ASYNCIO[cid] = task
    return {
        "status": "RUNNING",
        "campaign_id": cid,
        "project": clean_proj,
        "target_input": target,
        "goal": goal,
        "current_phase": "QUEUED",
        "status_resource": f"resource://campaigns/{cid}/status",
        "poll_with": {
            "tool": "proxsynth_autonomous_step",
            "arguments": {"action": "engagement_status", "campaign_id": cid},
        },
        "resume_with": {
            "tool": "proxsynth_autonomous_step",
            "arguments": {"action": "resume", "campaign_id": cid},
        },
    }


def get_engagement_status(campaign_id: str) -> Dict[str, Any]:
    """Returns live or persisted engagement state plus task graph counts."""
    cid = (campaign_id or "").strip()
    if not cid:
        return {"status": "error", "message": "campaign_id is required."}

    report = ENGAGEMENT_REGISTRY.get(cid)
    if report is None:
        db = SessionLocal()
        try:
            from backend.database import CampaignRecord
            rec = db.query(CampaignRecord).filter(CampaignRecord.campaign_id == cid).first()
            if rec:
                try:
                    report = json.loads(rec.report_json) if rec.report_json else {}
                except Exception:
                    report = {}
                report.setdefault("campaign_id", cid)
                report.setdefault("status", rec.status)
                report.setdefault("current_phase", rec.current_phase)
                report.setdefault("project", rec.project)
                report.setdefault("target_input", rec.target_input)
            else:
                report = None
        finally:
            db.close()

    if report is None:
        return {"status": "not_found", "campaign_id": cid, "message": "No engagement found for this campaign_id."}

    counts = task_counts(cid)
    pending_delegate = delegation_block(cid, limit=10) if counts.get("by_status", {}).get("PENDING", 0) > 0 else []
    return {
        "status": report.get("status", "UNKNOWN"),
        "campaign_id": cid,
        "project": report.get("project", "default"),
        "platform": report.get("platform", "web"),
        "platform_classification": report.get("platform_classification", {}),
        "capability_plan": report.get("capability_plan", {}),
        "domain_coverage": report.get("domain_coverage", {}),
        "target_input": report.get("target_input", ""),
        "goal": report.get("goal", "full_coverage"),
        "current_phase": report.get("current_phase", ""),
        "phases_executed": report.get("phases_executed", []),
        "elapsed_seconds": report.get("elapsed_seconds", 0),
        "metrics": report.get("metrics", {}),
        "task_counts": counts,
        "plan_summary": report.get("plan_summary", {}),
        "behavior_anomalies": report.get("behavior_anomalies", [])[:10],
        "findings": report.get("findings", [])[:20],
        "chains_count": len(report.get("chains") or []),
        "residual_gaps": report.get("residual_gaps", []),
        "report_summary": report.get("report_summary", ""),
        "error": report.get("error"),
        "delegate": pending_delegate,
        "artifacts": [
            {"kind": a.get("kind"), "task_id": a.get("task_id"), "created_at": a.get("created_at")}
            for a in list_artifacts(cid, limit=20)
        ],
        "next_action": (
            {"tool": "proxsynth_verify_and_export", "arguments": {"format": "sarif", "project": report.get("project", "default")}}
            if report.get("status") == "COMPLETED"
            else {"tool": "proxsynth_autonomous_step", "arguments": {"action": "engagement_status", "campaign_id": cid}}
        ),
    }


def list_engagements(project: Optional[str] = None) -> Dict[str, Any]:
    """Lists live and persisted engagements."""
    items: Dict[str, Dict[str, Any]] = {}
    clean_proj = _clean_project(project) if project else None
    for cid, rep in ENGAGEMENT_REGISTRY.items():
        if clean_proj and (rep.get("project") or "default").lower() != clean_proj:
            continue
        items[cid] = {
            "campaign_id": cid,
            "project": rep.get("project", "default"),
            "status": rep.get("status"),
            "current_phase": rep.get("current_phase"),
            "target_input": rep.get("target_input", ""),
            "started_at": rep.get("started_at"),
        }
    try:
        from backend.database import CampaignRecord
        db = SessionLocal()
        try:
            q = db.query(CampaignRecord).order_by(CampaignRecord.id.desc()).limit(50)
            if clean_proj:
                q = q.filter(CampaignRecord.project == clean_proj)
            for rec in q.all():
                if rec.campaign_id in items:
                    continue
                rep = {}
                try:
                    rep = json.loads(rec.report_json) if rec.report_json else {}
                except Exception:
                    rep = {}
                if rep.get("kind") not in (None, "engagement"):
                    continue
                items[rec.campaign_id] = {
                    "campaign_id": rec.campaign_id,
                    "project": rec.project,
                    "status": rec.status,
                    "current_phase": rec.current_phase,
                    "target_input": rec.target_input,
                    "started_at": rec.started_at,
                }
        finally:
            db.close()
    except Exception:
        pass
    ordered = sorted(items.values(), key=lambda x: x.get("started_at") or "", reverse=True)
    return {"total": len(ordered), "engagements": ordered}


async def resume_engagement(
    campaign_id: str,
    concurrency: int = 4,
    budget_tasks: int = 80,
    wait_for_completion: bool = False,
) -> Dict[str, Any]:
    """Resumes a paused/failed/interrupted engagement from its durable task graph."""
    cid = (campaign_id or "").strip()
    if not cid:
        return {"status": "error", "message": "campaign_id is required."}
    if cid in PAUSED_ENGAGEMENTS:
        PAUSED_ENGAGEMENTS.discard(cid)
        report = ENGAGEMENT_REGISTRY.get(cid)
        if report is not None and _ENGAGEMENT_ASYNCIO.get(cid) is not None and not _ENGAGEMENT_ASYNCIO[cid].done():
            report["status"] = "RUNNING"
            report.pop("paused_at", None)
            _persist(report)
            return {"status": "RESUMED", "campaign_id": cid, "resumed_from": "PAUSED"}
    existing = _ENGAGEMENT_ASYNCIO.get(cid)
    if existing is not None and not existing.done():
        return {"status": "ALREADY_RUNNING", "campaign_id": cid}

    report = ENGAGEMENT_REGISTRY.get(cid)
    resumed_platform = "auto"
    if report is None:
        status = get_engagement_status(cid)
        if status.get("status") == "not_found":
            return status
        report = _report_skeleton(
            cid, status.get("target_input", ""), status.get("project", "default"),
            status.get("goal", "full_coverage"),
        )
        report["status"] = status.get("status", "RUNNING")
        report["phases_executed"] = status.get("phases_executed", [])
        if status.get("platform"):
            report["platform"] = status.get("platform")
            report["platform_classification"] = status.get("platform_classification", {})
        if status.get("capability_plan"):
            report["capability_plan"] = status.get("capability_plan", {})
        ENGAGEMENT_REGISTRY[cid] = report
    resumed_platform = (report.get("platform") or "auto") or "auto"

    # Reset stale RUNNING leases from a dead process and retry non-terminal failed tasks.
    requeue_expired(0)
    report["status"] = "RUNNING"
    _persist(report)
    coro = _execute_engagement(
        campaign_id=cid,
        target=report.get("target_input", ""),
        project=report.get("project", "default"),
        goal=report.get("goal", "full_coverage"),
        concurrency=concurrency,
        max_pages=25,
        max_depth=2,
        max_cells=40,
        budget_tasks=budget_tasks,
        auto_verify=True,
        max_steps=20,
        platform=resumed_platform,
    )
    if wait_for_completion:
        return await coro
    task = asyncio.create_task(coro)
    _ENGAGEMENT_ASYNCIO[cid] = task
    return {
        "status": "RESUMED",
        "campaign_id": cid,
        "task_counts": task_counts(cid),
        "poll_with": {"tool": "proxsynth_autonomous_step", "arguments": {"action": "engagement_status", "campaign_id": cid}},
    }


def pause_engagement(campaign_id: str) -> Dict[str, Any]:
    """Pauses an active engagement: workers idle until resume or cancel."""
    cid = (campaign_id or "").strip()
    if not cid:
        return {"status": "error", "message": "campaign_id is required."}
    PAUSED_ENGAGEMENTS.add(cid)
    report = ENGAGEMENT_REGISTRY.get(cid)
    if report is not None:
        report["status"] = "PAUSED"
        report["paused_at"] = _now_iso()
        _persist(report)
    return {"status": "PAUSED", "campaign_id": cid}


def steer_engagement(campaign_id: str, note: str, project: Optional[str] = None, actor: str = "operator") -> Dict[str, Any]:
    """Appends an operator steering note to the engagement blackboard (AgentArtifact)."""
    cid = (campaign_id or "").strip()
    text = (note or "").strip()
    if not cid:
        return {"status": "error", "message": "campaign_id is required."}
    if not text:
        return {"status": "error", "message": "note is required."}
    report = ENGAGEMENT_REGISTRY.get(cid) or {}
    proj = _clean_project(project or report.get("project") or "default")
    art = add_artifact(
        campaign_id=cid,
        kind="operator_note",
        payload={"note": text[:4000], "actor": actor, "source": "operator"},
        project=proj,
    )
    if report:
        notes = report.setdefault("operator_notes", [])
        notes.append({"note": text[:4000], "actor": actor, "created_at": _now_iso()})
        _persist(report)
    try:
        from backend.audit_log import append_entry
        append_entry(proj, "OPERATOR", actor, "STEERING_NOTE", "engagement", cid, {"note": text[:500]})
    except Exception:
        pass
    return {"status": "success", "campaign_id": cid, "artifact": art}


async def cancel_engagement(campaign_id: str) -> Dict[str, Any]:
    cid = (campaign_id or "").strip()
    if not cid:
        return {"status": "error", "message": "campaign_id is required."}
    PAUSED_ENGAGEMENTS.discard(cid)
    cancelled_tasks = cancel_campaign_tasks(cid)
    live = _ENGAGEMENT_ASYNCIO.pop(cid, None)
    cancelled_runner = False
    if live is not None and not live.done():
        live.cancel()
        cancelled_runner = True
    report = ENGAGEMENT_REGISTRY.get(cid)
    if report is not None:
        report["status"] = "CANCELLED"
        report["current_phase"] = "CANCELLED"
        report["completed_at"] = _now_iso()
        _persist(report)
    return {
        "status": "CANCELLED",
        "campaign_id": cid,
        "tasks_cancelled": cancelled_tasks,
        "runner_cancelled": cancelled_runner,
    }


def get_engagement_delegation(campaign_id: str, limit: int = 25) -> Dict[str, Any]:
    cid = (campaign_id or "").strip()
    if not cid:
        return {"status": "error", "message": "campaign_id is required."}
    blocks = delegation_block(cid, limit=limit)
    return {
        "status": "success",
        "campaign_id": cid,
        "delegate": blocks,
        "total_pending": len(blocks),
        "complete_with": {
            "tool": "proxsynth_autonomous_step",
            "arguments": {"action": "complete_task", "task_id": "<task_id>", "result": {}},
        },
    }


async def complete_delegated_task(
    task_id: str,
    result: Optional[Dict[str, Any]] = None,
    status: str = "DONE",
) -> Dict[str, Any]:
    """Host sub-agent reports back the result of a delegated task."""
    tid = (task_id or "").strip()
    if not tid:
        return {"status": "error", "message": "task_id is required."}
    row = complete_task(tid, result=result or {}, status=status)
    if row is None:
        return {"status": "not_found", "task_id": tid}
    return {"status": "success", "task": row}
