"""
PROXSYNTH - Distributed Multi-Agent Swarm Worker Pool
Orchestrates parallel crawling, targeted fuzzing, and security audits
across enterprise targets and speculative routes using an asynchronous Worker Pool Pattern.
"""

import asyncio
import logging
import time
import uuid
from datetime import datetime
from typing import Dict, Any, List, Optional
import urllib.parse

from backend.adaptive_limiter import get_domain_rate_limiter, AdaptiveDomainRateLimiter

logger = logging.getLogger("proxsynth.worker_swarm")


class WorkerSwarm:
    """
    Asynchronous Worker Pool for concurrent security audits and crawling.
    Distributes endpoints/targets across N parallel worker tasks with shared state deduplication.
    """

    def __init__(
        self,
        targets: List[str],
        project: str = "default",
        concurrency: int = 3,
        goal: str = "high_risk_vulnerabilities",
        max_depth: int = 2
    ):
        self.targets = list(dict.fromkeys([t.strip() for t in targets if t and t.strip()]))
        self.project = (project or "default").strip().lower()
        self.concurrency = max(1, min(concurrency, 10))
        self.goal = goal
        self.max_depth = max_depth
        self.swarm_id = f"swarm_{uuid.uuid4().hex[:8]}"

        self.task_queue: asyncio.Queue = asyncio.Queue()
        for t in self.targets:
            self.task_queue.put_nowait(t)

        self.processed_targets: List[str] = []
        self.worker_reports: List[Dict[str, Any]] = []
        self._lock = asyncio.Lock()
        self.active_workers: int = 0
        self.is_running: bool = False
        self.rate_limiter: AdaptiveDomainRateLimiter = get_domain_rate_limiter()

    async def _emit_telemetry(self, worker_id: int, message: str, level: str = "INFO"):
        """Broadcasts worker status to WebSocket terminal."""
        timestamp = datetime.now().strftime("%H:%M:%S")
        log_line = f"[{timestamp}] [SWARM:{self.swarm_id}] [WORKER_{worker_id}] [{level}] {message}"
        logger.info(log_line)
        try:
            from backend.app import ws_manager
            await ws_manager.broadcast({
                "type": "TERMINAL_STREAM",
                "data": {
                    "source": "worker_swarm",
                    "swarm_id": self.swarm_id,
                    "worker_id": worker_id,
                    "project": self.project,
                    "message": message,
                    "level": level,
                    "timestamp": timestamp
                }
            })
        except Exception:
            pass

    async def _worker_loop(self, worker_id: int, mock_mode: bool = False):
        """Worker task consuming targets from queue."""
        await self._emit_telemetry(worker_id, f"Worker {worker_id} initialized and standing by.")
        while not self.task_queue.empty():
            try:
                target = self.task_queue.get_nowait()
            except asyncio.QueueEmpty:
                break

            await self._emit_telemetry(worker_id, f"Auditing target: {target}")
            start_t = time.time()
            findings_found = 0
            status = "SUCCESS"

            # Per-domain rate-limit throttling
            target_domain = target
            if "://" in target:
                try:
                    target_domain = urllib.parse.urlparse(target).netloc
                except Exception:
                    target_domain = target
            await self.rate_limiter.acquire(target_domain)

            if mock_mode:
                await asyncio.sleep(0.01)
                findings_found = 1 if "admin" in target else 0
            else:
                try:
                    from backend.autopilot_engine import AutonomousAutoPilot
                    pilot = AutonomousAutoPilot(
                        target=target,
                        project=self.project,
                        goal=self.goal,
                        max_depth=self.max_depth,
                        auto_exploit=True
                    )
                    res = await pilot.run()
                    findings_found = res.get("confirmed_findings", 0)
                except Exception as ex:
                    status = f"ERROR: {str(ex)}"
                    logger.debug(f"Worker {worker_id} error auditing {target}: {ex}")

            duration_s = round(time.time() - start_t, 2)
            report = {
                "worker_id": worker_id,
                "target": target,
                "duration_seconds": duration_s,
                "findings_found": findings_found,
                "status": status
            }

            async with self._lock:
                self.processed_targets.append(target)
                self.worker_reports.append(report)

            self.task_queue.task_done()
            await self._emit_telemetry(
                worker_id,
                f"Finished target: {target} ({findings_found} findings, {duration_s}s)"
            )

        await self._emit_telemetry(worker_id, f"Worker {worker_id} finished all queued tasks.")

    async def run(self, mock_mode: bool = False) -> Dict[str, Any]:
        """Launches the swarm worker pool and waits for queue completion."""
        self.is_running = True
        start_time = time.time()
        workers = [
            asyncio.create_task(self._worker_loop(worker_id=i + 1, mock_mode=mock_mode))
            for i in range(min(self.concurrency, len(self.targets) or 1))
        ]

        await asyncio.gather(*workers, return_exceptions=True)
        self.is_running = False
        total_duration = round(time.time() - start_time, 2)

        total_findings = sum(r.get("findings_found", 0) for r in self.worker_reports)

        return {
            "status": "COMPLETED",
            "swarm_id": self.swarm_id,
            "project": self.project,
            "concurrency": self.concurrency,
            "total_targets": len(self.targets),
            "processed_count": len(self.processed_targets),
            "processed_targets": self.processed_targets,
            "total_findings": total_findings,
            "total_duration_seconds": total_duration,
            "worker_reports": self.worker_reports
        }


def aggregate_swarm_results(reports: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Pure aggregation over worker report dictionaries. Summarizes findings,
    per-worker-type outcomes, per-target counts, and errors across a swarm run.
    """
    reports = reports or []
    by_status: Dict[str, int] = {}
    by_worker_type: Dict[str, Dict[str, Any]] = {}
    by_target: Dict[str, int] = {}
    errors: List[str] = []
    total_findings = 0
    total_duration = 0.0

    for r in reports:
        status = str(r.get("status", "UNKNOWN"))
        by_status[status] = by_status.get(status, 0) + 1
        wtype = str(r.get("worker_type", "AUTOPILOT"))
        wf = int(r.get("findings_found", 0) or 0)
        total_findings += wf
        dur = float(r.get("duration_seconds", 0) or 0)
        total_duration += dur
        slug = by_worker_type.setdefault(wtype, {"workers": 0, "findings_found": 0, "duration_seconds": 0.0})
        slug["workers"] += 1
        slug["findings_found"] += wf
        slug["duration_seconds"] = round(slug["duration_seconds"] + dur, 2)
        target = str(r.get("target", ""))
        if target:
            by_target[target] = by_target.get(target, 0) + wf
        if status.startswith("ERROR"):
            errors.append(f"{wtype}@{target}: {status}")

    top_targets = sorted(
        [{"target": t, "findings_found": c} for t, c in by_target.items()],
        key=lambda x: (-x["findings_found"], x["target"])
    )

    return {
        "total_workers": len(reports),
        "total_findings": total_findings,
        "total_duration_seconds": round(total_duration, 2),
        "by_status": by_status,
        "by_worker_type": by_worker_type,
        "by_target": top_targets,
        "error_count": len(errors),
        "errors": errors,
        "has_findings": total_findings > 0,
    }


class _SpecializedWorker:
    """Base class for specialized swarm workers operating on a single target."""

    worker_type = "GENERIC"

    def __init__(self, target: str, project: str = "default", **kwargs):
        self.target = target
        self.project = (project or "default").strip().lower()
        self.kwargs = kwargs

    async def run(self, mock_mode: bool = False) -> Dict[str, Any]:
        start = time.time()
        status = "SUCCESS"
        findings_found = 0
        details: Dict[str, Any] = {}
        try:
            if mock_mode:
                await asyncio.sleep(0.01)
                findings_found = 1 if "admin" in self.target else 0
                details = {"mock": True}
            else:
                result = await self._execute()
                findings_found = int(result.get("findings_found", 0) or 0)
                details = result.get("details", {})
                status = result.get("status", "SUCCESS")
        except Exception as ex:
            status = f"ERROR: {str(ex)}"
            details = {"error": str(ex)}
            logger.debug(f"{self.worker_type} worker failed on {self.target}: {ex}")
        return {
            "worker_id": 0,
            "worker_type": self.worker_type,
            "target": self.target,
            "duration_seconds": round(time.time() - start, 2),
            "findings_found": findings_found,
            "status": status,
            "details": details,
        }

    async def _execute(self) -> Dict[str, Any]:
        return {"findings_found": 0, "status": "SUCCESS", "details": {}}


class WafBypassWorker(_SpecializedWorker):
    """Probes a target with adaptive WAF-aware evasion variants for a vuln type."""
    worker_type = "WAF_BYPASS"

    async def _execute(self) -> Dict[str, Any]:
        from backend.waf_mutator import (
            analyze_waf_response, select_bypass_strategy, record_bypass_outcome,
            get_waf_profile, generate_evasion_headers,
        )
        from backend.fuzzer import generate_waf_evasion_variants

        url = self.target
        payload = self.kwargs.get("payload", "' OR 1=1--")
        vuln_type = (self.kwargs.get("vuln_type") or "SQLI").upper()
        host = urllib.parse.urlparse(url).netloc.lower() if "://" in url else url.lower()

        profile = get_waf_profile(project=self.project, host=host)
        strategies = select_bypass_strategy(profile, vuln_type=vuln_type, top_k=5)
        variants = generate_waf_evasion_variants(
            payload, strategy=",".join(strategies) if strategies else None, vuln_type=vuln_type
        )

        bypasses: List[Dict[str, Any]] = []
        vendor = (profile or {}).get("vendor") or "UNKNOWN"
        if not self.kwargs.get("dry_run", False) and url.startswith(("http://", "https://")):
            from backend.scope_policy import check_outbound_scope
            _scope_ok, _scope_reason = await check_outbound_scope(self.project, url)
            if not _scope_ok:
                return {
                    "status": "OUT_OF_SCOPE",
                    "findings_found": 0,
                    "details": {"reason": _scope_reason, "vendor": vendor},
                }
            import httpx
            headers = generate_evasion_headers()
            async with httpx.AsyncClient(verify=False, follow_redirects=False, timeout=8.0) as client:
                for variant in variants:
                    strat = (variant.get("strategy") or variant.get("type") or "UNKNOWN").upper()
                    try:
                        resp = await client.get(url, headers={**headers, **(variant.get("headers") or {})})
                        analysis = analyze_waf_response(resp.status_code, dict(resp.headers), resp.text[:2000])
                        if analysis.get("vendors"):
                            vendor = analysis["vendors"][0]["vendor"]
                        ok = resp.status_code < 400
                        if strat not in ("HEADER_SPOOF", "GATEWAY_HEADER_BYPASS"):
                            record_bypass_outcome(self.project, host, vendor, vuln_type, strat, ok)
                        if ok:
                            bypasses.append({"strategy": strat, "status": resp.status_code, "type": variant.get("type")})
                            break
                    except Exception:
                        if strat not in ("HEADER_SPOOF", "GATEWAY_HEADER_BYPASS"):
                            record_bypass_outcome(self.project, host, vendor, vuln_type, strat, False)
        else:
            bypasses = [{"strategy": v.get("strategy"), "type": v.get("type")} for v in variants[:3]]

        return {
            "status": "SUCCESS",
            "findings_found": len(bypasses),
            "details": {"vendor": vendor, "strategies_tried": strategies, "bypasses": bypasses},
        }


class BusinessLogicWorker(_SpecializedWorker):
    """Runs workflow-aware business logic, numeric boundary, and state-machine audits."""
    worker_type = "BUSINESS_LOGIC"

    async def _execute(self) -> Dict[str, Any]:
        from backend.database import SessionLocal, HttpLog
        from backend.business_logic_auditor import audit_business_logic_flow, classify_business_logic_vectors
        from backend.logic_fuzzer import audit_numeric_business_logic
        from backend.workflow_inferer import infer_workflow_state_machine

        db = SessionLocal()
        try:
            q = db.query(HttpLog)
            if self.project not in ("all", "*", "any", "global"):
                q = q.filter(HttpLog.project == self.project)
            host_filter = urllib.parse.urlparse(self.target).netloc.lower() if "://" in self.target else self.target.lower()
            logs = q.order_by(HttpLog.id.desc()).limit(200).all()
            if host_filter:
                matched = [l for l in logs if (l.host or "").lower() == host_filter or host_filter in (l.url or "").lower()]
                logs = matched or logs
            candidate_ids = []
            for log in logs[:20]:
                vectors = classify_business_logic_vectors(log.url or "", log.method or "GET", log.path or "", log.request_body or "")
                if vectors:
                    candidate_ids.append(log.id)
        finally:
            db.close()

        # Infer ordered workflow state machines and logic-flaw test candidates.
        findings_found = 0
        wf_result = {"workflow_count": 0, "workflows": [], "test_candidates": []}
        try:
            wf_result = infer_workflow_state_machine(project=self.project)
        except Exception as ex:
            logger.debug(f"Workflow inference failed in BusinessLogicWorker: {ex}")

        workflow_candidates = wf_result.get("test_candidates") or []
        workflows = wf_result.get("workflows") or []
        state_machine_runs = []

        # Execute inferred state-machine sequences through the workflow engine
        # when the workflow belongs to the worker's target host (or explicitly requested).
        execute_workflows = bool(self.kwargs.get("execute_workflows", True)) and not self.kwargs.get("dry_run", False)
        host_filter = urllib.parse.urlparse(self.target).netloc.lower() if "://" in self.target else self.target.lower()
        if execute_workflows and workflows and host_filter:
            try:
                from backend.workflow_engine import execute_workflow
                matching = [
                    w for w in workflows
                    if (not host_filter)
                    or host_filter in (w.get("host") or "").lower()
                    or (w.get("host") or "").lower() in host_filter
                ][:1]
                for wf in matching:
                    sequence = []
                    for st in wf.get("steps", []):
                        step_url = st.get("url") or ""
                        if not step_url.startswith(("http://", "https://")):
                            continue
                        sequence.append({
                            "name": st.get("name") or f"step_{len(sequence) + 1}",
                            "method": (st.get("method") or "GET").upper(),
                            "url": step_url,
                            "headers": {},
                            "body": "",
                        })
                    if len(sequence) >= 2:
                        res = await execute_workflow(
                            sequence=sequence,
                            project=self.project,
                            test_step_skipping=True,
                        )
                        bypassed = any(t.get("potential_logic_bypass") for t in res.get("step_skip_tests", []))
                        anomaly_count = len(res.get("anomalies") or []) + (1 if bypassed else 0)
                        findings_found += anomaly_count
                        state_machine_runs.append({
                            "workflow_id": wf.get("workflow_id"),
                            "root_path": wf.get("root_path"),
                            "steps_executed": len(res.get("step_results") or []),
                            "anomalies": len(res.get("anomalies") or []),
                            "step_skip_bypass": bypassed,
                        })
            except Exception as ex:
                logger.debug(f"Workflow state-machine execution failed: {ex}")

        executed = 0
        for log_id in candidate_ids[:5]:
            try:
                res = await audit_business_logic_flow(log_id=log_id, project=self.project)
                findings_found += len(res.get("findings") or []) if isinstance(res, dict) else 0
                executed += 1
            except Exception:
                try:
                    res = await audit_numeric_business_logic(log_id=log_id, project=self.project)
                    if isinstance(res, dict):
                        findings_found += len(res.get("findings") or res.get("findings_created") or [])
                    executed += 1
                except Exception:
                    continue

        return {
            "status": "SUCCESS",
            "findings_found": findings_found,
            "details": {
                "logs_executed": executed,
                "candidate_ids": candidate_ids[:10],
                "workflow_count": wf_result.get("workflow_count", 0),
                "workflow_candidates": len(workflow_candidates),
                "state_machine_runs": state_machine_runs,
            },
        }


class FuzzWorker(_SpecializedWorker):
    """Runs targeted injection fuzzing against a single target URL."""
    worker_type = "FUZZ"

    async def _execute(self) -> Dict[str, Any]:
        from backend.fuzzer import run_fuzz_attack
        vuln_type = (self.kwargs.get("vuln_type") or "SQLI").upper()
        payload_opt = self.kwargs.get("payload")
        res = await run_fuzz_attack(
            base_url=self.target,
            method=self.kwargs.get("method", "GET"),
            payload_type=vuln_type,
            project=self.project,
            payloads=[str(payload_opt)] if payload_opt else None,
        )
        findings_found = len(res.get("findings") or res.get("anomalies") or []) if isinstance(res, dict) else 0
        return {"status": "SUCCESS", "findings_found": findings_found, "details": {"findings": findings_found}}


class BolaWorker(_SpecializedWorker):
    """Discovers BOLA/BFLA candidates and replays them with shadow identities."""
    worker_type = "BOLA"

    async def _execute(self) -> Dict[str, Any]:
        from backend.target_manager import discover_bola_candidates
        from backend.bola_matrix import audit_bac_flow

        candidates = discover_bola_candidates(project=self.project, limit=25)
        findings_found = 0
        replays = 0
        for cand in candidates[:3]:
            try:
                log_id = cand.get("log_id") or cand.get("id")
                if log_id:
                    res = await audit_bac_flow(log_id=log_id, project=self.project, enumerate_idor=True)
                    findings_found += len(res.get("findings") or []) if isinstance(res, dict) else 0
                    replays += 1
            except Exception:
                continue
        return {
            "status": "SUCCESS",
            "findings_found": findings_found,
            "details": {"candidates": len(candidates), "replays": replays},
        }


# Worker-type alias -> coverage matrix category for per-category swarm workers.
CATEGORY_WORKER_ALIASES: Dict[str, str] = {
    "csrf": "CSRF",
    "cors": "CORS_MISCONFIG",
    "cors_misconfig": "CORS_MISCONFIG",
    "open_redirect": "OPEN_REDIRECT",
    "xxe": "XXE_DESERIALIZE",
    "xxe_deserialize": "XXE_DESERIALIZE",
    "smuggling": "REQUEST_SMUGGLING",
    "request_smuggling": "REQUEST_SMUGGLING",
    "cache": "CACHE_POISONING",
    "cache_poisoning": "CACHE_POISONING",
    "race": "RACE_CONDITION",
    "race_condition": "RACE_CONDITION",
    "lfi": "LFI_PATH_TRAVERSAL",
    "lfi_path_traversal": "LFI_PATH_TRAVERSAL",
    "upload": "FILE_UPLOAD",
    "file_upload": "FILE_UPLOAD",
    "jwt": "AUTH_JWT_SECURITY",
    "auth_jwt_security": "AUTH_JWT_SECURITY",
    "mass_assignment": "MASS_ASSIGNMENT",
    "bola_idor": "BOLA_IDOR",
    "bfla": "BFLA_ACCESS",
    "bfla_access": "BFLA_ACCESS",
    "injection_fuzz": "INJECTION_FUZZ",
    "oast_blind_canary": "OAST_BLIND_CANARY",
    "business_logic": "BUSINESS_LOGIC",
}


class CoverageCategoryWorker(_SpecializedWorker):
    """Claims one (endpoint, category) matrix cell atomically, then audits it.

    Two workers started on the same open cell race through claim_matrix_cell();
    only the winner runs the audit, the loser reports SKIPPED with claimed=False.
    """

    worker_type = "COVERAGE_CATEGORY"

    def __init__(
        self,
        target: str,
        project: str = "default",
        category: str = "BOLA_IDOR",
        endpoint_id: Optional[int] = None,
        claim_owner: Optional[str] = None,
        **kwargs,
    ):
        super().__init__(target=target, project=project, **kwargs)
        self.category = str(category or "BOLA_IDOR").upper().strip()
        self.endpoint_id = endpoint_id
        self.claim_owner = claim_owner or f"swarm-{uuid.uuid4().hex[:8]}"

    async def _execute(self) -> Dict[str, Any]:
        from sqlalchemy.orm import joinedload
        from backend.database import SessionLocal, TargetEndpoint, TargetAsset
        from backend.coverage_matrix import claim_matrix_cell, _load_endpoint_matrix
        from backend.autonomous_engine import AutonomousPentestEngine

        db = SessionLocal()
        try:
            ep = None
            if self.endpoint_id is not None:
                ep = (
                    db.query(TargetEndpoint)
                    .options(joinedload(TargetEndpoint.asset))
                    .filter(TargetEndpoint.id == self.endpoint_id)
                    .first()
                )
            if ep is None and self.target:
                q = db.query(TargetEndpoint).options(joinedload(TargetEndpoint.asset)).join(TargetAsset)
                if self.project not in ("all", "*", "any", "global"):
                    q = q.filter(TargetAsset.project == self.project)
                candidates = q.all()
                for cand in candidates:
                    cand_url = cand.url or (
                        f"http://{cand.asset.host}{cand.path}" if cand.asset else ""
                    )
                    if cand_url == self.target or (cand.path and self.target.endswith(cand.path)):
                        ep = cand
                        break
            if ep is None:
                return {
                    "status": "ERROR: endpoint not found for coverage worker",
                    "findings_found": 0,
                    "details": {"target": self.target, "category": self.category, "claimed": False},
                }

            self.endpoint_id = ep.id
            claim = claim_matrix_cell(ep.id, self.category, claimed_by=self.claim_owner)
            if not claim.get("claimed"):
                return {
                    "status": "SKIPPED",
                    "findings_found": 0,
                    "details": {
                        "claimed": False,
                        "endpoint_id": ep.id,
                        "category": self.category,
                        "reason": claim.get("reason"),
                    },
                }

            engine = AutonomousPentestEngine(
                target=self.target or "",
                project=self.project,
                goal="full_coverage",
                concurrency=1,
            )
            self._last_engine = engine
            await engine.audit_endpoint_category(ep, self.category)

            db.expire_all()
            matrix = _load_endpoint_matrix(ep)
            cell = matrix.get(self.category) or {}
            cell_status = cell.get("status", "UNTESTED")
            return {
                "status": "SUCCESS",
                "findings_found": 1 if cell_status == "VULNERABLE" else 0,
                "details": {
                    "claimed": True,
                    "endpoint_id": ep.id,
                    "category": self.category,
                    "cell_status": cell_status,
                    "attempts": cell.get("attempts", 0),
                    "blocked_reason": cell.get("blocked_reason"),
                    "notes": cell.get("notes", ""),
                },
            }
        finally:
            db.close()


def _run_async_coro(coro):
    """Runs a coroutine from sync context, tolerating an already-running loop."""
    import concurrent.futures
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


async def run_specialized_swarm(
    worker_type: str,
    targets: List[str],
    project: str = "default",
    concurrency: int = 3,
    mock_mode: bool = False,
    **kwargs
) -> Dict[str, Any]:
    """Runs a homogeneous swarm of specialized workers and aggregates results."""
    worker_map = {
        "waf": WafBypassWorker,
        "waf_bypass": WafBypassWorker,
        "business_logic": BusinessLogicWorker,
        "fuzz": FuzzWorker,
        "bola": BolaWorker,
        "coverage": CoverageCategoryWorker,
        "coverage_category": CoverageCategoryWorker,
        "category": CoverageCategoryWorker,
    }
    wt_key = str(worker_type).lower()
    kwargs = dict(kwargs)
    if wt_key not in worker_map and wt_key in CATEGORY_WORKER_ALIASES:
        kwargs.setdefault("category", CATEGORY_WORKER_ALIASES[wt_key])
        worker_map[wt_key] = CoverageCategoryWorker
    cls = worker_map.get(wt_key)
    if not cls:
        return {"status": "error", "error": f"Unknown worker_type '{worker_type}'"}

    sem = asyncio.Semaphore(max(1, min(concurrency, 10)))
    reports: List[Dict[str, Any]] = []

    async def _run_one(idx: int, target: str):
        async with sem:
            report = await cls(target=target, project=project, **kwargs).run(mock_mode=mock_mode)
            report["worker_id"] = idx + 1
            return report

    results = await asyncio.gather(*[_run_one(i, t) for i, t in enumerate(targets)], return_exceptions=True)
    for r in results:
        if isinstance(r, dict):
            reports.append(r)
        else:
            reports.append({"worker_id": 0, "worker_type": cls.worker_type, "target": "", "status": f"ERROR: {r}", "findings_found": 0, "duration_seconds": 0})

    return {
        "status": "COMPLETED",
        "worker_type": cls.worker_type,
        "project": project,
        "reports": reports,
        "aggregation": aggregate_swarm_results(reports),
    }


async def run_coverage_swarm(
    project: str = "default",
    categories: Optional[List[str]] = None,
    concurrency: int = 4,
    max_cells: int = 20,
    mock_mode: bool = False,
) -> Dict[str, Any]:
    """Runs per-category coverage workers over open matrix cells in parallel.

    Every (endpoint, category) cell is claimed atomically; if more workers than
    open cells are launched (or the same cell is queued twice) only one worker
    audits it and the rest report SKIPPED with claimed=False.
    """
    from backend.coverage_matrix import next_untested_cells

    clean_project = (project or "default").strip().lower()
    swarm_id = f"covswarm_{uuid.uuid4().hex[:8]}"
    cells = next_untested_cells(clean_project, limit=max(1, int(max_cells)), categories=categories)

    if mock_mode:
        reports = []
        for idx, cell in enumerate(cells):
            reports.append({
                "worker_id": idx + 1,
                "worker_type": CoverageCategoryWorker.worker_type,
                "target": cell.get("url", ""),
                "duration_seconds": 0.01,
                "findings_found": 1 if "admin" in (cell.get("url") or "") else 0,
                "status": "SUCCESS",
                "details": {
                    "claimed": True,
                    "endpoint_id": cell.get("endpoint_id"),
                    "category": cell.get("category"),
                    "cell_status": "VULNERABLE" if "admin" in (cell.get("url") or "") else "PASSED_CLEAN",
                    "mock": True,
                },
            })
        agg = aggregate_swarm_results(reports)
        return {
            "status": "COMPLETED",
            "swarm_id": swarm_id,
            "project": clean_project,
            "cells_targeted": len(cells),
            "claimed_count": len(reports),
            "executed_count": len(reports),
            "reports": reports,
            "aggregation": agg,
        }

    sem = asyncio.Semaphore(max(1, min(int(concurrency or 1), 10)))
    reports: List[Dict[str, Any]] = []

    async def _run_cell(idx: int, cell: Dict[str, Any]):
        async with sem:
            worker = CoverageCategoryWorker(
                target=cell.get("url") or "",
                project=clean_project,
                category=cell.get("category") or "BOLA_IDOR",
                endpoint_id=cell.get("endpoint_id"),
                claim_owner=f"{swarm_id}:w{idx + 1}",
            )
            report = await worker.run(mock_mode=False)
            report["worker_id"] = idx + 1
            return report

    results = await asyncio.gather(
        *[_run_cell(i, c) for i, c in enumerate(cells)],
        return_exceptions=True,
    )
    for r in results:
        if isinstance(r, dict):
            reports.append(r)
        else:
            reports.append({
                "worker_id": 0,
                "worker_type": CoverageCategoryWorker.worker_type,
                "target": "",
                "status": f"ERROR: {r}",
                "findings_found": 0,
                "duration_seconds": 0,
            })

    claimed = sum(1 for r in reports if (r.get("details") or {}).get("claimed"))
    return {
        "status": "COMPLETED",
        "swarm_id": swarm_id,
        "project": clean_project,
        "cells_targeted": len(cells),
        "claimed_count": claimed,
        "executed_count": claimed,
        "reports": reports,
        "aggregation": aggregate_swarm_results(reports),
    }


async def run_autopilot_swarm(
    targets: List[str],
    project: str = "default",
    concurrency: int = 3,
    goal: str = "high_risk_vulnerabilities",
    max_depth: int = 2,
    mock_mode: bool = False
) -> Dict[str, Any]:
    """Helper function to execute an autonomous multi-target swarm audit."""
    swarm = WorkerSwarm(
        targets=targets,
        project=project,
        concurrency=concurrency,
        goal=goal,
        max_depth=max_depth
    )
    result = await swarm.run(mock_mode=mock_mode)
    result["aggregation"] = aggregate_swarm_results(result.get("worker_reports", []))
    return result

