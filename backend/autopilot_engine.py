"""
PROXSYNTH — Autonomous Cognitive Auto-Pilot Engine (Self-Driving Pentest Loop)
Provides a fully closed-loop, goal-oriented state machine executing:
Target Classification -> Scope Recon -> Route Crawling -> Attack Advisor Decisions ->
Targeted Audits & Fuzzing -> Verification Gate -> Multi-Hop Exploit Chaining -> Final Dossier.
"""

import asyncio
import json
import logging
import time
import uuid
import urllib.parse
from datetime import datetime
from typing import Dict, Any, List, Optional

from backend.database import SessionLocal, Finding, HttpLog, CampaignRecord, TargetEndpoint, TargetAsset
from backend.campaign_orchestrator import classify_target_input
from backend.scope_recon import auto_ingest_scope_targets
from backend.spider_engine import crawl_and_map_target
from backend.api_spec_inferrer import infer_endpoints_from_observed
from backend.attack_advisor import suggest_attack_actions
from backend.bfla_engine import audit_bfla_endpoint
from backend.mass_assignment_engine import audit_mass_assignment
from backend.logic_fuzzer import audit_numeric_business_logic
from backend.bola_matrix import execute_bola_shadow_replay, run_full_bola_matrix_scan
from backend.verification_gate import verify_vulnerability_candidate
from backend.exploit_chainer import synthesize_exploit_chains
from backend.fuzzer import run_fuzz_attack
from backend.oast_sprayer import spray_oast_canaries
from backend.jwt_tester import audit_jwt_security
from backend.report_generator import generate_markdown_report, generate_sarif_export
from backend.coverage_matrix import get_coverage_audit_report, update_matrix_cell

logger = logging.getLogger("proxsynth.autopilot_engine")


class AutonomousAutoPilot:
    """End-to-end goal-oriented autonomous pentesting state machine."""

    def __init__(
        self,
        target: str,
        project: str = "default",
        goal: str = "high_risk_vulnerabilities",
        max_depth: int = 3,
        auto_exploit: bool = True
    ):
        self.target = target.strip()
        self.project = (project or "default").strip().lower()
        self.goal = goal
        self.max_depth = max_depth
        self.auto_exploit = auto_exploit
        self.autopilot_id = f"pilot_{uuid.uuid4().hex[:10]}"
        self.started_at = datetime.now().isoformat()
        self.findings_count = 0
        self.chains_count = 0
        self.current_phase = "INITIALIZING"
        self.logs: List[str] = []

    async def _emit_telemetry(self, message: str, level: str = "INFO"):
        """Broadcasts real-time event to terminal WebSocket and logs."""
        timestamp = datetime.now().strftime("%H:%M:%S")
        log_line = f"[{timestamp}] [AUTOPILOT:{self.autopilot_id}] [{level}] {message}"
        self.logs.append(log_line)
        logger.info(log_line)
        try:
            from backend.app import ws_manager
            await ws_manager.broadcast({
                "type": "TERMINAL_STREAM",
                "data": {
                    "source": "autopilot",
                    "id": self.autopilot_id,
                    "project": self.project,
                    "phase": self.current_phase,
                    "message": message,
                    "level": level,
                    "timestamp": timestamp
                }
            })
        except Exception:
            pass

    async def run(self) -> Dict[str, Any]:
        """Executes the full 7-phase autonomous state machine."""
        await self._emit_telemetry(f"Starting Autonomous Pentest Auto-Pilot against: {self.target} (Goal: {self.goal})")

        # ======================================================================
        # PHASE 1: TARGET CLASSIFICATION & STRATEGY SYNTHESIS
        # ======================================================================
        self.current_phase = "PHASE_1_CLASSIFICATION"
        await self._emit_telemetry("Phase 1: Analyzing and classifying target input taxonomy...")
        target_info = classify_target_input(self.target)
        target_category = target_info.get("category", "WEB_SPA")
        target_type = target_info.get("target_type", "UNKNOWN")
        strategy = target_info.get("autonomous_strategy", {})
        await self._emit_telemetry(f"Target classified as [{target_category} / {target_type}]. Vector: {strategy.get('primary_vector')}")

        # ======================================================================
        # PHASE 2: SCOPE EXPANSION & PASSIVE RECON
        # ======================================================================
        self.current_phase = "PHASE_2_RECON"
        parsed = urllib.parse.urlparse(self.target if "://" in self.target else f"http://{self.target}")
        domain = parsed.hostname or self.target
        await self._emit_telemetry(f"Phase 2: Executing scope recon and subdomain discovery for {domain}...")
        try:
            recon_res = await asyncio.to_thread(
                auto_ingest_scope_targets, domain=domain, project=self.project, auto_probe_takeover=True
            )
            ingested_subs = recon_res.get("ingested_subdomains", 0)
            await self._emit_telemetry(f"Scope expanded: {ingested_subs} assets registered from Certificate Transparency & DNS.")
        except Exception as ex:
            await self._emit_telemetry(f"Scope recon notice: {ex}", "WARN")

        # ======================================================================
        # PHASE 3: ACTIVE CRAWLING & ROUTE INFERENCE
        # ======================================================================
        self.current_phase = "PHASE_3_CRAWL"
        target_url = self.target if "://" in self.target else f"http://{self.target}"
        await self._emit_telemetry(f"Phase 3: Spidering endpoints and inferring speculative routes on {target_url}...")
        try:
            crawl_res = await crawl_and_map_target(
                root_url=target_url, max_depth=self.max_depth, project=self.project
            )
            discovered_ep = crawl_res.get("endpoints_discovered_count", len(crawl_res.get("discovered_endpoints", [])))
            await self._emit_telemetry(f"Spidering completed: {discovered_ep} endpoints discovered.")
        except Exception as ex:
            await self._emit_telemetry(f"Spider notice: {ex}", "WARN")

        try:
            inferred = await asyncio.to_thread(
                infer_endpoints_from_observed, project=self.project, base_url=target_url
            )
            await self._emit_telemetry(f"API Route Inferrer synthesized {inferred.get('inferred_count', 0)} speculative routes.")
        except Exception:
            pass

        # ======================================================================
        # PHASE 4: COGNITIVE ATTACK DECISION (ADVISOR)
        # ======================================================================
        self.current_phase = "PHASE_4_DECISION"
        await self._emit_telemetry("Phase 4: Running Cognitive Attack Advisor across recorded endpoints & traffic...")
        db = SessionLocal()
        prioritized_actions: List[Dict[str, Any]] = []
        try:
            logs = db.query(HttpLog).filter(HttpLog.project == self.project).order_by(HttpLog.id.desc()).limit(30).all()
            for l in logs:
                resp_hdrs = {}
                if l.response_headers:
                    try:
                        resp_hdrs = json.loads(l.response_headers) if isinstance(l.response_headers, str) else l.response_headers
                    except Exception:
                        pass
                actions = suggest_attack_actions(
                    url=l.url,
                    method=l.method,
                    headers=json.loads(l.request_headers) if l.request_headers and isinstance(l.request_headers, str) else {},
                    body=l.request_body,
                    response_status=l.status_code,
                    response_body=l.response_body,
                    log_id=l.id,
                    response_headers=resp_hdrs
                )
                prioritized_actions.extend(actions)
        finally:
            db.close()

        await self._emit_telemetry(f"Attack Advisor synthesized {len(prioritized_actions)} prioritized attack vectors.")

        # ======================================================================
        # PHASE 5: TARGETED AUTONOMOUS AUDITING & FUZZING
        # ======================================================================
        self.current_phase = "PHASE_5_AUDITING"
        await self._emit_telemetry("Phase 5: Executing targeted security audits (BOLA, BFLA, Fuzzing, OAST Canary, Mass Assignment, Logic, JWT)...")
        executed_audits = 0
        seen_targets = set()
        sem = asyncio.Semaphore(4)

        async def _execute_single_audit(action):
            nonlocal executed_audits
            tool = action.get("recommended_mcp_tool")
            args = action.get("tool_arguments", {})
            focus = action.get("vulnerability_focus")
            target_url_arg = args.get("url") or args.get("target_url") or self.target
            target_method = args.get("method", "GET")
            action_log_id = args.get("log_id")

            # Resolve log_id if needed for log-driven audits
            if not action_log_id:
                db_lookup = SessionLocal()
                try:
                    matched_log = db_lookup.query(HttpLog).filter(
                        HttpLog.project == self.project,
                        HttpLog.url.contains(target_url_arg.split("?")[0])
                    ).order_by(HttpLog.id.desc()).first()
                    if matched_log:
                        action_log_id = matched_log.id
                finally:
                    db_lookup.close()

            async with sem:
                await self._emit_telemetry(f"Testing vector: [{tool}] -> {focus} on {target_url_arg}...")
                try:
                    if tool in ["test_bola_idor", "bola"]:
                        await run_full_bola_matrix_scan(project=self.project)
                        executed_audits += 1
                    elif tool in ["audit_bfla_permissions", "bfla"]:
                        await audit_bfla_endpoint(url=target_url_arg, method=target_method, project=self.project)
                        executed_audits += 1
                    elif tool in ["audit_mass_assignment", "mass_assignment"]:
                        if action_log_id:
                            await audit_mass_assignment(log_id=action_log_id, project=self.project)
                            executed_audits += 1
                    elif tool in ["audit_numeric_business_logic", "business_logic"]:
                        if action_log_id:
                            await audit_numeric_business_logic(log_id=action_log_id, project=self.project)
                            executed_audits += 1
                    elif tool in ["fuzz_endpoint", "run_fuzz_attack", "fuzz"]:
                        await run_fuzz_attack(base_url=target_url_arg, method=target_method, payload_type="SQLI", project=self.project)
                        executed_audits += 1
                    elif tool in ["spray_oast_canaries", "oast"]:
                        await spray_oast_canaries(target_url=target_url_arg, method=target_method, spray_headers=True, project=self.project)
                        executed_audits += 1
                    elif tool in ["audit_jwt_security", "jwt"]:
                        token_val = args.get("token") or "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.t-IDcSemACt8x4iTMCda8Yhe3iZaWbvV5XKSTbuAn0M"
                        await audit_jwt_security(token=token_val, test_url=target_url_arg, project=self.project)
                        executed_audits += 1
                except Exception as ex:
                    logger.debug(f"Audit step error for {tool}: {ex}")

        audit_tasks = []
        for action in prioritized_actions:
            tool = action.get("recommended_mcp_tool")
            args = action.get("tool_arguments", {})
            target_id = f"{tool}:{args.get('url') or args.get('target_url') or args.get('log_id')}"
            if target_id in seen_targets:
                continue
            seen_targets.add(target_id)
            audit_tasks.append(_execute_single_audit(action))

        # Also audit any registered endpoints from TargetEndpoint to prevent blind spots
        db = SessionLocal()
        try:
            endpoints_in_scope = db.query(TargetEndpoint).join(TargetAsset).filter(TargetAsset.project == self.project).all()
            for ep in endpoints_in_scope:
                ep_full = ep.url or f"http://{ep.asset.host}{ep.path}"
                ep_tid = f"oast:{ep_full}"
                if ep_tid not in seen_targets:
                    seen_targets.add(ep_tid)
                    audit_tasks.append(_execute_single_audit({
                        "recommended_mcp_tool": "spray_oast_canaries",
                        "tool_arguments": {"url": ep_full, "method": ep.method or "GET"},
                        "vulnerability_focus": "OAST_SSRF_CANARY"
                    }))
        finally:
            db.close()

        if audit_tasks:
            await asyncio.gather(*audit_tasks, return_exceptions=True)

        await self._emit_telemetry(f"Phase 5 complete: Executed {executed_audits} targeted security audits.")

        # ======================================================================
        # PHASE 6: DETERMINISTIC VERIFICATION GATE
        # ======================================================================
        self.current_phase = "PHASE_6_VERIFICATION"
        await self._emit_telemetry("Phase 6: Verifying vulnerability candidates through ground-truth verification gates...")
        db = SessionLocal()
        confirmed_findings = []
        try:
            unverified_findings = db.query(Finding).join(HttpLog).filter(
                HttpLog.project == self.project
            ).all()
            for f in unverified_findings:
                ver_res = await verify_vulnerability_candidate(
                    finding_id=f.id,
                    project=self.project
                )
                if ver_res.get("is_confirmed"):
                    confirmed_findings.append(f)
                    await self._emit_telemetry(f"Candidate Finding #{f.id} ({f.title}) verified by Ground-Truth Oracle!")
        finally:
            db.close()

        self.findings_count = len(confirmed_findings)
        await self._emit_telemetry(f"Verification completed: {self.findings_count} findings confirmed with ground-truth proof.")

        # ======================================================================
        # PHASE 7: MULTI-HOP EXPLOIT CHAINING & REPORT DELIVERABLES ("TERIMA BERSIH")
        # ======================================================================
        self.current_phase = "PHASE_7_EXPLOIT_CHAINS"
        await self._emit_telemetry("Phase 7: Synthesizing multi-hop exploit chains & final clean report bundle...")
        chains_res = {}
        try:
            chains_res = await asyncio.to_thread(
                synthesize_exploit_chains, project=self.project, min_confidence=0.5
            )
            self.chains_count = chains_res.get("synthesized_chains_count", 0)
            await self._emit_telemetry(f"Multi-hop synthesis complete: {self.chains_count} exploit chains generated!")
        except Exception as ex:
            await self._emit_telemetry(f"Exploit chainer notice: {ex}", "WARN")

        # Synthesize final complete report deliverables
        db = SessionLocal()
        try:
            md_report = generate_markdown_report(project_name=self.project, db=db)
            sarif_data = generate_sarif_export(project_name=self.project, db=db)
            coverage_data = get_coverage_audit_report(project=self.project, db=db)
        finally:
            db.close()

        self.current_phase = "COMPLETED"
        await self._emit_telemetry("Autonomous Auto-Pilot campaign completed successfully! All deliverables generated.")

        result_summary = {
            "status": "COMPLETED",
            "autopilot_id": self.autopilot_id,
            "target": self.target,
            "project": self.project,
            "goal": self.goal,
            "started_at": self.started_at,
            "completed_at": datetime.now().isoformat(),
            "target_category": target_category,
            "target_type": target_type,
            "confirmed_findings": self.findings_count,
            "exploit_chains": self.chains_count,
            "actions_executed": executed_audits,
            "chains_summary": chains_res,
            "deliverables": {
                "markdown_report": md_report,
                "sarif_data": sarif_data,
                "coverage_report": coverage_data
            }
        }

        # Persist to database
        db = SessionLocal()
        try:
            rec = CampaignRecord(
                campaign_id=self.autopilot_id,
                project=self.project,
                status="COMPLETED",
                current_phase="COMPLETED",
                target_input=self.target,
                started_at=self.started_at,
                completed_at=datetime.now().isoformat(),
                report_json=json.dumps(result_summary)
            )
            db.add(rec)
            db.commit()
        except Exception:
            db.rollback()
        finally:
            db.close()

        return result_summary


def run_autonomous_autopilot(
    target: str,
    goal: str = "high_risk_vulnerabilities",
    project: Optional[str] = None,
    max_depth: int = 3,
    auto_exploit: bool = True
) -> Dict[str, Any]:
    """Synchronous runner for AutonomousAutoPilot."""
    pilot = AutonomousAutoPilot(
        target=target,
        project=project or "default",
        goal=goal,
        max_depth=max_depth,
        auto_exploit=auto_exploit
    )
    return asyncio.run(pilot.run())
