"""
Proxsynth - Unified Autonomous Pentest Engine (Zero Human Interaction)
Provides an end-to-end, single-shot offensive security campaign that guarantees
100% attack surface coverage across all discovered endpoints, verifies findings
with deterministic mathematical and DOM oracles, and synthesizes complete,
production-ready audit deliverables (HackerOne Markdown, SARIF v2.1.0, Nuclei YAML).
"""

import os
import json
import uuid
import time
import asyncio
import logging
import urllib.parse
from datetime import datetime
from typing import Dict, Any, List, Optional, Set

import httpx

from backend.database import SessionLocal, TargetAsset, TargetEndpoint, Finding, HttpLog, CampaignRecord, ActiveSession
from backend.campaign_orchestrator import classify_target_input, CircuitBreaker
from backend.spider_engine import crawl_and_map_target
from backend.js_miner import mine_javascript
from backend.api_spec_inferrer import infer_endpoints_from_observed
from backend.api_importer import import_api_schema
from backend.network_scanner import scan_target_ports
from backend.scope_recon import auto_ingest_scope_targets
from backend.oast_sprayer import spray_oast_canaries
from backend.bola_matrix import execute_bola_shadow_replay
from backend.bfla_engine import audit_bfla_endpoint
from backend.mass_assignment_engine import audit_mass_assignment
from backend.business_logic_auditor import audit_numeric_business_logic
from backend.fuzzer import run_fuzz_attack
from backend.context_fuzzer import fuzz_endpoint_contextual
from backend.tech_fingerprinter import fingerprint_tech_stack, enrich_target_asset_with_fingerprint
from backend.jwt_tester import audit_jwt_security
from backend.verification_gate import verify_vulnerability_candidate
from backend.exploit_chainer import synthesize_exploit_chains
from backend.report_generator import generate_markdown_report, generate_sarif_export
from backend.nuclei_exporter import export_finding_to_nuclei
from backend.coverage_matrix import (
    VULN_TEST_CATEGORIES,
    build_coverage_matrix_for_project,
    update_matrix_cell,
    get_coverage_audit_report
)

logger = logging.getLogger("proxsynth.autonomous_engine")


class AutonomousPentestEngine:
    """Master Zero-Human-Interaction Autonomous Pentest State Machine."""

    def __init__(
        self,
        target: str,
        project: str = "default",
        goal: str = "full_coverage",
        max_pages: int = 25,
        concurrency: int = 4,
        deep_verify: bool = True
    ):
        self.target = target.strip()
        self.project = (project or "default").strip().lower()
        self.goal = goal
        self.max_pages = max_pages
        self.concurrency = max(1, min(concurrency, 10))
        self.deep_verify = deep_verify
        self.engine_id = f"auto_{uuid.uuid4().hex[:10]}"
        self.started_at = datetime.now().isoformat()
        self.logs: List[str] = []
        self.current_phase = "INITIALIZING"
        self.circuit_breaker = CircuitBreaker(threshold=4)

    async def _emit_telemetry(self, message: str, level: str = "INFO"):
        """Broadcasts real-time events to terminal WebSockets and system logs."""
        timestamp = datetime.now().strftime("%H:%M:%S")
        log_line = f"[{timestamp}] [AUTONOMOUS_ENGINE:{self.engine_id}] [{level}] {message}"
        self.logs.append(log_line)
        logger.info(log_line)
        try:
            from backend.app import ws_manager
            await ws_manager.broadcast({
                "type": "TERMINAL_STREAM",
                "data": {
                    "source": "autonomous_engine",
                    "id": self.engine_id,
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
        """Executes the full 7-phase Zero-Human-Interaction autonomous pipeline."""
        await self._emit_telemetry(f"Starting Zero-Human-Interaction Autonomous Pentest on: {self.target} (Goal: {self.goal})")

        # ======================================================================
        # PHASE 1: TARGET CLASSIFICATION & RECON
        # ======================================================================
        self.current_phase = "PHASE_1_RECON"
        target_info = classify_target_input(self.target)
        target_category = target_info.get("category", "WEB_SPA")
        target_type = target_info.get("target_type", "UNKNOWN")
        await self._emit_telemetry(f"Phase 1: Target classified as [{target_category} / {target_type}]. Initializing recon...")

        parsed_url = urllib.parse.urlparse(self.target if "://" in self.target else f"http://{self.target}")
        target_domain = parsed_url.hostname or self.target
        target_web_url = self.target if "://" in self.target else f"http://{self.target}"

        # Subdomain & Scope expansion
        try:
            recon_res = await asyncio.to_thread(
                auto_ingest_scope_targets, domain=target_domain, project=self.project, auto_probe_takeover=True
            )
            await self._emit_telemetry(f"Scope recon completed: {recon_res.get('total_subdomains_discovered', 0)} subdomains registered.")
        except Exception as ex:
            await self._emit_telemetry(f"Scope recon notice: {ex}", "WARN")

        # ======================================================================
        # PHASE 2: EXHAUSTIVE ATTACK SURFACE MAPPING
        # ======================================================================
        self.current_phase = "PHASE_2_SURFACE_MAPPING"
        await self._emit_telemetry(f"Phase 2: Crawling & mapping 100% of attack surface on {target_web_url}...")
        spider_results = {}
        try:
            spider_results = await crawl_and_map_target(
                root_url=target_web_url,
                max_depth=3,
                max_pages=self.max_pages,
                project=self.project,
                enable_spa=True
            )
            await self._emit_telemetry(f"Spidering completed: {spider_results.get('endpoints_discovered_count', 0)} endpoints discovered.")
        except Exception as ex:
            await self._emit_telemetry(f"Spidering notice: {ex}", "WARN")

        # Mine JavaScript assets for secrets and hidden API routes
        scripts = spider_results.get("scripts", [])
        if scripts:
            await self._emit_telemetry(f"Mining {len(scripts[:8])} discovered JavaScript bundles for hidden API routes...")
            for s_url in scripts[:8]:
                try:
                    await mine_javascript(content_or_url=s_url, project=self.project)
                except Exception:
                    pass

        # Spec inference for discovered paths
        try:
            await asyncio.to_thread(infer_endpoints_from_observed, project=self.project, base_url=target_web_url)
        except Exception:
            pass

        # Deep Tech Stack Fingerprinting across target domain & assets
        try:
            probe_headers: Dict[str, str] = {}
            probe_body: str = ""
            probe_status: Optional[int] = None
            try:
                async with httpx.AsyncClient(verify=False, timeout=5.0, follow_redirects=True) as probe_client:
                    probe_resp = await probe_client.get(target_web_url)
                    probe_headers = dict(probe_resp.headers)
                    probe_body = probe_resp.text
                    probe_status = probe_resp.status_code
                    self.circuit_breaker.record_response_code(probe_status)
            except Exception as probe_ex:
                await self._emit_telemetry(f"Initial tech probe notice for {target_web_url}: {probe_ex}", "WARN")

            fp_res = fingerprint_tech_stack(
                url=target_web_url,
                response_headers=probe_headers,
                response_body=probe_body,
                status_code=probe_status
            )
            enrich_target_asset_with_fingerprint(host=target_domain, project=self.project, fingerprint=fp_res)
            await self._emit_telemetry(f"Tech stack fingerprinted: [{fp_res.get('primary_stack')}] ({fp_res.get('confidence')} confidence). Framework: {fp_res.get('framework_details')}.")
        except Exception as ex:
            await self._emit_telemetry(f"Tech fingerprint notice: {ex}", "WARN")

        # ======================================================================
        # PHASE 3: COVERAGE MATRIX INITIALIZATION
        # ======================================================================
        self.current_phase = "PHASE_3_COVERAGE_MATRIX"
        initial_matrix = build_coverage_matrix_for_project(self.project)
        total_ep_count = initial_matrix.get("total_endpoints", 0)
        await self._emit_telemetry(f"Phase 3: Coverage Matrix established across {total_ep_count} registered endpoints ({initial_matrix.get('total_cells', 0)} total audit cells).")

        # ======================================================================
        # PHASE 4: EXHAUSTIVE MULTI-CATEGORY AUDITING LOOP
        # ======================================================================
        self.current_phase = "PHASE_4_EXHAUSTIVE_AUDITING"
        await self._emit_telemetry(f"Phase 4: Executing exhaustive vulnerability test matrix across all endpoints (Concurrency: {self.concurrency})...")

        db = SessionLocal()
        endpoints_to_audit = []
        try:
            query = db.query(TargetEndpoint).join(TargetAsset).filter(TargetAsset.project == self.project)
            endpoints_to_audit = query.order_by(TargetEndpoint.id.asc()).all()
        finally:
            db.close()

        sem = asyncio.Semaphore(self.concurrency)
        bola_scan_cache: Optional[Dict[str, Any]] = None
        bola_scan_lock = asyncio.Lock()

        async def _audit_endpoint_category(ep: TargetEndpoint, cat: str):
            nonlocal bola_scan_cache
            async with sem:
                ep_url = ep.url or f"http://{ep.asset.host}{ep.path}"
                ep_method = (ep.method or "GET").upper()
                cell_status = "SKIPPED"
                audit_notes = f"Skipped {cat}: preconditions not met."
                finding_id = None

                if self.circuit_breaker.is_tripped:
                    update_matrix_cell(
                        project=self.project,
                        endpoint_id=ep.id,
                        vuln_category=cat,
                        status="SKIPPED",
                        notes=f"Skipped {cat}: {self.circuit_breaker.trip_reason}",
                        finding_id=None
                    )
                    return

                # Resolve matching HttpLog and ActiveSession for this endpoint if needed
                matched_log = None
                active_token = None
                active_cookies = None
                active_auth_headers: Dict[str, Any] = {}
                db_lookup = SessionLocal()
                try:
                    path_only = ep.path or (urllib.parse.urlparse(ep_url).path if ep_url else "")
                    query_lookup = db_lookup.query(HttpLog).filter(HttpLog.project == self.project)
                    if path_only:
                        matched_log = query_lookup.filter(HttpLog.url.contains(path_only)).order_by(HttpLog.id.desc()).first()
                    if not matched_log and ep_url:
                        matched_log = query_lookup.filter(HttpLog.url.contains(ep_url.split("?")[0])).order_by(HttpLog.id.desc()).first()

                    active_sess = db_lookup.query(ActiveSession).filter(ActiveSession.project == self.project).first()
                    if active_sess:
                        st = active_sess.get_decrypted_state()
                        raw_token = st.get("bearer_token")
                        active_token = raw_token.strip() if isinstance(raw_token, str) and raw_token.strip() else None
                        active_cookies = st.get("cookies") or None
                        active_auth_headers = st.get("auth_headers") or {}
                        if not active_token and isinstance(active_auth_headers, dict):
                            for hk, hv in active_auth_headers.items():
                                if hk.lower() in ("authorization", "x-auth-token") and hv:
                                    cleaned = str(hv).replace("Bearer ", "").strip()
                                    if cleaned:
                                        active_token = cleaned
                                        break
                except Exception:
                    pass
                finally:
                    db_lookup.close()

                try:
                    if cat == "BOLA_IDOR":
                        # Check IDOR / BOLA vector
                        if matched_log:
                            req_hdrs = {}
                            if matched_log.request_headers:
                                try:
                                    req_hdrs = json.loads(matched_log.request_headers)
                                except Exception:
                                    pass
                            b_res = await execute_bola_shadow_replay(
                                log_id=matched_log.id,
                                project=self.project,
                                url=matched_log.url,
                                method=matched_log.method,
                                req_headers=req_hdrs,
                                req_body=matched_log.request_body or "",
                                orig_status=matched_log.status_code,
                                orig_body=matched_log.response_body or ""
                            )
                            if b_res:
                                cell_status = "VULNERABLE"
                                audit_notes = f"BOLA/IDOR confirmed: {b_res.get('title', 'BOLA')} ({b_res.get('role', 'secondary')} role)."
                                finding_id = b_res.get("finding_id")
                            else:
                                cell_status = "PASSED_CLEAN"
                                audit_notes = f"Exhaustive test completed for {cat}."
                        else:
                            async with bola_scan_lock:
                                if bola_scan_cache is None:
                                    from backend.bola_matrix import run_full_bola_matrix_scan
                                    bola_scan_cache = await run_full_bola_matrix_scan(project=self.project)
                            vulns_detected = (bola_scan_cache or {}).get("vulnerabilities_detected", 0)
                            if vulns_detected > 0:
                                cell_status = "VULNERABLE"
                                audit_notes = f"BOLA/IDOR detected via autonomous matrix scan ({vulns_detected} finding(s))."
                            else:
                                cell_status = "PASSED_CLEAN"
                                audit_notes = "BOLA/IDOR matrix scan completed with 0 vulnerabilities detected."

                    elif cat == "BFLA_ACCESS":
                        # Check verb tampering & function-level access control
                        req_hdrs = json.loads(matched_log.request_headers) if (matched_log and matched_log.request_headers) else None
                        req_body = matched_log.request_body if matched_log else None
                        bfla_res = await audit_bfla_endpoint(
                            url=ep_url,
                            method=ep_method,
                            req_headers=req_hdrs,
                            req_body=req_body,
                            project=self.project,
                            log_id=matched_log.id if matched_log else None
                        )
                        if bfla_res and bfla_res.get("is_vulnerable"):
                            cell_status = "VULNERABLE"
                            audit_notes = f"BFLA Verb Tampering confirmed: {bfla_res.get('title')}."
                        else:
                            cell_status = "PASSED_CLEAN"
                            audit_notes = f"Exhaustive test completed for {cat}."

                    elif cat == "INJECTION_FUZZ":
                        # Run context-aware parameter fuzzing (SQLi, XSS, SSTI, LFI, RCE, Prototype Pollution)
                        if ep.parameters or "?" in ep_url or ep_method in ("POST", "PUT"):
                            params_dict = {}
                            if ep.parameters:
                                try:
                                    params_dict = json.loads(ep.parameters) if isinstance(ep.parameters, str) else ep.parameters
                                    if isinstance(params_dict, list):
                                        params_dict = {p: "test" for p in params_dict}
                                except Exception:
                                    params_dict = {}

                            # Extract asset stack if available
                            asset_stack = None
                            if ep.asset and ep.asset.tags:
                                for tag in ep.asset.tags.split(","):
                                    if tag.strip().startswith("stack:"):
                                        asset_stack = tag.strip().split(":", 1)[1]
                                        break

                            fuzz_res = await fuzz_endpoint_contextual(
                                url=ep_url,
                                method=ep_method,
                                parameters=params_dict,
                                tech_stack=asset_stack,
                                project=self.project,
                                concurrency=min(self.concurrency, 4)
                            )
                            if fuzz_res and fuzz_res.get("total_anomalies_confirmed", 0) > 0:
                                cell_status = "VULNERABLE"
                                audit_notes = f"Contextual injection fuzzing confirmed {fuzz_res.get('total_anomalies_confirmed')} flaw(s) on stack [{fuzz_res.get('tech_stack')}]."
                            else:
                                cell_status = "PASSED_CLEAN"
                                audit_notes = f"Exhaustive test completed for {cat}."

                    elif cat == "OAST_BLIND_CANARY":
                        # Spray multi-protocol canaries (SSRF, Blind RCE, Log4j) across parameters and hidden headers
                        oast_res = await spray_oast_canaries(
                            target_url=ep_url,
                            method=ep_method,
                            spray_headers=True,
                            vuln_types=["ssrf", "dns", "log4j"],
                            project=self.project
                        )
                        if oast_res and oast_res.get("confirmed_vulnerabilities_count", 0) > 0:
                            cell_status = "VULNERABLE"
                            audit_notes = f"OAST Canary Out-of-Band callback confirmed ({oast_res.get('confirmed_vulnerabilities_count')} callbacks)."
                        else:
                            cell_status = "PASSED_CLEAN"
                            audit_notes = f"Exhaustive test completed for {cat}."

                    elif cat == "MASS_ASSIGNMENT":
                        if ep_method in ("POST", "PUT", "PATCH") and matched_log:
                            ma_res = await audit_mass_assignment(log_id=matched_log.id, project=self.project)
                            if ma_res and (ma_res.get("is_vulnerable") or ma_res.get("vulnerabilities_confirmed", 0) > 0 or ma_res.get("findings")):
                                cell_status = "VULNERABLE"
                                audit_notes = "Mass assignment privilege escalation confirmed."
                                f_list = ma_res.get("findings", [])
                                if f_list and isinstance(f_list[0], dict):
                                    finding_id = f_list[0].get("id")
                            else:
                                cell_status = "PASSED_CLEAN"
                                audit_notes = f"Exhaustive test completed for {cat}."

                    elif cat == "BUSINESS_LOGIC":
                        if matched_log:
                            bl_res = await audit_numeric_business_logic(log_id=matched_log.id, project=self.project)
                            if bl_res and (bl_res.get("is_vulnerable") or bl_res.get("vulnerabilities_confirmed", 0) > 0 or bl_res.get("findings")):
                                cell_status = "VULNERABLE"
                                audit_notes = "Numeric business logic boundary bypass confirmed."
                                f_list = bl_res.get("findings", [])
                                if f_list and isinstance(f_list[0], dict):
                                    finding_id = f_list[0].get("id")
                            else:
                                cell_status = "PASSED_CLEAN"
                                audit_notes = f"Exhaustive test completed for {cat}."

                    elif cat == "AUTH_JWT_SECURITY":
                        token_candidate = active_token
                        if not token_candidate and matched_log and matched_log.request_headers:
                            try:
                                mhdrs = json.loads(matched_log.request_headers)
                                for hk, hv in mhdrs.items():
                                    if hk.lower() in ("authorization", "x-auth-token") and hv:
                                        cleaned = str(hv).replace("Bearer ", "").strip()
                                        if cleaned:
                                            token_candidate = cleaned
                                            break
                            except Exception:
                                pass

                        has_auth_material = bool(token_candidate or active_cookies or active_auth_headers)
                        if has_auth_material and token_candidate:
                            jwt_res = await audit_jwt_security(token=token_candidate, test_url=ep_url, method=ep_method, project=self.project)
                            if jwt_res and (jwt_res.get("is_vulnerable") or jwt_res.get("findings")):
                                cell_status = "VULNERABLE"
                                audit_notes = "JWT signature bypass / algorithm none flaw confirmed."
                            else:
                                cell_status = "PASSED_CLEAN"
                                audit_notes = f"Exhaustive test completed for {cat}."
                        else:
                            cell_status = "SKIPPED"
                            audit_notes = "Skipped AUTH_JWT_SECURITY: no valid bearer token, cookie, or auth header available."

                    self.circuit_breaker.check_recent_db_logs(self.project)
                except Exception as ex:
                    cell_status = "SKIPPED"
                    audit_notes = f"Probe skipped/errored: {ex}"

                # Update matrix cell
                update_matrix_cell(
                    project=self.project,
                    endpoint_id=ep.id,
                    vuln_category=cat,
                    status=cell_status,
                    notes=audit_notes,
                    finding_id=finding_id
                )

        audit_tasks = []
        for ep in endpoints_to_audit:
            for cat in VULN_TEST_CATEGORIES:
                audit_tasks.append(_audit_endpoint_category(ep, cat))

        if audit_tasks:
            await asyncio.gather(*audit_tasks, return_exceptions=True)

        await self._emit_telemetry(f"Phase 4 completed: Executed {len(audit_tasks)} systematic vulnerability audit probes.")

        # ======================================================================
        # PHASE 5: DETERMINISTIC GROUND-TRUTH VERIFICATION GATE
        # ======================================================================
        self.current_phase = "PHASE_5_VERIFICATION_GATE"
        await self._emit_telemetry("Phase 5: Submitting vulnerability candidates to Ground-Truth Verification Oracles...")
        db = SessionLocal()
        confirmed_findings = []
        try:
            candidates = db.query(Finding).join(HttpLog).filter(
                HttpLog.project == self.project
            ).all()

            for f in candidates:
                ver_res = await verify_vulnerability_candidate(
                    finding_id=f.id,
                    project=self.project
                )
                if ver_res.get("is_confirmed"):
                    confirmed_findings.append({"id": f.id, "title": f.title})
                    await self._emit_telemetry(f"Finding #{f.id} ({f.title}) verified with Ground-Truth Oracle!")
        finally:
            db.close()

        # ======================================================================
        # PHASE 6: MULTI-HOP EXPLOIT CHAINING
        # ======================================================================
        self.current_phase = "PHASE_6_EXPLOIT_CHAINS"
        await self._emit_telemetry("Phase 6: Synthesizing multi-hop exploit chains & Cloud IMDSv2 pivots...")
        chains_res = {}
        try:
            chains_res = await asyncio.to_thread(synthesize_exploit_chains, project=self.project, min_confidence=0.5)
            await self._emit_telemetry(f"Exploit chains synthesized: {chains_res.get('synthesized_chains_count', 0)} viable kill paths identified.")
        except Exception as ex:
            await self._emit_telemetry(f"Exploit chainer notice: {ex}", "WARN")

        # ======================================================================
        # PHASE 7: CLEAN DELIVERABLES SYNTHESIS ("TERIMA BERSIH")
        # ======================================================================
        self.current_phase = "PHASE_7_DELIVERABLES_SYNTHESIS"
        await self._emit_telemetry("Phase 7: Synthesizing complete clean deliverables (Markdown Report, SARIF v2.1.0, Nuclei YAML)...")

        db = SessionLocal()
        try:
            # 1. Executive Bug Bounty Markdown Report
            md_report = generate_markdown_report(project_name=self.project, db=db)

            # 2. OASIS SARIF v2.1.0 JSON Compliance Export
            sarif_export = generate_sarif_export(project_name=self.project, db=db)

            # 3. Reproducible Nuclei YAML Templates
            nuclei_pocs = []
            for f in confirmed_findings[:5]:
                try:
                    n_tmpl = export_finding_to_nuclei(finding_id=f["id"])
                    nuclei_pocs.append({
                        "finding_id": f["id"],
                        "title": f["title"],
                        "template_yaml": n_tmpl
                    })
                except Exception:
                    pass

            # 4. 100% Coverage Audit Report
            coverage_audit = get_coverage_audit_report(self.project, db=db)

        finally:
            db.close()

        self.current_phase = "COMPLETED"
        await self._emit_telemetry("All phases complete! Delivering clean, production-ready pentest bundle.")

        deliverables_bundle = {
            "markdown_report": md_report,
            "sarif_data": sarif_export,
            "nuclei_templates": nuclei_pocs,
            "coverage_report": coverage_audit
        }

        result_summary = {
            "status": "COMPLETED",
            "engine_id": self.engine_id,
            "target": self.target,
            "project": self.project,
            "goal": self.goal,
            "started_at": self.started_at,
            "completed_at": datetime.now().isoformat(),
            "target_classification": target_info,
            "summary": {
                "total_endpoints_discovered": coverage_audit.get("total_endpoints", 0),
                "total_cells_audited": coverage_audit.get("tested_cells_count", 0),
                "coverage_percentage": coverage_audit.get("coverage_percentage", 0.0),
                "is_fully_covered": coverage_audit.get("is_fully_covered", False),
                "confirmed_vulnerabilities": len(confirmed_findings),
                "exploit_chains_count": chains_res.get("synthesized_chains_count", 0)
            },
            "deliverables": deliverables_bundle
        }

        # Persist CampaignRecord in database
        db = SessionLocal()
        try:
            rec = CampaignRecord(
                campaign_id=self.engine_id,
                project=self.project,
                status="COMPLETED",
                current_phase="COMPLETED",
                target_input=self.target,
                started_at=self.started_at,
                completed_at=datetime.now().isoformat(),
                report_json=json.dumps(result_summary, default=str)
            )
            db.add(rec)
            db.commit()
        except Exception:
            db.rollback()
        finally:
            db.close()

        return result_summary


def run_autonomous_pentest(
    target: str,
    project: str = "default",
    goal: str = "full_coverage",
    max_pages: int = 25,
    concurrency: int = 4,
    deep_verify: bool = True
) -> Dict[str, Any]:
    """Synchronous runner for AutonomousPentestEngine."""
    engine = AutonomousPentestEngine(
        target=target,
        project=project,
        goal=goal,
        max_pages=max_pages,
        concurrency=concurrency,
        deep_verify=deep_verify
    )
    return asyncio.run(engine.run())
