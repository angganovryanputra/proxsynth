"""
TDD TEST SUITE: PROXSYNTH COGNITIVE PENTEST HEXAGON
Tests all 6 intent-driven super-routers, heuristic auto-decisions,
and FastMCP mode registration tiers.
"""

import os
import sys
import json
import asyncio
from unittest.mock import patch, MagicMock

# Ensure repo root is on sys.path
PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from backend.database import SessionLocal, HttpLog, Finding, ActiveSession, TargetAsset, TargetEndpoint, CapturedPayload
from backend.cognitive_hexagon import (
    recon_intent_router,
    traffic_intent_router,
    audit_intent_router,
    session_intent_router,
    verify_export_intent_router,
    autonomous_step_router,
    get_cvss_v4_rating
)
from mcp_core.tools.hexagon import (
    proxsynth_recon,
    proxsynth_traffic,
    proxsynth_audit,
    proxsynth_session,
    proxsynth_verify_and_export,
    proxsynth_autonomous_step
)
import mcp_core.tool_meta as tm

TEST_PROJECT = "test_hexagon_lab"


def cleanup_test_data():
    db = SessionLocal()
    try:
        log_ids = [l.id for l in db.query(HttpLog).filter(HttpLog.project == TEST_PROJECT).all()]
        if log_ids:
            db.query(Finding).filter(Finding.log_id.in_(log_ids)).delete(synchronize_session=False)
        db.query(HttpLog).filter(HttpLog.project == TEST_PROJECT).delete(synchronize_session=False)
        db.query(ActiveSession).filter(ActiveSession.project == TEST_PROJECT).delete(synchronize_session=False)
        db.query(CapturedPayload).filter(CapturedPayload.project == TEST_PROJECT).delete(synchronize_session=False)
        asset_ids = [a.id for a in db.query(TargetAsset).filter(TargetAsset.project == TEST_PROJECT).all()]
        if asset_ids:
            db.query(TargetEndpoint).filter(TargetEndpoint.asset_id.in_(asset_ids)).delete(synchronize_session=False)
        db.query(TargetAsset).filter(TargetAsset.project == TEST_PROJECT).delete(synchronize_session=False)
        db.commit()
    finally:
        db.close()


async def test_01_recon_auto_routing():
    print("[*] [1/7] Testing Recon Intent Router (Auto-Decision Heuristics)...")

    # 1. IP target should route to port scanner
    with patch("backend.network_scanner.scan_target_ports") as mock_scan:
        mock_scan.return_value = {"open_ports": [80, 443], "services": ["http", "https"]}
        res_ip = await recon_intent_router(target="192.168.1.1", mode="auto", project=TEST_PROJECT)
        assert res_ip["status"] == "success"
        assert res_ip["routed_engine"] == "network_port_scanner"

    # 2. Web URL target should route to Playwright spider
    with patch("backend.spider_engine.crawl_and_map_target") as mock_spider:
        mock_spider.return_value = {"discovered_endpoints": ["/api/users", "/login"]}
        res_url = await recon_intent_router(target="http://target.local:3000", mode="auto", project=TEST_PROJECT)
        assert res_url["status"] == "success"
        assert res_url["routed_engine"] == "playwright_spa_spider"

    # 3. Domain target should route to domain surface probe
    with patch("backend.target_health.probe_target_health") as mock_health:
        mock_health.return_value = {"status": "online", "ttfb_ms": 12.5}
        res_dom = await recon_intent_router(target="api.targetcorp.local", mode="auto", project=TEST_PROJECT)
        assert res_dom["status"] == "success"
        assert res_dom["routed_engine"] == "domain_surface_probe"

    # 4. OpenAPI / Swagger target should route to import_api_schema
    with patch("backend.api_importer.import_api_schema") as mock_schema:
        mock_schema.return_value = {"imported_count": 8, "endpoints": ["/api/v1/users", "/api/v1/items"]}
        res_api = await recon_intent_router(target="http://target.local/swagger.json", mode="openapi", project=TEST_PROJECT)
        assert res_api["status"] == "success"
        assert res_api["routed_engine"] == "openapi_spec_importer"
        assert res_api["results"]["imported_count"] == 8

    print("  -> Passed: Recon facet accurately routed IP, URL, Domain, and OpenAPI targets.")


async def test_02_traffic_auto_routing():
    print("[*] [2/7] Testing Traffic Intent Router (Diffing & Response Distillation)...")
    db = SessionLocal()
    try:
        # Seed 2 logs for semantic diffing
        log1 = HttpLog(
            project=TEST_PROJECT,
            method="GET",
            url="http://target.local/api/profile",
            host="target.local",
            path="/api/profile",
            status_code=200,
            response_body='{"user_id": 101, "email": "alice@corp.local", "time": "2026-11-03T00:00:00Z"}'
        )
        log2 = HttpLog(
            project=TEST_PROJECT,
            method="GET",
            url="http://target.local/api/profile",
            host="target.local",
            path="/api/profile",
            status_code=200,
            response_body='{"user_id": 102, "email": "bob@corp.local", "time": "2026-11-03T00:00:05Z"}'
        )
        db.add_all([log1, log2])
        db.commit()
        id1, id2 = log1.id, log2.id
    finally:
        db.close()

    # Action: auto with log_id_a and log_id_b -> should auto-route to semantic diff
    diff_res = await traffic_intent_router(
        action="auto",
        log_id_a=id1,
        log_id_b=id2,
        project=TEST_PROJECT
    )
    assert diff_res["status"] == "success"
    assert diff_res["action"] == "semantic_diff"
    assert "similarity_ratio" in diff_res

    # Action: distill large response
    large_html = "<html><head><title>Admin Portal</title></head><body><form action='/login' method='POST'><input name='user'/><input name='pass'/></form>" + ("<div>Noise</div>" * 500) + "</body></html>"
    distill_res = await traffic_intent_router(
        action="distill",
        body=large_html,
        project=TEST_PROJECT
    )
    assert distill_res["status"] == "success"
    assert distill_res["action"] == "distill"
    assert "Distilled Security View" in distill_res["distilled"]["compact_summary"]

    # Action: vault -> stores payload into CapturedPayload and retrieves
    vault_res = await traffic_intent_router(
        action="vault",
        payload="' OR 1=1--",
        project=TEST_PROJECT
    )
    assert vault_res["status"] == "success"
    assert vault_res["action"] == "vault"
    assert any(p["payload"] == "' OR 1=1--" for p in vault_res["vault_entries"])

    # Action: send with WAF auto-heal
    mock_resp_403 = MagicMock()
    mock_resp_403.status_code = 403
    mock_resp_403.headers = {"server": "cloudflare"}
    mock_resp_403.text = "Forbidden - Cloudflare WAF Blocked"

    mock_resp_200 = MagicMock()
    mock_resp_200.status_code = 200
    mock_resp_200.headers = {"server": "cloudflare"}
    mock_resp_200.text = '{"success": true}'

    with patch("httpx.AsyncClient.request") as mock_req, \
         patch("backend.waf_mutator.mutate_payload") as mock_mut, \
         patch("backend.waf_mutator.generate_evasion_headers") as mock_hdr:
        mock_req.side_effect = [mock_resp_403, mock_resp_200]
        mock_mut.return_value = {"mutations": [{"payload": "%27%20OR%201%3D1--"}]}
        mock_hdr.return_value = {"X-Originating-IP": "127.0.0.1"}

        waf_res = await traffic_intent_router(
            url="http://target.local/search?q=' OR 1=1--",
            action="send",
            body="' OR 1=1--",
            project=TEST_PROJECT,
            allow_unobserved=True
        )
        assert waf_res["status"] == "success"
        assert waf_res.get("waf_auto_healed") is True

    print("  -> Passed: Traffic facet accurately handled semantic diff, distillation, vault, and WAF auto-heal.")


async def test_03_audit_auto_routing():
    print("[*] [3/7] Testing Audit Intent Router (BOLA vs Numeric Logic vs OAST)...")
    db = SessionLocal()
    try:
        # Multi-role sessions exist -> auto-routes to Two-Tier Access Control Orchestrator
        from backend.bola_matrix import set_identity_session
        set_identity_session(project=TEST_PROJECT, domain="api.corp.local", identity_role="admin", bearer_token="tok_admin_123")
        set_identity_session(project=TEST_PROJECT, domain="api.corp.local", identity_role="user", bearer_token="tok_user_456")
    finally:
        db.close()

    from backend.access_control_orchestrator import AccessControlOrchestrator
    with patch.object(AccessControlOrchestrator, "execute_full_campaign") as mock_orch:
        mock_orch.return_value = {
            "findings_summary": {"total_flagged": 1},
            "findings": [{"id": 101, "category": "BOLA"}]
        }
        res_authz = await audit_intent_router(
            target_url="http://api.corp.local/api/users/101",
            vuln_focus="auto",
            project=TEST_PROJECT
        )
        assert res_authz["status"] == "success"
        assert res_authz["routed_engine"] == "two_tier_access_control_orchestrator"
        assert res_authz["cvss_v4_baseline"]["cwe"] == "CWE-639"

    # Numeric / pricing parameters -> auto-routes to the workflow-aware Business Logic auditor
    with patch("backend.business_logic_auditor.audit_numeric_business_logic") as mock_logic:
        mock_logic.return_value = {"status": "completed", "findings": []}
        res_logic = await audit_intent_router(
            target_url="http://store.local/api/checkout?item_id=5&price=100&qty=2",
            vuln_focus="auto",
            project=TEST_PROJECT
        )
        assert res_logic["status"] == "success"
        assert res_logic["routed_engine"] == "business_logic_flow_auditor"
        assert "NUMERIC" in res_logic["vectors_tested"]
        assert res_logic["cvss_v4_baseline"]["cwe"] == "CWE-840"

    # SSRF / redirect parameters -> auto-routes to OAST Canary Sprayer
    with patch("backend.oast_sprayer.spray_oast_canaries") as mock_spray, \
         patch("backend.oast_engine.list_recent_oast_events") as mock_poll:
        mock_spray.return_value = {"canaries": ["canary_ssrf_token_123"]}
        mock_poll.return_value = []
        res_oast = await audit_intent_router(
            target_url="http://gateway.local/fetch?url=http://example.com",
            vuln_focus="auto",
            project=TEST_PROJECT
        )
        assert res_oast["status"] == "success"
        assert res_oast["routed_engine"] == "oast_canary_sprayer"
        assert res_oast["cvss_v4_baseline"]["cwe"] == "CWE-918"

    # Generic smart fuzzer fallback
    with patch("backend.fuzzer.run_fuzz_attack") as mock_fuzz:
        mock_fuzz.return_value = {"fuzz_completed": True, "anomalies": []}
        res_fuzz = await audit_intent_router(
            target_url="http://target.local/api/items",
            vuln_focus="fuzz",
            project=TEST_PROJECT
        )
        assert res_fuzz["status"] == "success"
        assert res_fuzz["routed_engine"] == "smart_param_fuzzer"
        assert mock_fuzz.call_args[1]["base_url"] == "http://target.local/api/items"

    print("  -> Passed: Audit facet accurately routed multi-role access control, numeric logic, SSRF, and smart fuzzer.")


async def test_03b_access_logic_chain():
    print("[*] [3b] Testing Access-Control + Business-Logic Chain (>=80% confidence gate)...")
    from backend import access_logic_chain

    # Direct engine test: a >=0.8 access-control finding is CONFIRMED and drives next_action;
    # a 0.75 numeric finding stays a review candidate and never confirms the flow alone.
    async def fake_bac(log_id, project="default", enumerate_idor=True, ws_broadcast_callback=None):
        return {"status": "success", "decision": "VULNERABLE", "confidence": 0.9,
                "vectors_tested": ["BFLA"], "idor_enumeration": [],
                "findings": [{"vector": "BFLA", "role": "user", "confidence": 0.9, "finding": {"id": 777}}]}

    async def fake_logic(log_id, project="default", ws_broadcast_callback=None):
        return {"status": "success", "decision": "VULNERABLE", "confidence": 0.75,
                "vectors_tested": ["NUMERIC"], "engines_run": ["numeric_logic"],
                "findings": [{"vector": "NUMERIC", "confidence": 0.75, "finding": {"id": 778}}]}

    with patch("backend.bola_matrix.audit_bac_flow", fake_bac), \
         patch("backend.business_logic_auditor.audit_business_logic_flow", fake_logic):
        res = await access_logic_chain.audit_access_and_logic_chain(log_id=1, project=TEST_PROJECT)
    assert res["decision"] == "VULNERABLE", res["decision"]
    assert res["confirmed_count"] == 1 and res["candidate_count"] == 1, res
    assert res["confidence"] == 0.9
    assert res["findings"][0]["vector"] == "BFLA"
    assert res["review_candidates"][0]["vector"] == "NUMERIC"
    assert res["next_action"]["tool"] == "proxsynth_verify_and_export"
    assert res["next_action"]["arguments"]["finding_id"] == 777
    assert res["next_action"]["auto_executable"] is True

    # Only sub-gate findings -> NEEDS_REVIEW, no auto-executable next_action.
    async def fake_bac_weak(log_id, project="default", enumerate_idor=True, ws_broadcast_callback=None):
        return {"status": "success", "decision": "LIKELY_SECURE", "confidence": 0.0,
                "vectors_tested": ["BOLA"], "idor_enumeration": [], "findings": []}

    with patch("backend.bola_matrix.audit_bac_flow", fake_bac_weak), \
         patch("backend.business_logic_auditor.audit_business_logic_flow", fake_logic):
        res2 = await access_logic_chain.audit_access_and_logic_chain(log_id=2, project=TEST_PROJECT)
    assert res2["decision"] == "NEEDS_REVIEW", res2["decision"]
    assert "next_action" not in res2 or res2.get("next_action", {}).get("auto_executable") is not True

    # Router wiring: a captured flow (log_id) under 'auto' chains both engines.
    db = SessionLocal()
    try:
        flow = HttpLog(project=TEST_PROJECT, method="POST", url="http://api.corp.local/api/orders/88/approve",
                       host="api.corp.local", path="/api/orders/88/approve",
                       request_headers="{}", request_body='{"status":"approved"}',
                       status_code=200, flag_status="CLEAN")
        db.add(flow); db.commit(); db.refresh(flow)
        flow_id = flow.id
    finally:
        db.close()

    with patch("backend.bola_matrix.audit_bac_flow", fake_bac), \
         patch("backend.business_logic_auditor.audit_business_logic_flow", fake_logic):
        res3 = await audit_intent_router(vuln_focus="auto", log_id=flow_id, project=TEST_PROJECT)
    assert res3["status"] == "success"
    assert res3["routed_engine"] == "access_and_logic_chain", res3.get("routed_engine")
    assert res3["decision"] == "VULNERABLE"
    assert res3["confidence_gate"] == 0.8
    print("  -> Passed: chain confirms >=80% findings, holds weaker leads as candidates, and auto-routes a captured flow.")


async def test_04_session_auto_routing():
    print("[*] [4/7] Testing Session Intent Router (Multi-Role Vault & Anti-CSRF)...")

    # 1. Action: set -> stores identity in ActiveSession
    res_set = await session_intent_router(
        domain="app.target.local",
        action="auto",
        role="victim_user",
        token="jwt_secret_token_999",
        headers={"X-Custom-Tenant": "tenant_42"},
        project=TEST_PROJECT
    )
    assert res_set["status"] == "success"
    assert res_set["action"] == "upsert_identity"
    assert res_set["role"] == "victim_user"

    # 2. Action: get -> retrieves identities for domain
    res_get = await session_intent_router(
        domain="app.target.local",
        action="auto",
        project=TEST_PROJECT
    )
    assert res_get["status"] == "success"
    assert res_get["action"] == "get_session_state"
    assert any(s["role"] == "victim_user" for s in res_get["identities"])

    print("  -> Passed: Session facet accurately managed multi-role vault identities.")


async def test_05_verify_export_auto_routing():
    print("[*] [5/7] Testing Verify & Export Router (Deterministic Gate + Nuclei YAML + CVSS v4.0)...")
    db = SessionLocal()
    try:
        log = HttpLog(
            project=TEST_PROJECT,
            method="POST",
            url="http://target.local/api/admin/delete",
            host="target.local",
            path="/api/admin/delete",
            status_code=200,
            response_body='{"status": "deleted", "admin": true}'
        )
        db.add(log)
        db.commit()

        finding = Finding(
            log_id=log.id,
            title="Broken Function Level Authorization on Admin Delete",
            category="BFLA",
            severity="HIGH",
            evidence="Replayed with unauthenticated token and returned 200 OK"
        )
        db.add(finding)
        db.commit()
        fid = finding.id
    finally:
        db.close()

    # Run verify and export in auto mode
    with patch("backend.verification_gate.verify_vulnerability_candidate") as mock_gate:
        mock_gate.return_value = {
            "verdict": "VERIFIED_EXPLOITABLE",
            "confidence": 0.95,
            "verification_evidence": "Deterministic 3-way replay confirmed BFLA privilege anomaly."
        }
        res_export = await verify_export_intent_router(
            finding_id=fid,
            format="auto",
            project=TEST_PROJECT
        )

    assert res_export["status"] == "success"
    assert "cvss_v4" in res_export
    assert res_export["cvss_v4"]["severity"] == "HIGH"
    assert "CVSS:4.0" in res_export["cvss_v4"]["vector"]
    assert "nuclei_yaml" in res_export
    assert "report_markdown" in res_export
    assert "VULNERABILITY DOSSIER" in res_export["report_markdown"]

    print("  -> Passed: Verify & Export facet synthesized deterministic PoC, Nuclei YAML, and CVSS v4.0 dossier.")


async def test_06_autonomous_step_execution():
    print("[*] [6/7] Testing Autonomous Step Router (Master Cognitive Coordinator)...")

    # Case A: Empty workspace -> prompts for recon
    cleanup_test_data()
    res_empty = await autonomous_step_router(project=TEST_PROJECT)
    assert res_empty["status"] == "success"
    assert res_empty["phase"] == "RECON_REQUIRED"

    import urllib.parse as _urlparse
    import backend.cognitive_hexagon as ch

    # No-network stand-ins for the phases that would otherwise do real HTTP (auto-capture send
    # in Step B3, chain replays in Step B2) so the state-machine order can be asserted offline.
    async def fake_send(url=None, action="auto", method="GET", project=None, **kw):
        wdb = SessionLocal()
        try:
            log = HttpLog(project=project or TEST_PROJECT, method=method, url=url,
                          host="api.testcorp.local", path=_urlparse.urlparse(url).path,
                          request_headers="{}", request_body="", status_code=200,
                          response_body='{"ok":1}', flag_status="UNFLAGGED")
            wdb.add(log); wdb.commit(); wdb.refresh(log); lid = log.id
        finally:
            wdb.close()
        return {"status": "success", "action": "send", "log_id": lid, "status_code": 200, "url": url}

    async def fake_chain(log_id, project="default", enumerate_idor=True, ws_broadcast_callback=None):
        return {"status": "success", "decision": "LIKELY_SECURE", "confidence": 0.0,
                "vectors_tested": ["BOLA"], "idor_enumeration": [], "findings": [],
                "review_candidates": [], "engines_run": [], "sub_decisions": {}}

    # Case B: a discovered GET object endpoint -> the overseer now AUTO-CAPTURES a flow first
    # (new Step B3 priority), materializing traffic the chain can later test.
    db = SessionLocal()
    try:
        asset = TargetAsset(project=TEST_PROJECT, host="api.testcorp.local")
        db.add(asset)
        db.commit()
        db.add(TargetEndpoint(asset_id=asset.id, path="/api/accounts/1", method="GET",
                              url="http://api.testcorp.local/api/accounts/1", tested_status="UNTESTED"))
        db.commit()
    finally:
        db.close()

    with patch.object(ch, "traffic_intent_router", fake_send):
        res_step = await autonomous_step_router(project=TEST_PROJECT)
    assert res_step["status"] == "success"
    assert res_step["phase"] == "AUTO_CAPTURE", res_step["phase"]
    db_c = SessionLocal()
    try:
        assert db_c.query(TargetEndpoint).filter(
            TargetEndpoint.path == "/api/accounts/1").first().tested_status == "CAPTURED"
    finally:
        db_c.close()

    # Case C: Verification loop test - unverified finding is verified once, stamped, and not re-verified
    db = SessionLocal()
    try:
        log_f = HttpLog(
            project=TEST_PROJECT,
            method="GET",
            url="http://api.testcorp.local/api/accounts/2",
            host="api.testcorp.local",
            path="/api/accounts/2",
            status_code=200
        )
        db.add(log_f)
        db.commit()

        crit_f = Finding(
            log_id=log_f.id,
            title="Critical IDOR in Accounts API",
            category="IDOR",
            severity="CRITICAL",
            evidence="Initial unverified candidate"
        )
        db.add(crit_f)
        db.commit()
        crit_id = crit_f.id
    finally:
        db.close()

    with patch("backend.verification_gate.verify_vulnerability_candidate") as mock_gate, \
         patch.object(ch, "traffic_intent_router", fake_send), \
         patch("backend.access_logic_chain.audit_access_and_logic_chain", fake_chain):
        mock_gate.return_value = {"verdict": "VERIFIED_EXPLOITABLE", "confidence": 0.99}
        # First step: should detect unverified finding and verify it (Step B precedes B2/B3)
        res_v1 = await autonomous_step_router(project=TEST_PROJECT)
        assert res_v1["status"] == "success"
        assert res_v1["phase"] == "VERIFICATION_AND_EXPORT"
        assert "CONFIRMED" in res_v1["action_taken"] or "Verdict:" in res_v1["action_taken"]

        # Check that DB was stamped with verdict
        db_check = SessionLocal()
        try:
            saved_f = db_check.query(Finding).filter(Finding.id == crit_id).first()
            assert "[ORACLE VERDICT:" in (saved_f.evidence or "")
            assert saved_f.log.flag_status == "CONFIRMED"
        finally:
            db_check.close()

        # Second step: the finding is stamped, so it must not re-verify; it advances to another phase.
        res_v2 = await autonomous_step_router(project=TEST_PROJECT)
        assert res_v2["status"] == "success"
        assert res_v2["phase"] != "VERIFICATION_AND_EXPORT"

    print("  -> Passed: Autonomous Step overseer evaluated state machine, resolved unverified findings without loops, and advanced.")


async def test_06b_full_autonomous_campaign():
    print("[*] [6b] Testing full autonomous engagement driver ('pentest <url>' -> finished)...")
    import backend.cognitive_hexagon as ch
    cleanup_test_data()

    spider_calls = {"n": 0}

    async def fake_spider(root_url, max_depth=2, max_pages=15, project="default"):
        spider_calls["n"] += 1
        db = SessionLocal()
        try:
            a = db.query(TargetAsset).filter(TargetAsset.project == project).first()
            if not a:
                a = TargetAsset(project=project, host="xxx.xxx.xyz"); db.add(a); db.commit(); db.refresh(a)
            # Non-object paths so Step B3 auto-capture does not fire here — this test targets the
            # recon handoff + loop-to-completion + residual gaps (auto-capture has its own test).
            for p in ["/about", "/contact"]:
                db.add(TargetEndpoint(asset_id=a.id, url="https://xxx.xxx.xyz" + p, path=p, tested_status="UNTESTED"))
            db.commit()
        finally:
            db.close()
        return {"discovered_endpoints": ["/api/orders/88", "/api/users/5"]}

    async def fake_audit(target_url=None, vuln_focus="auto", project=None, **kw):
        return {"status": "success", "facet": "audit", "routed_engine": "stub", "decision": "LIKELY_SECURE"}

    # A bare domain must follow the recon domain->spider handoff before the audit loop,
    # then run to COVERAGE_COMPLETE and surface the residual manual gaps.
    with patch("backend.spider_engine.crawl_and_map_target", fake_spider), \
         patch.object(ch, "audit_intent_router", fake_audit):
        res = await ch.run_cognitive_hexagon_campaign(target_url="xxx.xxx.xyz", project=TEST_PROJECT, max_steps=20)

    assert res["status"] == "completed", res["status"]
    assert spider_calls["n"] >= 1, "spider never ran for a bare-domain target (recon handoff gap)"
    assert res["reached_completion"] is True, res["final_phase"]
    assert res["metrics"]["endpoints_mapped"] == 2, res["metrics"]
    gaps = [g["gap"] for g in res["coverage_gaps"]["open_gaps"]]
    assert "insufficient_identities" in gaps and "no_mutation_traffic" in gaps, gaps
    assert res["next_action"]["tool"] == "proxsynth_session", res["next_action"]
    assert "engagement_report" in res

    # No-progress breaker: a router that never advances must halt, not spin.
    async def stuck_step(project=None, goal="auto", feedback=None):
        return {"status": "success", "phase": "VULNERABILITY_AUDIT", "action_taken": "same action"}

    with patch.object(ch, "autonomous_step_router", stuck_step):
        res2 = await ch.run_cognitive_hexagon_campaign(target_url="", project=TEST_PROJECT, max_steps=20, no_progress_limit=2)
    assert res2["final_phase"] == "NO_PROGRESS_HALT", res2["final_phase"]
    assert res2["steps_count"] < 20, res2["steps_count"]

    cleanup_test_data()
    print("  -> Passed: bare-domain recon handoff, loop-to-completion, residual-gap surfacing, and no-progress breaker.")


async def test_06c_auto_capture_phase():
    print("[*] [6c] Testing auto-capture (discovered GET object endpoint -> materialized flow)...")
    import backend.cognitive_hexagon as ch
    cleanup_test_data()

    # A discovered, UNTESTED GET endpoint with an object id in the path — nothing captured yet.
    db = SessionLocal()
    try:
        asset = TargetAsset(project=TEST_PROJECT, host="shop.local")
        db.add(asset); db.commit(); db.refresh(asset)
        db.add(TargetEndpoint(asset_id=asset.id, method="GET",
                              url="http://shop.local/api/orders/88", path="/api/orders/88",
                              tested_status="UNTESTED"))
        # A state-changing endpoint must NOT be auto-sent (side-effect safety).
        db.add(TargetEndpoint(asset_id=asset.id, method="POST",
                              url="http://shop.local/api/orders/88/approve", path="/api/orders/88/approve",
                              tested_status="UNTESTED"))
        db.commit()
    finally:
        db.close()

    sent = {"urls": []}

    import urllib.parse as _urlparse

    async def fake_send(url=None, action="auto", method="GET", project=None, **kw):
        sent["urls"].append((method, url))
        wdb = SessionLocal()
        try:
            log = HttpLog(project=project or TEST_PROJECT, method=method, url=url, host="shop.local",
                          path=_urlparse.urlparse(url).path,
                          request_headers="{}", request_body="", status_code=200,
                          response_body='{"id":88,"owner":"victim"}', flag_status="UNFLAGGED")
            wdb.add(log); wdb.commit(); wdb.refresh(log)
            lid = log.id
        finally:
            wdb.close()
        return {"status": "success", "facet": "traffic", "action": "send", "log_id": lid, "status_code": 200, "url": url}

    with patch.object(ch, "traffic_intent_router", fake_send):
        res = await autonomous_step_router(project=TEST_PROJECT)

    assert res["phase"] == "AUTO_CAPTURE", res["phase"]
    # Only the GET object endpoint was replayed; the POST approval endpoint was left untouched.
    assert sent["urls"] == [("GET", "http://shop.local/api/orders/88")], sent["urls"]
    assert res["capture_result"]["log_id"] is not None

    db = SessionLocal()
    try:
        get_ep = db.query(TargetEndpoint).filter(TargetEndpoint.path == "/api/orders/88").first()
        post_ep = db.query(TargetEndpoint).filter(TargetEndpoint.path == "/api/orders/88/approve").first()
        assert get_ep.tested_status == "CAPTURED", get_ep.tested_status
        assert post_ep.tested_status == "UNTESTED", post_ep.tested_status
        assert db.query(HttpLog).filter(HttpLog.project == TEST_PROJECT, HttpLog.path == "/api/orders/88").count() == 1
    finally:
        db.close()

    cleanup_test_data()
    print("  -> Passed: GET object endpoint auto-captured (flow materialized), mutation endpoint left for manual/consent.")


def test_07_fastmcp_mode_registration():
    print("[*] [7/7] Testing FastMCP Tool Mode Registration & Token Reduction Tier...")

    # Full Mode: >= 100 tools
    assert len(tm.TOOL_PERMS) >= 100

    # Power Mode: Hexagon surface (8) + 4 domain managers (12 total)
    assert len(tm.POWER_MODE_TOOLS) >= 12

    # Hexagon Mode: Curated super-tools (<= 20 tools)
    assert len(tm.HEXAGON_MODE_TOOLS) <= 20

    # Ensure all 8 Hexagon super-tools are in HEXAGON_MODE_TOOLS
    expected_super_tools = {
        "proxsynth_recon",
        "proxsynth_traffic",
        "proxsynth_audit",
        "proxsynth_session",
        "proxsynth_verify_and_export",
        "proxsynth_execute",
        "proxsynth_autonomous_step",
        "proxsynth_context",
    }
    assert expected_super_tools.issubset(tm.HEXAGON_MODE_TOOLS)

    # Calculate Token Overhead Reduction Percentage
    full_count = len(tm.TOOL_PERMS)
    hex_count = len(tm.HEXAGON_MODE_TOOLS)
    reduction_pct = round(((full_count - hex_count) / full_count) * 100, 1)
    print(f"  -> Full Mode Tools: {full_count}")
    print(f"  -> Hexagon Mode Tools: {hex_count}")
    print(f"  -> Prompt Schema Reduction: {reduction_pct}% (Target: >80%)")
    assert reduction_pct >= 80.0
    print("  -> Passed: FastMCP Hexagon Mode cuts tool schema token overhead by >80%.")


async def test_08_fastmcp_tool_exception_handling():
    print("[*] [8/8] Testing FastMCP Super-Tool Exception Handling & JSON Fallback...")

    with patch("mcp_core.tools.hexagon.recon_intent_router") as mock_router:
        mock_router.side_effect = RuntimeError("Simulated network timeout during recon")
        res_raw = await proxsynth_recon(target="invalid_target")
        parsed = json.loads(res_raw)
        assert parsed["status"] == "error"
        assert parsed["facet"] == "recon"
        assert "Simulated network timeout" in parsed["message"]

    with patch("mcp_core.tools.hexagon.audit_intent_router") as mock_router:
        mock_router.side_effect = ValueError("Corrupt request format")
        res_raw = await proxsynth_audit(target_url="http://example.local")
        parsed = json.loads(res_raw)
        assert parsed["status"] == "error"
        assert parsed["facet"] == "audit"
        assert "Corrupt request format" in parsed["message"]

    print("  -> Passed: FastMCP tools safely capture exceptions and return structured JSON errors.")


async def main():
    print("==================================================")
    print("RUNNING TDD SUITE: COGNITIVE PENTEST HEXAGON")
    print("==================================================")
    try:
        cleanup_test_data()
        await test_01_recon_auto_routing()
        await test_02_traffic_auto_routing()
        await test_03_audit_auto_routing()
        await test_03b_access_logic_chain()
        await test_04_session_auto_routing()
        await test_05_verify_export_auto_routing()
        await test_06_autonomous_step_execution()
        await test_06b_full_autonomous_campaign()
        await test_06c_auto_capture_phase()
        test_07_fastmcp_mode_registration()
        await test_08_fastmcp_tool_exception_handling()
    finally:
        cleanup_test_data()
    print("==================================================")
    print("ALL COGNITIVE PENTEST HEXAGON TESTS PASSED (100%)")
    print("==================================================")


if __name__ == "__main__":
    asyncio.run(main())
