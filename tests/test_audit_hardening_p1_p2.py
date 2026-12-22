"""Regression tests for P1 (scope/route guard, exploit chainer live mode,
reproducibility, focus routing) and P2 (coverage retry/claim semantics,
markdown coverage rendering, CWE/CVSS maps, per-category swarm workers).
"""

import asyncio
import json
import unittest
from datetime import datetime
from unittest.mock import AsyncMock, patch

from backend.database import (
    SessionLocal,
    init_db,
    HttpLog,
    Finding,
    TargetAsset,
    TargetEndpoint,
    TestingHypothesis,
)
from backend.coverage_matrix import (
    VULN_TEST_CATEGORIES,
    build_coverage_matrix_for_project,
    claim_matrix_cell,
    coverage_score,
    generate_coverage_markdown_table,
    get_coverage_audit_report,
    next_untested_cells,
    update_matrix_cell,
)
from backend.scoped_http import ScopeBlockedError, ensure_probe_allowed
from backend.exploit_chainer import (
    ACTIVE_EXPLOIT_CHAINS,
    synthesize_exploit_chains,
    execute_exploit_chain,
    reproduce_finding,
)


class _BaseProjectTest(unittest.TestCase):
    project = "test_audit_hardening_p1p2_proj"

    def setUp(self):
        init_db()
        self.db = SessionLocal()
        self._cleanup()

    def _cleanup(self):
        logs = self.db.query(HttpLog).filter(HttpLog.project == self.project).all()
        for l in logs:
            self.db.query(Finding).filter(Finding.log_id == l.id).delete(synchronize_session=False)
            self.db.delete(l)
        self.db.query(TestingHypothesis).filter(TestingHypothesis.project == self.project).delete(
            synchronize_session=False
        )
        asset_ids = [a.id for a in self.db.query(TargetAsset).filter(TargetAsset.project == self.project).all()]
        if asset_ids:
            self.db.query(TargetEndpoint).filter(TargetEndpoint.asset_id.in_(asset_ids)).delete(
                synchronize_session=False
            )
            self.db.query(TargetAsset).filter(TargetAsset.id.in_(asset_ids)).delete(synchronize_session=False)
        self.db.commit()
        self.db.expire_all()
        for cid in [c for c, v in ACTIVE_EXPLOIT_CHAINS.items() if v.get("project") == self.project]:
            ACTIVE_EXPLOIT_CHAINS.pop(cid, None)

    def tearDown(self):
        self._cleanup()
        self.db.close()

    def _seed_endpoint(self, host="hardening.local", method="GET", path="/api/item",
                       url=None, params="[]"):
        asset = TargetAsset(project=self.project, host=host)
        self.db.add(asset)
        self.db.commit()
        self.db.refresh(asset)
        ep = TargetEndpoint(
            asset_id=asset.id,
            method=method,
            path=path,
            url=url or f"http://{host}{path}",
            parameters=params,
            tested_status="UNTESTED",
        )
        self.db.add(ep)
        self.db.commit()
        self.db.refresh(ep)
        return asset, ep

    def _seed_log(self, url="http://target.local/fetch?url=http://example.com",
                  method="GET", req_body="", resp_body="", host="target.local", path="/fetch"):
        log = HttpLog(
            project=self.project,
            agent_id="primary_agent",
            source="TEST",
            method=method,
            url=url,
            host=host,
            path=path,
            status_code=200,
            request_headers="{}",
            request_body=req_body,
            response_headers="{}",
            response_body=resp_body,
            timestamp=datetime.now(),
        )
        self.db.add(log)
        self.db.commit()
        self.db.refresh(log)
        return log

    def _seed_finding(self, log, category="SSRF", title="SSRF", evidence="",
                      verification_status="VERIFIED_BY_ORACLE", snapshot=None,
                      parameter=None, payload=None):
        finding = Finding(
            log_id=log.id,
            title=title,
            severity="HIGH",
            category=category,
            evidence=evidence,
            description="",
            verification_status=verification_status,
            oracle_name="TEST_ORACLE",
            parameter=parameter,
            payload=payload,
            request_snapshot=json.dumps(snapshot) if snapshot else None,
        )
        self.db.add(finding)
        self.db.commit()
        self.db.refresh(finding)
        return finding


class TestScopeRouteGuard(_BaseProjectTest):
    def test_self_loop_url_is_blocked(self):
        allowed, reason = asyncio.run(
            ensure_probe_allowed(self.project, "http://127.0.0.1:8000/self", require_observed=False)
        )
        self.assertFalse(allowed)
        self.assertTrue(reason)

    def test_unobserved_route_in_populated_project_is_blocked(self):
        self._seed_endpoint()
        allowed, reason = asyncio.run(
            ensure_probe_allowed(self.project, "http://hardening.local/never-seen")
        )
        self.assertFalse(allowed)
        self.assertIn("not observed", reason.lower())

    def test_observed_route_is_allowed(self):
        self._seed_endpoint(path="/api/item")
        allowed, reason = asyncio.run(
            ensure_probe_allowed(self.project, "http://hardening.local/api/item")
        )
        self.assertTrue(allowed, reason)

    def test_probe_raises_scope_blocked_for_unobserved_route(self):
        from backend.autonomous_engine import _probe_cors
        self._seed_endpoint()
        with self.assertRaises(ScopeBlockedError):
            asyncio.run(_probe_cors("http://hardening.local/never-seen", "GET", {}, project=self.project))


class TestFocusRouting(unittest.TestCase):
    def test_specific_categories_route_before_generic_buckets(self):
        from backend.cognitive_hexagon import _audit_focus_from_suggestion
        cases = {
            "Open Redirect": "open_redirect",
            "Unrestricted File Upload": "upload",
            "LFI / Path Traversal": "lfi",
            "XXE Injection": "xxe",
            "Cross-Site Request Forgery (CSRF)": "csrf",
            "CORS Misconfiguration": "cors",
            "Race Condition (TOCTOU)": "race",
            "Web Cache Poisoning": "cache",
            "JWT Token Tampering": "jwt",
            "HTTP Request Smuggling": "smuggling",
            "Server-Side Request Forgery (SSRF / Out-of-Band)": "oast",
            "Broken Object Level Authorization (BOLA / IDOR)": "access_control",
            "Reflected XSS": "xss",
            "SQL Injection": "fuzz",
        }
        for label, expected in cases.items():
            self.assertEqual(
                _audit_focus_from_suggestion({"focus": label}), expected,
                f"{label!r} routed wrong",
            )


class TestCoverageExecutorAndReporting(_BaseProjectTest):
    def test_blocked_cell_retry_cap_concludes_not_applicable(self):
        _, ep = self._seed_endpoint()
        r1 = update_matrix_cell(self.project, ep.id, "RACE_CONDITION", "BLOCKED", "waf", db=self.db)
        self.assertEqual(r1["cell_status"], "BLOCKED")
        self.assertEqual(r1["attempts"], 1)
        self.assertEqual(r1["blocked_reason"], "waf")

        pending = next_untested_cells(self.project, limit=100, db=self.db)
        cell = next(c for c in pending if c["category"] == "RACE_CONDITION")
        self.assertEqual(cell["attempts"], 1)
        self.assertEqual(cell["blocked_reason"], "waf")

        update_matrix_cell(self.project, ep.id, "RACE_CONDITION", "BLOCKED", "waf", db=self.db)
        r3 = update_matrix_cell(self.project, ep.id, "RACE_CONDITION", "BLOCKED", "waf", db=self.db)
        self.assertEqual(r3["cell_status"], "NOT_APPLICABLE")
        self.assertEqual(r3["attempts"], 3)

        matrix = build_coverage_matrix_for_project(self.project, db=self.db)
        self.assertEqual(matrix["tested_cells_count"], 1)
        cell_row = next(r for r in matrix["matrix"] if r["endpoint_id"] == ep.id)
        self.assertEqual(cell_row["cells"]["RACE_CONDITION"]["status"], "NOT_APPLICABLE")

    def test_claim_matrix_cell_is_exclusive(self):
        self.db.commit()
        _, ep = self._seed_endpoint()
        first = claim_matrix_cell(ep.id, "CSRF", claimed_by="worker-a")
        self.assertTrue(first["claimed"])
        second = claim_matrix_cell(ep.id, "CSRF", claimed_by="worker-b")
        self.assertFalse(second["claimed"])
        self.assertIn("claimed", (second.get("reason") or "").lower())

        # A concluded cell cannot be claimed again.
        update_matrix_cell(self.project, ep.id, "CSRF", "PASSED_CLEAN", "done", db=self.db)
        third = claim_matrix_cell(ep.id, "CSRF", claimed_by="worker-c")
        self.assertFalse(third["claimed"])

    def test_markdown_renders_all_16_categories_and_probe_depth_notes(self):
        _, ep = self._seed_endpoint()
        report = get_coverage_audit_report(self.project, db=self.db)
        md = report["markdown_table"]
        for label in ("BOLA", "BFLA", "INJ/FUZZ", "OAST", "MASS", "LOGIC", "AUTH",
                      "CSRF", "REDIR", "XXE", "SMUG", "CACHE", "RACE", "CORS",
                      "LFI", "UPLOAD"):
            self.assertIn(f"| {label} ", md)
        self.assertEqual(set(report["probe_depth_notes"].keys()), set(VULN_TEST_CATEGORIES))
        self.assertIn("LFI_PATH_TRAVERSAL", report["probe_depth_notes"])

    def test_worker_swarm_claims_and_audits_open_cells(self):
        from backend.autonomous_engine import AutonomousPentestEngine
        from backend.worker_swarm import CoverageCategoryWorker, run_coverage_swarm

        _, ep = self._seed_endpoint()
        calls = []

        async def fake_audit(engine_self, ep_arg, cat, sem=None):
            calls.append((ep_arg.id, cat))
            update_matrix_cell(engine_self.project, ep_arg.id, cat, "PASSED_CLEAN", "audited by swarm")

        with patch.object(AutonomousPentestEngine, "audit_endpoint_category", new=fake_audit):
            res = asyncio.run(run_coverage_swarm(
                project=self.project, categories=["CSRF"], concurrency=3, max_cells=5
            ))
        self.assertEqual(res["cells_targeted"], 1)
        self.assertEqual(res["claimed_count"], 1)
        self.assertEqual(calls, [(ep.id, "CSRF")])
        report = res["reports"][0]
        self.assertTrue(report["details"]["claimed"])
        self.assertEqual(report["details"]["cell_status"], "PASSED_CLEAN")

        # Two workers racing for the same open cell: exactly one wins the claim.
        self._cleanup()
        _, ep2 = self._seed_endpoint()
        self.db.commit()

        async def slow_audit(engine_self, ep_arg, cat, sem=None):
            await asyncio.sleep(0.05)
            calls.append((ep_arg.id, cat))
            update_matrix_cell(engine_self.project, ep_arg.id, cat, "PASSED_CLEAN", "slow audit")

        async def run_pair():
            w1 = CoverageCategoryWorker(
                target=f"http://hardening.local{ep2.path}", project=self.project,
                category="CORS_MISCONFIG", endpoint_id=ep2.id, claim_owner="owner-a",
            )
            w2 = CoverageCategoryWorker(
                target=f"http://hardening.local{ep2.path}", project=self.project,
                category="CORS_MISCONFIG", endpoint_id=ep2.id, claim_owner="owner-b",
            )
            return await asyncio.gather(w1.run(), w2.run())

        with patch.object(AutonomousPentestEngine, "audit_endpoint_category", new=slow_audit):
            r1, r2 = asyncio.run(run_pair())
        claimed_flags = sorted([
            bool((r1.get("details") or {}).get("claimed")),
            bool((r2.get("details") or {}).get("claimed")),
        ])
        self.assertEqual(claimed_flags, [False, True])
        claimed_reports = [r for r in (r1, r2) if (r.get("details") or {}).get("claimed")]
        self.assertEqual(len(claimed_reports), 1)


class TestAutonomousStateTransitions(_BaseProjectTest):
    def test_scope_blocked_probe_becomes_not_applicable_cell(self):
        from backend.autonomous_engine import AutonomousPentestEngine
        asset = TargetAsset(project=self.project, host="127.0.0.1")
        self.db.add(asset)
        self.db.commit()
        self.db.refresh(asset)
        ep = TargetEndpoint(
            asset_id=asset.id,
            method="GET",
            path="/self",
            url="http://127.0.0.1:8000/self",
            parameters="[]",
            tested_status="UNTESTED",
        )
        self.db.add(ep)
        self.db.commit()
        self.db.refresh(ep)
        ep_id = ep.id
        self.db.expunge(ep)
        self.db.expunge(asset)
        self.db.commit()

        engine = AutonomousPentestEngine(target="http://127.0.0.1:8000/self", project=self.project)
        asyncio.run(engine.audit_endpoint_category(ep, "CORS_MISCONFIG"))

        self.db.expire_all()
        matrix = build_coverage_matrix_for_project(self.project, db=self.db)
        row = next(r for r in matrix["matrix"] if r["endpoint_id"] == ep_id)
        cell = row["cells"]["CORS_MISCONFIG"]
        self.assertEqual(cell["status"], "NOT_APPLICABLE")
        self.assertIn("scope/route guard", cell["notes"].lower())
        self.assertEqual(matrix["tested_cells_count"], 1)


class _FakeResp:
    def __init__(self, status_code=200, text="", headers=None):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}


class _FakeLiveClient:
    """Routes exploit-chain live verification requests by URL markers."""

    def __init__(self, *args, **kwargs):
        self.requests = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    async def request(self, method="GET", url="", headers=None, content=None, params=None, **kwargs):
        import urllib.parse
        self.requests.append({"method": method, "url": url, "headers": headers or {}, "content": content})
        decoded = urllib.parse.unquote(url or "")
        if "169.254.169.254/latest/api/token" in decoded:
            return _FakeResp(200, "imdsv2-token-abcdef1234567890")
        if "169.254.169.254/latest/meta-data/iam/security-credentials" in decoded:
            return _FakeResp(200, json.dumps({
                "Code": "Success",
                "AccessKeyId": "AKIAIOSFODNN7EXAMPLE",
                "SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "Token": "SI_SECRET_SESSIONTOKEN_NX7Q2W4E",
            }))
        if "169.254.169.254" in decoded or "metadata.google.internal" in decoded:
            return _FakeResp(404, "not found")
        if "http://example.com" in decoded:
            return _FakeResp(200, "benign baseline body")
        if "/api/users/42" in decoded and decoded.endswith("/users/42"):
            return _FakeResp(200, '{"id":42,"email":"owner@corp.local","role":"user"}')
        if "/api/users/admin" in decoded:
            return _FakeResp(200, '{"id":"admin","role":"admin","is_admin":true}')
        if "/api/users/" in decoded:
            return _FakeResp(404, '{"error":"not found"}')
        if "/fetch" in decoded:
            return _FakeResp(200, "fetch ok")
        return _FakeResp(200, "ok")


class TestExploitChainerLiveMode(_BaseProjectTest):
    def _client_patch(self):
        return patch("backend.exploit_chainer.httpx.AsyncClient", _FakeLiveClient)

    def test_ssrf_chain_live_verifies_metadata_and_credentials(self):
        log = self._seed_log(
            url="http://target.local/fetch?url=http://example.com",
            resp_body="ok",
        )
        finding = self._seed_finding(
            log,
            category="SSRF",
            title="Server-Side Request Forgery",
            evidence="url parameter fetches arbitrary hosts",
            snapshot={
                "method": "GET",
                "url": "http://target.local/fetch?url=http://example.com",
                "headers": {},
                "body": "",
            },
        )
        synth = synthesize_exploit_chains(project=self.project, min_confidence=0.5)
        ssrf_chains = [c for c in synth["chains"] if c["category"] == "SSRF_CLOUD_PIVOT"]
        self.assertTrue(ssrf_chains)

        with self._client_patch():
            res = execute_exploit_chain(ssrf_chains[0]["chain_id"], live_execution=True, project=self.project)

        self.assertEqual(res["overall_status"], "VERIFIED")
        statuses = [h["status"] for h in res["hop_results"]]
        self.assertEqual(statuses, ["VERIFIED", "VERIFIED", "VERIFIED"])
        crown = res["hop_results"][-1]
        self.assertIn("credential", crown["evidence"].lower())

    def test_bola_chain_without_crown_jewel_assertion_is_impact_inferred(self):
        log = self._seed_log(
            url="http://target.local/api/users/42",
            path="/api/users/42",
        )
        self._seed_finding(
            log,
            category="BOLA_IDOR",
            title="Broken Object Level Authorization",
            evidence="id 42 object accessible",
            snapshot={
                "method": "GET",
                "url": "http://target.local/api/users/42",
                "headers": {},
                "body": "",
            },
        )
        synth = synthesize_exploit_chains(project=self.project, min_confidence=0.5)
        bola_chains = [c for c in synth["chains"] if c["category"] == "BOLA_PRIVILEGE_ESCALATION"]
        self.assertTrue(bola_chains)

        with self._client_patch():
            res = execute_exploit_chain(bola_chains[0]["chain_id"], live_execution=True, project=self.project)

        self.assertEqual(res["overall_status"], "IMPACT_INFERRED")
        statuses = [h["status"] for h in res["hop_results"]]
        self.assertEqual(statuses, ["VERIFIED", "VERIFIED", "IMPACT_INFERRED"])

    def test_unverified_foothold_is_not_promoted(self):
        log = self._seed_log(
            url="http://target.local/fetch?url=http://example.com",
        )
        self._seed_finding(
            log,
            category="SSRF",
            title="Server-Side Request Forgery",
            evidence="candidate only",
            verification_status="UNVERIFIED",
            snapshot={
                "method": "GET",
                "url": "http://target.local/fetch?url=http://example.com",
                "headers": {},
                "body": "",
            },
        )
        synth = synthesize_exploit_chains(project=self.project, min_confidence=0.5)
        ssrf_chains = [c for c in synth["chains"] if c["category"] == "SSRF_CLOUD_PIVOT"]
        self.assertTrue(ssrf_chains)
        with self._client_patch():
            res = execute_exploit_chain(ssrf_chains[0]["chain_id"], live_execution=True, project=self.project)
        self.assertEqual(res["hop_results"][0]["status"], "UNVERIFIED")
        self.assertNotEqual(res["overall_status"], "VERIFIED")


class TestReproduceFinding(_BaseProjectTest):
    def _seed_xss(self):
        log = self._seed_log(url="http://target.local/search?q=hello", path="/search")
        finding = self._seed_finding(
            log,
            category="XSS",
            title="Reflected XSS",
            evidence="reflected marker",
            verification_status="VERIFIED_BY_ORACLE",
            snapshot={
                "method": "GET",
                "url": "http://target.local/search?q=hello",
                "headers": {},
                "body": "",
            },
            parameter="q",
            payload="<script>alert(1)</script>",
        )
        return finding

    def test_reproduce_finding_counts_confirmed_attempts(self):
        finding = self._seed_xss()
        confirmed = {
            "verdict": "VERIFIED_EXPLOITABLE",
            "verification_status": "VERIFIED_BY_ORACLE",
            "is_confirmed": True,
            "confidence": 0.95,
            "oracle_name": "DOM_XSS_EXECUTION_ORACLE",
            "evidence": "dialog fired",
        }
        mock = AsyncMock(side_effect=[confirmed, confirmed])
        with patch("backend.verification_gate.verify_vulnerability_candidate", mock):
            res = reproduce_finding(finding.id, project=self.project, attempts=2)
        self.assertTrue(res["reproduced"])
        self.assertEqual(res["confirmed_attempts"], 2)
        self.assertEqual(len(res["verdicts"]), 2)
        self.assertIn("curl", res["poc"])
        self.assertIn("TARGET_URL", res["poc_script"])
        self.assertEqual(mock.await_count, 2)

    def test_reproduce_finding_non_deterministic_is_not_reproduced(self):
        finding = self._seed_xss()
        confirmed = {
            "verdict": "VERIFIED_EXPLOITABLE",
            "verification_status": "VERIFIED_BY_ORACLE",
            "is_confirmed": True,
            "confidence": 0.9,
            "oracle_name": "DOM_XSS_EXECUTION_ORACLE",
            "evidence": "fired",
        }
        unconfirmed = {
            "verdict": "FALSE_POSITIVE",
            "verification_status": "FALSE_POSITIVE",
            "is_confirmed": False,
            "confidence": 0.9,
            "oracle_name": "DOM_XSS_EXECUTION_ORACLE",
            "evidence": "no dialog",
        }
        mock = AsyncMock(side_effect=[confirmed, unconfirmed])
        with patch("backend.verification_gate.verify_vulnerability_candidate", mock):
            res = reproduce_finding(finding.id, project=self.project, attempts=2)
        self.assertFalse(res["reproduced"])
        self.assertEqual(res["confirmed_attempts"], 1)

    def test_missing_finding_returns_error(self):
        res = reproduce_finding(99999999, project=self.project, attempts=1)
        self.assertEqual(res["status"], "error")
        self.assertFalse(res["reproduced"])


class TestCweAndCvssMaps(unittest.TestCase):
    def test_poc_generator_cwe_for_all_categories(self):
        from backend.poc_generator import _match_cwe
        expected = {
            ("LFI_PATH_TRAVERSAL", "Path Traversal"): "CWE-22",
            ("XXE_DESERIALIZE", "XML External Entity"): "CWE-611",
            ("CSRF", "Cross-Site Request Forgery"): "CWE-352",
            ("CORS_MISCONFIG", "CORS Misconfiguration"): "CWE-942",
            ("OPEN_REDIRECT", "Open Redirect"): "CWE-601",
            ("FILE_UPLOAD", "Unrestricted File Upload"): "CWE-434",
            ("RACE_CONDITION", "Race Condition"): "CWE-362",
            ("REQUEST_SMUGGLING", "HTTP Request Smuggling"): "CWE-444",
            ("CACHE_POISONING", "Web Cache Poisoning"): "CWE-349",
            ("AUTH_JWT_SECURITY", "JWT Security"): "CWE-347",
            ("MASS_ASSIGNMENT", "Mass Assignment"): "CWE-915",
            ("BUSINESS_LOGIC", "Business Logic Flaw"): "CWE-840",
            ("BFLA_ACCESS", "Broken Function Level Authorization"): "CWE-285",
            ("BOLA_IDOR", "Broken Object Level Authorization"): "CWE-639",
            ("INJECTION_FUZZ", "SQL Injection"): "CWE-89",
            ("OAST_BLIND_CANARY", "SSRF"): "CWE-918",
        }
        for (cat, title), cwe in expected.items():
            self.assertEqual(_match_cwe(cat, title)["cwe_id"], cwe, f"{cat}/{title}")

    def test_hexagon_cvss_covers_all_16_categories(self):
        from backend.cognitive_hexagon import get_cvss_v4_rating
        expected = {
            "BOLA_IDOR": "CWE-639",
            "BFLA_ACCESS": "CWE-285",
            "INJECTION_FUZZ": "CWE-89",
            "OAST_BLIND_CANARY": "CWE-918",
            "MASS_ASSIGNMENT": "CWE-915",
            "BUSINESS_LOGIC": "CWE-840",
            "AUTH_JWT_SECURITY": "CWE-347",
            "CSRF": "CWE-352",
            "OPEN_REDIRECT": "CWE-601",
            "XXE_DESERIALIZE": "CWE-611",
            "REQUEST_SMUGGLING": "CWE-444",
            "CACHE_POISONING": "CWE-349",
            "RACE_CONDITION": "CWE-362",
            "CORS_MISCONFIG": "CWE-942",
            "LFI_PATH_TRAVERSAL": "CWE-22",
            "FILE_UPLOAD": "CWE-434",
        }
        for cat, cwe in expected.items():
            self.assertEqual(get_cvss_v4_rating(cat)["cwe"], cwe, cat)

    def test_nuclei_cwe_references_cover_all_categories(self):
        from backend.nuclei_generator import _map_cwe_reference
        expected = {
            "BOLA_IDOR": "639",
            "BFLA_ACCESS": "285",
            "INJECTION_FUZZ": "89",
            "OAST_BLIND_CANARY": "918",
            "MASS_ASSIGNMENT": "915",
            "BUSINESS_LOGIC": "840",
            "AUTH_JWT_SECURITY": "347",
            "CSRF": "352",
            "OPEN_REDIRECT": "601",
            "XXE_DESERIALIZE": "611",
            "REQUEST_SMUGGLING": "444",
            "CACHE_POISONING": "349",
            "RACE_CONDITION": "362",
            "CORS_MISCONFIG": "942",
            "LFI_PATH_TRAVERSAL": "22",
            "FILE_UPLOAD": "434",
        }
        for cat, cwe_num in expected.items():
            refs = _map_cwe_reference(cat)
            self.assertTrue(
                any(f"/definitions/{cwe_num}.html" in r for r in refs),
                f"{cat} -> {refs}",
            )


if __name__ == "__main__":
    unittest.main()
