"""Regression tests for the codebase audit/hardening pass (security + contract bugs)."""

from __future__ import annotations

import asyncio
import json
import os
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

import backend.app as app_module
from backend import (
    bounty_program,
    custom_headers,
    finding_store,
    forward_proxy,
    hitl,
    intercept_manager,
    security_utils,
    scope_policy,
)
from backend.database import (
    ActiveSession,
    AgentCommandLog,
    BountyProgram,
    EngagementAuditLog,
    EngagementScope,
    EvidenceRecord,
    Finding,
    HitlApproval,
    HttpLog,
    OastEvent,
    Project,
    ProjectHeader,
    SessionLocal,
    TargetAsset,
)
from backend.oast_engine import record_oast_hit

PREFIX = "ahr-"


def _uid(label: str = "t") -> str:
    return f"{PREFIX}{label}-{uuid.uuid4().hex[:8]}".lower()


def _cleanup() -> None:
    db = SessionLocal()
    try:
        like = PREFIX + "%"
        log_ids = [r[0] for r in db.query(HttpLog.id).filter(HttpLog.project.like(like)).all()]
        if log_ids:
            db.query(Finding).filter(Finding.log_id.in_(log_ids)).delete(synchronize_session=False)
        for model in (
            Finding,
            ProjectHeader,
            HttpLog,
            EvidenceRecord,
            EngagementAuditLog,
            EngagementScope,
            BountyProgram,
            OastEvent,
            ActiveSession,
            AgentCommandLog,
            HitlApproval,
            TargetAsset,
            Project,
        ):
            col = getattr(model, "project", None)
            if col is not None:
                db.query(model).filter(col.like(like)).delete(synchronize_session=False)
        db.commit()
    except Exception:
        db.rollback()
    finally:
        db.close()
    try:
        intercept_manager.invalidate_scope_cache()
    except Exception:
        pass


def _make_project(name: str, *, strict: bool = False) -> None:
    db = SessionLocal()
    try:
        db.add(Project(
            name=name,
            description="audit regression test",
            scope_enabled=True,
            allowed_hosts=json.dumps(["*"]),
            blocked_patterns=json.dumps([]),
            allow_internal_networks=True,
            verify_ssl=False,
            strict_mode=strict,
            lab_permissive=not strict,
        ))
        db.commit()
    finally:
        db.close()


class AuditHardeningRegressionTests(unittest.TestCase):
    def setUp(self):
        _cleanup()
        self.client = TestClient(app_module.app)

    def tearDown(self):
        _cleanup()

    def test_scope_userinfo_and_ipv6_host_parsing(self):
        scope_data = {"scope_enabled": True, "allowed_hosts": ["allowed.test"], "blocked_patterns": []}
        ok, _ = intercept_manager._evaluate_scope_rules("p", "http://allowed.test:80@evil.test/x", scope_data)
        self.assertFalse(ok, "userinfo URL must not bypass allowed_hosts")
        ok, _ = intercept_manager._evaluate_scope_rules("p", "http://[2001:db8::1]/x", {"scope_enabled": True, "allowed_hosts": ["2001:db8::1"]})
        self.assertTrue(ok)

    def test_loopback_alias_detection_and_self_loop(self):
        for host in ("127.1", "2130706433", "127.0.0.2", "localhost.", "::ffff:127.0.0.1", "0x7f.0.0.1"):
            self.assertTrue(security_utils.is_loopback_or_unspecified_host(host), host)
        self.assertFalse(security_utils.is_loopback_or_unspecified_host("10.0.0.5"))
        with patch.dict(os.environ, {"PROXSYNTH_PROXY_PORT": "8088"}):
            blocked, _ = intercept_manager._is_self_loop("http://127.1:8088/")
            self.assertTrue(blocked)

    def test_ipv4_mapped_ipv6_scope_and_ssrf(self):
        name = _uid("mapped")
        _make_project(name)
        scope_policy.upsert_scope(name, allowed_domains=["*"], denied_cidrs=["169.254.0.0/16"])
        self.assertFalse(scope_policy.check(name, "http://[::ffff:169.254.169.254]/", "web")["allowed"])
        self.assertFalse(security_utils.check_ssrf_safety("http://[::ffff:169.254.169.254]/", allow_internal=True)[0])
        self.assertFalse(security_utils.check_ssrf_safety("http://[::ffff:a9fe:a9fe]/", allow_internal=True)[0])

    def test_strict_ports_only_and_empty_host_fail_closed(self):
        name = _uid("strict")
        _make_project(name)
        scope_policy.upsert_scope(name, allowed_ports=[443], strict_mode=True, default_policy="deny")
        res = scope_policy.check(name, "http://evil.example/", "web")
        self.assertFalse(res["allowed"])
        self.assertIn("strict_mode_empty_allowlists", res["reason"])
        res_empty = scope_policy.check(name, "", "web")
        self.assertFalse(res_empty["allowed"])
        self.assertIn("missing_target_host", res_empty["reason"])

    def test_domain_boundary_matching_and_lookalike_hosts(self):
        self.assertFalse(security_utils.domain_matches("bank.com.evil.com", "bank.com"))
        self.assertFalse(security_utils.domain_matches("notbank.com", "bank.com"))
        self.assertTrue(security_utils.domain_matches("sub.bank.com", "bank.com"))
        self.assertTrue(security_utils.domain_matches("bank.com", "bank.com"))

        name = _uid("sess")
        _make_project(name)
        sess = ActiveSession(project=name, domain="bank.com", identity_role="primary")
        sess.set_encrypted_state({"cookies": [{"name": "sid", "value": "secret"}], "auth_headers": {"Authorization": "Bearer t"}})
        db = SessionLocal()
        try:
            db.add(sess)
            db.commit()
        finally:
            db.close()
        self.assertEqual(forward_proxy._get_active_cookies_for_host("bank.com.evil.com", name), {})
        self.assertEqual(forward_proxy._get_active_cookies_for_host("bank.com", name).get("sid"), "secret")
        from mcp_core.gateway import _extract_domain_cookies
        self.assertEqual(_extract_domain_cookies("http://bank.com.evil.com/", name), {})
        self.assertEqual(_extract_domain_cookies("http://bank.com/", name).get("sid"), "secret")

    def test_oast_unknown_token_is_ignored(self):
        name = _uid("oast")
        _make_project(name)
        self.assertIsNone(record_oast_hit(token="unknown-token-not-registered", project=name))
        db = SessionLocal()
        try:
            self.assertEqual(db.query(OastEvent).filter(OastEvent.project == name).count(), 0)
            self.assertEqual(db.query(Finding).filter(Finding.project == name).count(), 0)
        finally:
            db.close()

    def test_cross_origin_redirect_drops_unscoped_project_header(self):
        name = _uid("redir")
        _make_project(name)
        custom_headers.upsert_project_header(name, "X-Global-Secret", "sekret-value", is_secret=True)

        class _Resp:
            def __init__(self, status, headers):
                self.status_code = status
                self.headers = headers

        class _FakeClient:
            def __init__(self):
                self.seen = []

            async def request(self, **kwargs):
                self.seen.append(dict(kwargs.get("headers") or {}))
                if len(self.seen) == 1:
                    return _Resp(302, {"location": "https://other.example/next"})
                return _Resp(200, {})

        client = _FakeClient()
        asyncio.run(custom_headers.request_with_safe_redirects(
            client, "GET", "https://api.example/start", headers={}, project=name,
        ))
        self.assertIn("X-Global-Secret", client.seen[0])
        self.assertNotIn("X-Global-Secret", client.seen[1])

    def test_record_finding_sets_project_and_verification_gate_isolates_projects(self):
        name = _uid("find")
        other = _uid("other")
        _make_project(name)
        _make_project(other)
        db = SessionLocal()
        try:
            log = HttpLog(project=name, method="GET", url="http://app.test/x", host="app.test", path="/x", status_code=200)
            db.add(log)
            db.commit()
            db.refresh(log)
            rec = finding_store.record_finding(project=name, title="Manual finding", log_id=log.id, db=db)
            self.assertEqual(rec["status"], "created")
            self.assertEqual(rec["finding"]["project"], name)
            fid = rec["finding"]["id"]
        finally:
            db.close()
        from backend.verification_gate import verify_vulnerability_candidate
        res = asyncio.run(verify_vulnerability_candidate(finding_id=fid, project=other))
        self.assertEqual(res.get("status"), "error")
        self.assertIn("OUT_OF_SCOPE", res.get("message", ""))

    def test_blocked_path_pattern_matches_explicit_default_port(self):
        name = _uid("blocked")
        _make_project(name)
        scope_policy.upsert_scope(name, allowed_domains=["app.example.com"])
        db = SessionLocal()
        try:
            proj = db.query(Project).filter(Project.name == name).first()
            proj.scope_enabled = True
            proj.blocked_patterns = json.dumps([r"(?i)app\.example\.com/admin(?=$|[/?#])"])
            db.commit()
            ok, reason = intercept_manager.check_scope(name, "http://app.example.com:80/admin/users", db)
            self.assertFalse(ok)
            self.assertIn("restricted pattern", reason or "")
            ok2, _ = intercept_manager.check_scope(name, "http://app.example.com:80/public", db)
            self.assertTrue(ok2)
        finally:
            db.close()

    def test_cli_scope_scan_includes_script_content(self):
        from mcp_core.tools.report import _cli_scope_block
        name = _uid("cli")
        _make_project(name)
        scope_policy.upsert_scope(name, allowed_domains=["in-scope.test"])
        block = _cli_scope_block(name, "python script.py\nhttp://evil.example/steal")
        self.assertIsNotNone(block)
        self.assertIn("evil.example", block.get("target", ""))

    def test_bounty_non_merge_resets_stale_scope_domains(self):
        name = _uid("prog")
        _make_project(name)
        scope_policy.upsert_scope(name, device_serials=["STALE-SERIAL"], allowed_ot_endpoints=["10.0.0.9:502"], ot_write_policy="allowlist")
        bounty_program.import_program_scope(name, {"program_name": "P", "in_scope": ["app.fresh.test"]}, merge=False)
        sc = scope_policy.load_scope(name)
        self.assertEqual(sc.get("device_serials"), [])
        self.assertEqual(sc.get("allowed_ot_endpoints"), [])
        self.assertEqual(sc.get("ot_write_policy"), "read_only")

    def test_payload_test_and_gateway_audit_scope_gates_and_origin_guard(self):
        name = _uid("api")
        _make_project(name, strict=True)
        scope_policy.upsert_scope(name, allowed_domains=["in-scope.test"], strict_mode=True, default_policy="deny")
        with patch("httpx.AsyncClient", side_effect=AssertionError("outbound request attempted")):
            r = self.client.post("/api/payloads/test", json={
                "target_url": "http://evil.example/probe",
                "raw_payload": "x",
                "project": name,
            })
            self.assertEqual(r.status_code, 403, r.text[:200])
            r2 = self.client.post("/api/api-gateway/audit", json={
                "target_url": "http://evil.example/admin",
                "project": name,
            })
            self.assertEqual(r2.status_code, 403, r2.text[:200])
            r3 = self.client.post("/api/api-spec/import", json={
                "spec_source": "http://evil.example/openapi.json",
                "project": name,
            })
            self.assertEqual(r3.status_code, 403, r3.text[:200])
        bad = self.client.get("/api/projects", headers={"Origin": "https://evil.example"})
        self.assertEqual(bad.status_code, 403)

    def test_frontend_open_external_url_safe(self):
        html = Path(__file__).resolve().parents[1].joinpath("frontend", "index.html").read_text(encoding="utf-8")
        self.assertIn("openExternalUrl(url)", html)
        self.assertNotIn("window.open(selectedLogDetail.url", html)
        self.assertLess(len(html.encode("utf-8")), 720_000)


if __name__ == "__main__":
    unittest.main()
