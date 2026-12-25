"""Integration regression tests for final bug-bounty review findings.

Covers:
- strict EngagementScope bypass via audit_intent_router + direct-httpx engines
- custom headers never sent to out-of-scope targets
- contextual fuzzer / run_fuzz_attack / sandbox scope gates + safe redirects
- cross-origin POST redirect stale Content-Length/Content-Type removal
- intercept status / persisted response header secret redaction
- gateway SQLite fallback protocol fields
- scope_recon takeover findings project attribution
"""

from __future__ import annotations

import asyncio
import json
import re
import unittest
import uuid
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

import backend.app as app_module
from backend import (
    bola_matrix,
    business_logic_auditor,
    cognitive_hexagon,
    context_fuzzer,
    custom_headers as ch,
    forward_proxy,
    fuzzer,
    intercept_manager,
    logic_fuzzer,
    mass_assignment_engine,
    scope_policy,
    upload_auditor,
)
from backend.database import (
    ActiveSession,
    CapturedPayload,
    EngagementAuditLog,
    EngagementScope,
    EvidenceRecord,
    Finding,
    HttpLog,
    Project,
    ProjectHeader,
    SessionLocal,
    TargetAsset,
    TargetEndpoint,
    TargetService,
)

PREFIX = "bbi-"


def _unique(label: str = "t") -> str:
    return f"{PREFIX}{label}-{uuid.uuid4().hex[:8]}".lower()


def _cleanup() -> None:
    db = SessionLocal()
    try:
        like = PREFIX + "%"
        log_ids = [r[0] for r in db.query(HttpLog.id).filter(HttpLog.project.like(like)).all()]
        if log_ids:
            db.query(Finding).filter(Finding.log_id.in_(log_ids)).delete(synchronize_session=False)
        db.query(Finding).filter(Finding.project.like(like)).delete(synchronize_session=False)
        for model in (
            ProjectHeader,
            HttpLog,
            EvidenceRecord,
            EngagementAuditLog,
            EngagementScope,
            ActiveSession,
            CapturedPayload,
        ):
            db.query(model).filter(model.project.like(like)).delete(synchronize_session=False)
        asset_ids = [r[0] for r in db.query(TargetAsset.id).filter(TargetAsset.project.like(like)).all()]
        if asset_ids:
            db.query(TargetEndpoint).filter(TargetEndpoint.asset_id.in_(asset_ids)).delete(synchronize_session=False)
            db.query(TargetService).filter(TargetService.asset_id.in_(asset_ids)).delete(synchronize_session=False)
        db.query(TargetAsset).filter(TargetAsset.project.like(like)).delete(synchronize_session=False)
        db.query(Project).filter(Project.name.like(like)).delete(synchronize_session=False)
        db.commit()
    except Exception:
        db.rollback()
    finally:
        db.close()
    try:
        intercept_manager.invalidate_scope_cache()
    except Exception:
        pass


def _make_project(name: str, *, strict: bool = False, allowed_domains=None, denied_domains=None) -> None:
    db = SessionLocal()
    try:
        db.add(Project(
            name=name,
            description="bbi test",
            scope_enabled=False,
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
    if strict or allowed_domains is not None or denied_domains is not None:
        scope_policy.upsert_scope(
            name,
            strict_mode=strict,
            allowed_domains=list(allowed_domains or []),
            denied_domains=list(denied_domains or []),
        )


def _add_log(project: str, url: str, *, method: str = "GET", body: str = "",
             headers=None, status: int = 200, resp_body: str = "ok") -> int:
    db = SessionLocal()
    try:
        log = HttpLog(
            project=project,
            method=method,
            url=url,
            host=url.split("/")[2] if "://" in url else url,
            path="/" + url.split("/", 3)[-1] if "://" in url and len(url.split("/", 3)) > 3 else "/",
            status_code=status,
            request_headers=json.dumps(headers or {}),
            response_headers="{}",
            response_body=resp_body,
            request_body=body,
        )
        db.add(log)
        db.commit()
        db.refresh(log)
        return log.id
    finally:
        db.close()


class BugBountyScopeIntegrationTests(unittest.TestCase):
    def setUp(self):
        _cleanup()
        self.client = TestClient(app_module.app)

    def tearDown(self):
        _cleanup()

    def test_audit_intent_router_blocks_out_of_scope_before_engines_and_headers(self):
        proj = _unique("audit")
        _make_project(proj, strict=True, allowed_domains=["in-scope.test"])
        ch.upsert_project_header(proj, "X-Bug-Bounty", "secret-bb-value", is_secret=True, priority=50)

        with patch("httpx.AsyncClient", side_effect=AssertionError("outbound http attempted")), \
                patch("backend.business_logic_auditor.audit_business_logic_flow", new=AsyncMock()) as mock_logic, \
                patch("backend.upload_auditor.audit_file_upload_engine", new=AsyncMock()) as mock_upload, \
                patch("backend.bola_matrix.audit_bac_flow", new=AsyncMock()) as mock_bac:
            blocked_logic = asyncio.run(cognitive_hexagon.audit_intent_router(
                target_url="https://out-of-scope.example/?price=1",
                vuln_focus="logic",
                project=proj,
            ))
            blocked_upload = asyncio.run(cognitive_hexagon.audit_intent_router(
                target_url="https://out-of-scope.example/upload",
                vuln_focus="upload",
                project=proj,
            ))
            blocked_auto = asyncio.run(cognitive_hexagon.audit_intent_router(
                target_url="https://out-of-scope.example/orders/42?price=1",
                vuln_focus="auto",
                project=proj,
            ))
        for res in (blocked_logic, blocked_upload, blocked_auto):
            self.assertEqual(res.get("status"), "error", res)
            self.assertTrue(res.get("blocked"))
            self.assertEqual(res.get("code"), "OUT_OF_SCOPE")
            self.assertIn("OUT_OF_SCOPE", res.get("message", ""))
            self.assertIn("OUT_OF_SCOPE", res.get("reason", ""))
            self.assertNotIn("secret-bb-value", json.dumps(res))
        mock_logic.assert_not_awaited()
        mock_upload.assert_not_awaited()
        mock_bac.assert_not_awaited()

        # In-scope target still dispatches normally.
        with patch("backend.business_logic_auditor.audit_business_logic_flow",
                   new=AsyncMock(return_value={"decision": "LIKELY_SECURE", "findings": []})) as mock_logic_ok:
            ok = asyncio.run(cognitive_hexagon.audit_intent_router(
                target_url="https://in-scope.test/?price=1",
                vuln_focus="logic",
                project=proj,
            ))
        self.assertEqual(ok.get("status"), "success", ok)
        mock_logic_ok.assert_awaited_once()

    def test_direct_httpx_engines_scope_gate_and_legacy_behavior(self):
        proj = _unique("engines")
        _make_project(proj, strict=True, allowed_domains=["in-scope.test"])
        ch.upsert_project_header(proj, "X-Bug-Bounty", "secret-engine-val", is_secret=True, priority=50)

        logic_id = _add_log(proj, "https://out-of-scope.example/order?amount=10")
        mass_id = _add_log(proj, "https://out-of-scope.example/users", method="POST",
                           body='{"name":"bob"}')
        upload_id = _add_log(proj, "https://out-of-scope.example/upload", method="POST")
        bola_id = _add_log(proj, "https://out-of-scope.example/orders/1",
                           resp_body=json.dumps({"id": 1, "owner": "alice", "data": "x" * 80}))

        with patch("httpx.AsyncClient", side_effect=AssertionError("outbound http attempted")):
            r_logic = asyncio.run(logic_fuzzer.audit_numeric_business_logic(logic_id, target_param="amount", project=proj))
            r_logic_mismatch = asyncio.run(logic_fuzzer.audit_numeric_business_logic(logic_id, target_param="amount", project="default"))
            r_mass = asyncio.run(mass_assignment_engine.audit_mass_assignment(mass_id, project=proj))
            r_upload = asyncio.run(upload_auditor.audit_file_upload_engine(str(upload_id), project=proj))
            r_bola_replay = asyncio.run(bola_matrix._replay_once(
                "GET", "https://out-of-scope.example/orders/1", {}, "", project=proj))
            r_bac = asyncio.run(bola_matrix.audit_bac_flow(log_id=bola_id, project=proj, enumerate_idor=False))
            r_shadow = asyncio.run(bola_matrix.execute_bola_shadow_replay(
                log_id=bola_id, project=proj, url="https://out-of-scope.example/orders/1",
                method="GET", req_headers={}, req_body="", orig_status=200,
                orig_body=json.dumps({"id": 1, "owner": "alice", "data": "x" * 80}),
            ))
            with patch("backend.business_logic_auditor.audit_mass_assignment", new=AsyncMock()) as mock_ma, \
                    patch("backend.business_logic_auditor.audit_numeric_business_logic", new=AsyncMock()) as mock_nm:
                r_bl = asyncio.run(business_logic_auditor.audit_business_logic_flow(log_id=mass_id, project=proj))
        for res in (r_logic, r_logic_mismatch, r_mass, r_upload, r_bac, r_bl):
            self.assertEqual(res.get("status"), "OUT_OF_SCOPE", res)
            self.assertTrue(res.get("blocked"))
            self.assertIn("OUT_OF_SCOPE", json.dumps(res))
            self.assertNotIn("secret-engine-val", json.dumps(res))
        self.assertEqual(r_bola_replay, (0, ""))
        self.assertIsNone(r_shadow)
        mock_ma.assert_not_awaited()
        mock_nm.assert_not_awaited()
        mock_ma.reset_mock()
        mock_nm.reset_mock()

        # In-scope logic fuzz still sends the project's custom header.
        in_scope_id = _add_log(proj, "https://in-scope.test/order?amount=10")
        captured = []

        class FakeResp:
            status_code = 400
            text = "must be positive"
            headers = {}

        class FakeClientCM:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

            async def request(self, *args, **kwargs):
                captured.append(dict(kwargs))
                return FakeResp()

        with patch("httpx.AsyncClient", side_effect=lambda *a, **k: FakeClientCM()):
            ok = asyncio.run(logic_fuzzer.audit_numeric_business_logic(
                in_scope_id, target_param="amount", project=proj))
        self.assertEqual(ok.get("status"), "completed", ok)
        self.assertGreaterEqual(len(captured), 1)
        self.assertEqual(captured[0]["headers"].get("X-Bug-Bounty"), "secret-engine-val")

    def test_run_fuzz_attack_and_contextual_scope_gate(self):
        proj = _unique("fuzz")
        _make_project(proj, strict=True, allowed_domains=["in-scope.test"])
        ch.upsert_project_header(proj, "X-Bug-Bounty", "secret-fuzz-val", is_secret=True, priority=50)

        with patch("httpx.AsyncClient", side_effect=AssertionError("outbound http attempted")):
            blocked = asyncio.run(fuzzer.run_fuzz_attack(
                base_url="https://out-of-scope.example/search?q=1",
                payloads=["'"],
                project=proj,
                delay_ms=0,
                jitter_ms=0,
                auto_evade_waf=False,
            ))
        self.assertEqual(blocked.get("status"), "OUT_OF_SCOPE", blocked)
        self.assertTrue(blocked.get("blocked"))
        self.assertNotIn("secret-fuzz-val", json.dumps(blocked))

        # Contextual fuzzer blocks at the top before dispatching run_fuzz_attack.
        with patch.object(context_fuzzer, "run_fuzz_attack", new=AsyncMock()) as mock_fuzz:
            blocked_ctx = asyncio.run(context_fuzzer.fuzz_endpoint_contextual(
                url="https://out-of-scope.example/page?file=about.php",
                project=proj,
            ))
        self.assertEqual(blocked_ctx.get("status"), "OUT_OF_SCOPE", blocked_ctx)
        self.assertTrue(blocked_ctx.get("blocked"))
        mock_fuzz.assert_not_awaited()

        # Mutated request targets are scope-checked too: baseline host stripped from
        # markers is in scope, but a payload that changes the URL host is blocked
        # before any outbound request for that payload.
        captured = []

        class FakeResp:
            status_code = 200
            headers = {"content-type": "text/plain"}
            text = "ok"
            content = b"ok"

        class FakeClient:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

            async def request(self, **kwargs):
                captured.append(dict(kwargs))
                return FakeResp()

        with patch("httpx.AsyncClient", side_effect=lambda *a, **k: FakeClient()), \
                patch("backend.forward_proxy._dispatch_log", new=AsyncMock(return_value=None)):
            mixed = asyncio.run(fuzzer.run_fuzz_attack(
                base_url="https://\u00a7in-scope.test\u00a7/search?q=\u00a71\u00a7",
                payloads=["out-of-scope.example"],
                project=proj,
                delay_ms=0,
                jitter_ms=0,
                concurrency=1,
                auto_evade_waf=False,
            ))
        self.assertEqual(len(captured), 1, captured)
        self.assertIn("in-scope.test", captured[0]["url"])
        self.assertEqual(mixed.get("total_payloads"), 1)
        self.assertEqual(mixed["results"][0]["anomalies"], ["OUT_OF_SCOPE"])
        self.assertIn("OUT_OF_SCOPE", mixed["results"][0]["error"])

        # Contextual fuzzer in scope dispatches; /api/fuzzer/run-contextual blocks out of scope.
        with patch.object(context_fuzzer, "run_fuzz_attack", new=AsyncMock(return_value={
            "vulnerabilities_confirmed": 0, "summary": "done", "anomalies": []
        })) as mock_ok:
            ok_ctx = asyncio.run(context_fuzzer.fuzz_endpoint_contextual(
                url="https://in-scope.test/page?x=1", project=proj))
        self.assertEqual(ok_ctx.get("status"), "success", ok_ctx)
        mock_ok.assert_awaited()

        with patch.object(context_fuzzer, "run_fuzz_attack", new=AsyncMock()) as mock_api:
            r = self.client.post("/api/fuzzer/run-contextual", json={
                "url": "https://out-of-scope.example/page?x=1",
                "project": proj,
            })
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json().get("status"), "OUT_OF_SCOPE")
        mock_api.assert_not_awaited()

    def test_sandbox_execute_scope_blocks_and_safe_redirects(self):
        proj = _unique("sandbox")
        _make_project(proj, strict=True, allowed_domains=["in-scope.test"])
        ch.upsert_project_header(proj, "X-Bug-Bounty", "secret-sandbox-val", is_secret=True, priority=50)

        with patch("httpx.AsyncClient", side_effect=AssertionError("outbound http attempted")):
            r = self.client.post("/api/openapi/sandbox-execute", json={
                "project": proj,
                "method": "GET",
                "url": "https://out-of-scope.example/api/items",
                "headers": {"X-Caller": "1"},
            })
        self.assertEqual(r.status_code, 403, r.text)
        self.assertIn("OUT_OF_SCOPE", r.text)
        self.assertNotIn("secret-sandbox-val", r.text)

        # In-scope request succeeds and receives the project custom header.
        calls = []

        class FakeResp:
            def __init__(self, status=200, headers=None, text="ok"):
                self.status_code = status
                self.headers = headers or {"content-type": "text/plain"}
                self.text = text
                self.content = text.encode("utf-8")

        class FakeClient:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

            async def request(self, **kwargs):
                calls.append(dict(kwargs))
                return FakeResp(200, {"content-type": "text/plain"}, "ok")

        with patch("httpx.AsyncClient", side_effect=lambda *a, **k: FakeClient()):
            ok = self.client.post("/api/openapi/sandbox-execute", json={
                "project": proj,
                "method": "GET",
                "url": "https://in-scope.test/api/items",
            })
        self.assertEqual(ok.status_code, 200, ok.text)
        self.assertEqual(ok.json()["status_code"], 200)
        self.assertEqual(calls[0]["headers"].get("X-Bug-Bounty"), "secret-sandbox-val")

        # Redirect to an out-of-scope origin is blocked before the second hop.
        redirect_calls = []

        class RedirectClient:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

            async def request(self, **kwargs):
                redirect_calls.append(dict(kwargs))
                return FakeResp(302, {"location": "https://out-of-scope.example/next"}, "")

        with patch("httpx.AsyncClient", side_effect=lambda *a, **k: RedirectClient()):
            blocked = self.client.post("/api/openapi/sandbox-execute", json={
                "project": proj,
                "method": "GET",
                "url": "https://in-scope.test/redirect",
            })
        self.assertEqual(blocked.status_code, 403, blocked.text)
        self.assertEqual(len(redirect_calls), 1)
        self.assertIn("Redirect blocked by scope", blocked.text)

    def test_cross_origin_and_same_origin_redirect_drops_stale_entity_headers(self):
        class FakeResp:
            def __init__(self, status, headers=None):
                self.status_code = status
                self.headers = headers or {}
                self.text = ""

        class ScriptedClient:
            def __init__(self, responses):
                self.responses = list(responses)
                self.calls = []

            async def request(self, **kwargs):
                self.calls.append(dict(kwargs))
                return self.responses.pop(0)

        async def checker(project, target_url, db):
            return True, ""

        initial_headers = {
            "Content-Length": "10",
            "content-type": "application/json",
            "X-Keep": "1",
        }
        for status, location in (
            (302, "/same"),
            (302, "https://other.example/next"),
            (303, "/same"),
            (303, "https://other.example/next"),
        ):
            client = ScriptedClient([FakeResp(status, {"location": location}), FakeResp(200)])
            resp = asyncio.run(ch.request_with_safe_redirects(
                client, "POST", "https://api.example.com/start",
                headers=initial_headers,
                content=b"0123456789",
                project="default",
                scope_checker=checker,
            ))
            self.assertEqual(resp.status_code, 200)
            second = client.calls[1]
            self.assertEqual(second["method"], "GET")
            self.assertIsNone(second.get("content"))
            low = {str(k).lower(): v for k, v in second["headers"].items()}
            self.assertNotIn("content-length", low, (status, location))
            self.assertNotIn("content-type", low, (status, location))
            self.assertEqual(low.get("x-keep"), "1")

        for status in (307, 308):
            for location in ("/same", "https://other.example/next"):
                client = ScriptedClient([FakeResp(status, {"location": location}), FakeResp(200)])
                asyncio.run(ch.request_with_safe_redirects(
                    client, "POST", "https://api.example.com/start",
                    headers=initial_headers,
                    content=b"0123456789",
                    project="default",
                    scope_checker=checker,
                ))
                second = client.calls[1]
                self.assertEqual(second["method"], "POST")
                self.assertEqual(second["content"], b"0123456789")
                low = {str(k).lower(): v for k, v in second["headers"].items()}
                self.assertEqual(low.get("content-length"), "10")
                self.assertEqual(low.get("content-type"), "application/json")

    def test_intercept_status_and_response_headers_redaction(self):
        proj = _unique("redact")
        _make_project(proj, strict=False)
        secret_val = "intercept-secret-123"
        ch.upsert_project_header(proj, "X-Bug-Bounty", secret_val, is_secret=True, priority=50)

        trap_id, _event = intercept_manager.create_intercept_trap({
            "project": proj,
            "method": "POST",
            "url": "https://in-scope.test/api",
            "headers": {"X-Bug-Bounty": secret_val, "X-Plain": "ok"},
            "body": f"token={secret_val}",
            "reasoning": "test",
        })
        try:
            r = self.client.get("/api/intercept/status")
            self.assertEqual(r.status_code, 200)
            body_text = r.text
            self.assertNotIn(secret_val, body_text)
            pending = next(p for p in r.json()["pending"] if p["id"] == trap_id)
            self.assertEqual(pending["headers"]["X-Bug-Bounty"], "***")
            self.assertEqual(pending["headers"]["X-Plain"], "ok")
            self.assertNotIn(secret_val, pending["body"])
        finally:
            intercept_manager.pop_intercept_result(trap_id)

        # Persisted/logged response headers echoing a configured secret are redacted.
        db = SessionLocal()
        try:
            entry = asyncio.run(app_module.record_and_broadcast_log({
                "project": proj,
                "agent_id": "primary_agent",
                "source": "HTTP_CLIENT",
                "method": "GET",
                "url": "https://in-scope.test/echo",
                "host": "in-scope.test",
                "path": "/echo",
                "status_code": 200,
                "duration_ms": 2,
                "request_headers": {"X-Bug-Bounty": secret_val},
                "request_body": "",
                "response_headers": {"X-Echo": f"value={secret_val}", "content-type": "text/plain"},
                "response_body": f"echo {secret_val}",
            }, db))
            stored_hdrs = json.loads(entry.response_headers)
            self.assertEqual(stored_hdrs["X-Echo"], "value=***")
            self.assertEqual(stored_hdrs["content-type"], "text/plain")
            self.assertNotIn(secret_val, entry.response_headers)
            self.assertNotIn(secret_val, entry.response_body)
        finally:
            db.close()

        # forward_proxy._dispatch_log fallback redacts response headers too.
        proj_fp = _unique("fwdresp")
        _make_project(proj_fp, strict=False)
        secret_fp = "fwdresp-secret-456"
        ch.upsert_project_header(proj_fp, "X-Fwd-Secret", secret_fp, is_secret=True, priority=50)
        payload = {
            "project": proj_fp,
            "agent_id": "primary_agent",
            "source": "FORWARD_PROXY",
            "method": "GET",
            "url": "https://in-scope.test/x",
            "host": "in-scope.test",
            "path": "/x",
            "status_code": 200,
            "duration_ms": 1,
            "request_headers": {},
            "request_body": "",
            "response_headers": {"X-Echo": f"echo {secret_fp}"},
            "response_body": "ok",
            "reasoning": "test",
        }
        with patch.dict("os.environ", {"PROXSYNTH_BACKEND_URL": "http://127.0.0.1:1"}):
            asyncio.run(forward_proxy._dispatch_log(payload))
        db = SessionLocal()
        try:
            log = db.query(HttpLog).filter(HttpLog.project == proj_fp).order_by(HttpLog.id.desc()).first()
            self.assertIsNotNone(log)
            self.assertNotIn(secret_fp, log.response_headers)
            self.assertEqual(json.loads(log.response_headers)["X-Echo"], "echo ***")
        finally:
            db.close()

    def test_gateway_sqlite_fallback_protocol_fields_and_response_header_redaction(self):
        import mcp_core.gateway as gateway

        proj = _unique("gateway")
        _make_project(proj, strict=False)
        secret_val = "gateway-response-secret"
        ch.upsert_project_header(proj, "X-Gw-Secret", secret_val, is_secret=True, priority=50)
        payload = {
            "project": proj,
            "agent_id": "primary_agent",
            "source": "HTTP_CLIENT",
            "method": "POST",
            "url": "https://in-scope.test/grpc",
            "host": "in-scope.test",
            "path": "/grpc",
            "status_code": 200,
            "duration_ms": 2,
            "request_headers": {"X-Gw-Secret": secret_val},
            "request_body": "<grpc>",
            "response_headers": {"grpc-status": "0", "X-Echo": f"secret {secret_val}"},
            "response_body": "ok",
            "http_version": "HTTP/2",
            "grpc_detected": True,
            "h2_upgrade_requested": True,
        }
        with patch.object(gateway, "_get_dashboard_client", new=AsyncMock(side_effect=RuntimeError("offline"))):
            asyncio.run(gateway._persist_and_stream_log(payload, "CLEAN", []))
        db = SessionLocal()
        try:
            log = db.query(HttpLog).filter(HttpLog.project == proj).order_by(HttpLog.id.desc()).first()
            self.assertIsNotNone(log)
            self.assertEqual(log.http_version, "HTTP/2")
            self.assertTrue(bool(log.grpc_detected))
            self.assertTrue(bool(log.h2_upgrade_requested))
            self.assertNotIn(secret_val, log.response_headers)
            self.assertEqual(json.loads(log.response_headers)["X-Echo"], "secret ***")
            self.assertNotIn(secret_val, log.request_headers)
        finally:
            db.close()

    def test_intercept_forward_restores_unredacted_secret_and_honors_edits(self):
        proj = _unique("trapfwd")
        _make_project(proj, strict=False)
        secret = "intercept-forward-secret-123"
        ch.upsert_project_header(proj, "X-Bug-Bounty", secret, is_secret=True, priority=50)
        ch.upsert_project_header(proj, "X-Team", "team-val", is_secret=False, priority=40)
        url = "https://in-scope.test/api/order"
        orig_headers = {
            "Host": "in-scope.test",
            "X-Bug-Bounty": secret,
            "X-Team": "team-val",
            "X-Caller": "1",
        }
        orig_body = json.dumps({"token": secret, "qty": 1})

        class OfflineBroadcastClient:
            def __init__(self, *a, **k):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

            async def post(self, *args, **kwargs):
                raise RuntimeError("backend offline")

        def run_trap(resolve_with):
            async def scenario():
                intercept_manager.set_intercept_mode(True)
                try:
                    with patch.object(forward_proxy.httpx, "AsyncClient",
                                      side_effect=lambda *a, **k: OfflineBroadcastClient()):
                        task = asyncio.create_task(forward_proxy._handle_intercept_if_active(
                            "POST", url, dict(orig_headers), orig_body, proj))
                        trap_id = None
                        for _ in range(300):
                            if intercept_manager._pending_intercepts:
                                trap_id = next(iter(intercept_manager._pending_intercepts))
                                break
                            await asyncio.sleep(0.005)
                        self.assertIsNotNone(trap_id, "trap was not created")
                        status_item = next(
                            p for p in intercept_manager.get_intercept_status()["pending"]
                            if p["id"] == trap_id
                        )
                        resolve_with(trap_id, status_item)
                        return await asyncio.wait_for(task, timeout=3.0)
                finally:
                    intercept_manager.set_intercept_mode(False)
                    intercept_manager._pending_intercepts.clear()

            return asyncio.run(scenario())

        # (a) Unmodified forward (no modified_data) -> original unredacted headers/body.
        dropped, _m, out_url, out_headers, out_body = run_trap(
            lambda tid, item: intercept_manager.resolve_intercept_trap(tid, "forward", None))
        self.assertFalse(dropped)
        self.assertEqual(out_url, url)
        self.assertEqual(out_headers["X-Bug-Bounty"], secret)
        self.assertEqual(out_headers["X-Caller"], "1")
        self.assertNotIn("***", [str(v) for v in out_headers.values()])
        self.assertEqual(out_body, orig_body)

        # Unmodified legacy projection (redacted status item posted back) restores originals.
        dropped, _m, out_url, out_headers, out_body = run_trap(
            lambda tid, item: intercept_manager.resolve_intercept_trap(tid, "forward", dict(item)))
        self.assertFalse(dropped)
        self.assertEqual(out_headers["X-Bug-Bounty"], secret)
        self.assertEqual(out_body, orig_body)
        self.assertNotIn("***", json.dumps(out_headers))
        self.assertNotIn("***", out_body)

        # (b) Modified unrelated header/field -> secret stays real, edit applied.
        def edit_unrelated(tid, item):
            mod = json.loads(json.dumps(item))
            mod["url"] = "https://in-scope.test/api/order2"
            mod["headers"]["X-Extra"] = "edited-val"
            intercept_manager.resolve_intercept_trap(tid, "forward", mod)

        dropped, _m, out_url, out_headers, out_body = run_trap(edit_unrelated)
        self.assertFalse(dropped)
        self.assertEqual(out_url, "https://in-scope.test/api/order2")
        self.assertEqual(out_headers["X-Bug-Bounty"], secret)
        self.assertEqual(out_headers["X-Team"], "team-val")
        self.assertEqual(out_headers["X-Extra"], "edited-val")
        self.assertEqual(out_body, orig_body)
        self.assertNotIn("***", json.dumps(out_headers))

        # Partial API-style headers edit (disjoint keys) merges over original headers.
        dropped, _m, out_url, out_headers, out_body = run_trap(
            lambda tid, item: intercept_manager.resolve_intercept_trap(
                tid, "forward", {"headers": {"X-Partial": "yes"}}))
        self.assertFalse(dropped)
        self.assertEqual(out_headers["X-Bug-Bounty"], secret)
        self.assertEqual(out_headers["X-Team"], "team-val")
        self.assertEqual(out_headers["X-Partial"], "yes")
        self.assertEqual(out_body, orig_body)

        # (c) Edited secret header value is honored; body stays original.
        def edit_secret_header(tid, item):
            mod = json.loads(json.dumps(item))
            mod["headers"]["X-Bug-Bounty"] = "new-secret-456"
            intercept_manager.resolve_intercept_trap(tid, "forward", mod)

        dropped, _m, out_url, out_headers, out_body = run_trap(edit_secret_header)
        self.assertFalse(dropped)
        self.assertEqual(out_headers["X-Bug-Bounty"], "new-secret-456")
        self.assertEqual(out_headers["X-Team"], "team-val")
        self.assertEqual(out_body, orig_body)
        self.assertNotIn("***", json.dumps(out_headers))

        # Dropping a header from the full projection is respected while secrets restore.
        def drop_team_header(tid, item):
            mod = json.loads(json.dumps(item))
            mod["headers"].pop("X-Team", None)
            mod["headers_full"] = True
            intercept_manager.resolve_intercept_trap(tid, "forward", mod)

        dropped, _m, out_url, out_headers, out_body = run_trap(drop_team_header)
        self.assertFalse(dropped)
        self.assertEqual(out_headers["X-Bug-Bounty"], secret)
        self.assertNotIn("X-Team", out_headers)
        self.assertNotIn("***", json.dumps(out_headers))

        # (d) Edited body is forwarded; body edits preserving a redacted placeholder
        # restore the secret while keeping the non-secret edit.
        dropped, _m, out_url, out_headers, out_body = run_trap(
            lambda tid, item: intercept_manager.resolve_intercept_trap(
                tid, "forward", {"body": '{"qty": 9}'}))
        self.assertFalse(dropped)
        self.assertEqual(out_body, '{"qty": 9}')
        self.assertEqual(out_headers["X-Bug-Bounty"], secret)

        def edit_body_with_placeholder(tid, item):
            mod = json.loads(json.dumps(item))
            mod["body"] = '{"token": "***", "qty": 3}'
            intercept_manager.resolve_intercept_trap(tid, "forward", mod)

        dropped, _m, out_url, out_headers, out_body = run_trap(edit_body_with_placeholder)
        self.assertFalse(dropped)
        self.assertEqual(json.loads(out_body), {"token": secret, "qty": 3})
        self.assertNotIn("***", out_body)
        self.assertEqual(out_headers["X-Bug-Bounty"], secret)

    def test_intercept_action_endpoint_reconciles_redacted_projection_and_ui_dirty_gate(self):
        proj = _unique("trapapi")
        _make_project(proj, strict=False)
        secret = "intercept-endpoint-secret-789"
        ch.upsert_project_header(proj, "X-Bug-Bounty", secret, is_secret=True, priority=50)
        orig_headers = {"Host": "in-scope.test", "X-Bug-Bounty": secret, "X-Caller": "1"}
        orig_body = f"token={secret}&qty=1"
        trap_id, _event = intercept_manager.create_intercept_trap({
            "project": proj,
            "method": "POST",
            "url": "https://in-scope.test/api/order",
            "headers": dict(orig_headers),
            "body": orig_body,
            "reasoning": "test",
        })
        try:
            status = self.client.get("/api/intercept/status")
            self.assertEqual(status.status_code, 200)
            self.assertNotIn(secret, status.text)
            pending = next(p for p in status.json()["pending"] if p["id"] == trap_id)
            self.assertEqual(pending["headers"]["X-Bug-Bounty"], "***")
            r = self.client.post(f"/api/intercept/{trap_id}/action", json={
                "action": "forward",
                "modified_data": pending,
            })
            self.assertEqual(r.status_code, 200, r.text)
            result_item = intercept_manager.pop_intercept_result(trap_id)
            self.assertIsNotNone(result_item)
            mod = result_item.get("modified_data")
            self.assertIsInstance(mod, dict)
            self.assertEqual(mod["headers"]["X-Bug-Bounty"], secret)
            self.assertEqual(mod["headers"]["X-Caller"], "1")
            self.assertEqual(mod["body"], orig_body)
            self.assertNotIn("***", json.dumps(mod))
        finally:
            intercept_manager.pop_intercept_result(trap_id)

        # Frontend dirty gate: only send modified_data when edited, never unconditional.
        html = Path(__file__).resolve().parents[1].joinpath("frontend", "index.html").read_text(encoding="utf-8")
        self.assertLess(len(html.encode("utf-8")), 720_000)
        self.assertIn("interceptEdited", html)
        self.assertNotIn("modified_data: this.activeInterceptItem", html)
        self.assertIn("payload.modified_data = modified", html)
        self.assertIn("interceptEdited = true", html)
        self.assertNotIn("innerHTML", html)

    def test_access_logic_chain_propagates_blocked_out_of_scope(self):
        from backend import access_logic_chain

        proj = _unique("chain")
        _make_project(proj, strict=True, allowed_domains=["in-scope.test"])
        log_id = _add_log(proj, "https://out-of-scope.example/orders/1?price=1",
                          method="POST", body='{"status":"approved","price":1}',
                          resp_body=json.dumps({"id": 1, "owner": "alice", "data": "x" * 80}))
        with patch("httpx.AsyncClient", side_effect=AssertionError("outbound http attempted")):
            res = asyncio.run(access_logic_chain.audit_access_and_logic_chain(
                log_id=log_id, project=proj, enumerate_idor=False))
        self.assertEqual(res.get("status"), "OUT_OF_SCOPE", res)
        self.assertEqual(res.get("decision"), "BLOCKED_OUT_OF_SCOPE", res)
        self.assertTrue(res.get("blocked"))
        self.assertIn("OUT_OF_SCOPE", json.dumps(res))

    def test_scope_recon_takeover_finding_sets_project(self):
        from backend import scope_recon

        proj = _unique("recon")
        _make_project(proj, strict=False)
        scope_policy.upsert_scope(proj, allowed_domains=["example.test"])

        def fake_resolve(host):
            return {
                "is_alive": True,
                "primary_ip": "10.9.0.7",
                "cname": "dangling.cloud.test",
                "a_records": ["10.9.0.7"],
                "aaaa_records": [],
                "cname_target": "dangling.cloud.test",
            }

        takeover = {
            "provider": "TestCloud",
            "fingerprint": "NoSuchBucket",
            "severity": "HIGH",
            "remediation": "Remove dangling CNAME.",
        }
        with patch.object(scope_recon, "query_crtsh_subdomains", return_value=["app.example.test"]), \
                patch.object(scope_recon, "resolve_domain_dns", side_effect=fake_resolve), \
                patch.object(scope_recon, "inspect_cname_takeover", return_value=takeover):
            res = scope_recon.auto_ingest_scope_targets(
                "example.test", project=proj, auto_probe_takeover=True,
            )
        self.assertEqual(res["status"], "success", res)
        self.assertEqual(res["takeover_alerts_count"], 1)
        db = SessionLocal()
        try:
            findings = db.query(Finding).filter(Finding.project == proj).all()
            self.assertTrue(findings)
            takeover_findings = [f for f in findings if f.category == "Subdomain Takeover"]
            self.assertEqual(len(takeover_findings), 1)
            self.assertEqual(takeover_findings[0].project, proj)
            self.assertIn("app.example.test", takeover_findings[0].title)
        finally:
            db.close()


if __name__ == "__main__":
    unittest.main()
