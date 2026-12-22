"""Regression tests for the Remediation & Hardening phases (P0-P2)."""

import asyncio
import hashlib
import http.server
import json
import os
import socket
import ssl
import struct
import threading
import time
import unittest
import uuid
from pathlib import Path

from fastapi.testclient import TestClient

from sqlalchemy import or_

import backend.app as app_module
from backend.database import (
    SessionLocal, Project, Finding, HitlApproval, EngagementAuditLog,
    WebSocketFrameLog, FuzzerPayloadEntry, HttpLog, EngagementScope, EvidenceRecord,
)

ROOT = Path(__file__).resolve().parents[1]
FRONTEND = ROOT / "frontend"


def _free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _unique(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8]}".lower()


_TEST_PREFIXES = ("find-", "bundle-", "imported-", "strict-", "lab-", "mtls-",
                  "audit-", "wsrelay-", "wsview-", "engproj-", "eng-", "hitl-", "ci-")


def _cleanup_test_artifacts() -> None:
    """Removes artifacts created by these tests so the shared DB stays clean for other suites."""
    from backend.database import AgentArtifact
    db = SessionLocal()
    try:
        like = lambda col: or_(*[col.like(p + "%") for p in _TEST_PREFIXES])
        db.query(Finding).filter(like(Finding.project)).delete(synchronize_session=False)
        db.query(HttpLog).filter(or_(like(HttpLog.project), HttpLog.url.like("http://127.0.0.1:%"))).delete(synchronize_session=False)
        db.query(WebSocketFrameLog).filter(like(WebSocketFrameLog.project)).delete(synchronize_session=False)
        db.query(AgentArtifact).filter(like(AgentArtifact.project)).delete(synchronize_session=False)
        db.query(HitlApproval).filter(like(HitlApproval.project)).delete(synchronize_session=False)
        db.query(EngagementAuditLog).filter(like(EngagementAuditLog.project)).delete(synchronize_session=False)
        db.query(EvidenceRecord).filter(like(EvidenceRecord.project)).delete(synchronize_session=False)
        db.query(EngagementScope).filter(like(EngagementScope.project)).delete(synchronize_session=False)
        db.query(Project).filter(like(Project.name)).delete(synchronize_session=False)
        db.commit()
    except Exception:
        db.rollback()
    finally:
        db.close()


def _max_http_log_id() -> int:
    db = SessionLocal()
    try:
        last = db.query(HttpLog).order_by(HttpLog.id.desc()).first()
        return last.id if last else 0
    finally:
        db.close()


def _delete_logs_after(max_id: int) -> None:
    db = SessionLocal()
    try:
        db.query(HttpLog).filter(HttpLog.id > max_id).delete(synchronize_session=False)
        db.commit()
    finally:
        db.close()


class P0FrontendStaticTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = (FRONTEND / "index.html").read_text(encoding="utf-8")
        cls.api_js = (FRONTEND / "js" / "core" / "api.js").read_text(encoding="utf-8")
        cls.domains_js = (FRONTEND / "js" / "domains.js").read_text(encoding="utf-8")

    def test_domains_script_uses_static_path_and_no_external_cdn(self):
        self.assertRegex(self.html, r'src=["\']/static/js/domains\.js\?v=')
        for bad in ("unpkg.com", "cdn.jsdelivr.net", "fonts.googleapis.com", "fonts.gstatic.com", "cdnjs.cloudflare.com"):
            self.assertNotIn(bad, self.html)
        # No external script/link hrefs remain.
        import re
        self.assertIsNone(re.search(r'<script[^>]+src=["\']https?://', self.html))
        self.assertIsNone(re.search(r'<link[^>]+href=["\']https?://', self.html))

    def test_vendored_assets_and_local_modules_exist(self):
        needed = [
            "vendor/alpinejs.min.js", "vendor/lucide.min.js", "vendor/fonts/fonts.css",
            "js/core/api.js", "js/domains.js", "js/views/findings.js", "js/views/vault.js",
            "js/views/proxy.js", "js/modals/wizard.js", "js/modals/hitl.js",
            "js/agent_controls.js",
        ]
        for rel in needed:
            p = FRONTEND / rel
            self.assertTrue(p.exists() and p.stat().st_size > 0, f"missing frontend asset: {rel}")

    def test_api_auth_interceptor_and_ws_helper(self):
        for marker in ("X-Proxsynth-Key", "sessionStorage", "api_key=", "openAuthModal", "wsUrl", "apiFetch"):
            self.assertIn(marker, self.api_js)
        self.assertIn("psFetch", self.domains_js)
        self.assertIn("window.proxsynthApi.apiFetch", self.domains_js)

    def test_no_unsafe_innerhtml_in_new_modules(self):
        for rel in ("js/views/findings.js", "js/views/vault.js", "js/views/proxy.js",
                    "js/modals/wizard.js", "js/modals/hitl.js", "js/agent_controls.js", "js/core/api.js"):
            text = (FRONTEND / rel).read_text(encoding="utf-8")
            self.assertNotIn("innerHTML", text, f"unsafe innerHTML sink in {rel}")

    def test_header_cleanup_and_clear_modal_markup(self):
        self.assertNotIn(">PROXY :8088<", self.html[: self.html.find("<main")])
        self.assertIn("showClearModal", self.html)
        self.assertIn("clearConfirmInput", self.html)
        self.assertIn("proxsynthWizard", self.html)

    def test_dashboard_static_assets_served_200(self):
        client = TestClient(app_module.app)
        for path in ("/", "/static/js/domains.js?v=1.1.0", "/static/js/core/api.js",
                     "/static/vendor/alpinejs.min.js", "/static/vendor/lucide.min.js",
                     "/static/vendor/fonts/fonts.css"):
            r = client.get(path)
            self.assertEqual(r.status_code, 200, f"{path} returned {r.status_code}")

    def test_api_key_auth_mode_rest_and_ws(self):
        old = app_module.PROXSYNTH_API_KEY
        app_module.PROXSYNTH_API_KEY = "test-remediation-key"
        try:
            client = TestClient(app_module.app)
            r = client.get("/api/projects")
            self.assertEqual(r.status_code, 401)
            r = client.get("/api/projects", headers={"X-Proxsynth-Key": "test-remediation-key"})
            self.assertEqual(r.status_code, 200)
            r = client.get("/api/health")
            self.assertEqual(r.status_code, 200)
        finally:
            app_module.PROXSYNTH_API_KEY = old


class P1BackendHardeningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app_module.app)

    def tearDown(self):
        _cleanup_test_artifacts()

    def test_new_project_strict_fail_closed_default_and_lab_escape(self):
        from backend import scope_policy
        name = _unique("strict")
        r = self.client.post("/api/projects", json={"name": name, "description": "strict test"})
        self.assertEqual(r.status_code, 200)
        p = r.json()
        self.assertTrue(p["strict_mode"])
        self.assertFalse(p["lab_permissive"])
        self.assertTrue(p["scope_enabled"])
        es = self.client.get(f"/api/projects/{name}/engagement-scope").json()["scope"]
        self.assertTrue(es["strict_mode"])
        self.assertEqual(es["default_policy"], "deny")
        # Non-loopback denied when allowlists are empty
        chk = scope_policy.check(name, "https://example.com", "web")
        self.assertFalse(chk["allowed"])
        self.assertIn("strict_mode", chk["reason"])
        # Loopback remains usable in strict mode
        self.assertTrue(scope_policy.check(name, "http://127.0.0.1:8080", "web")["allowed"])
        # Adding allowed domain unlocks it
        r = self.client.put(f"/api/projects/{name}/engagement-scope", json={"allowed_domains": ["example.com"]})
        self.assertEqual(r.status_code, 200)
        self.assertTrue(scope_policy.check(name, "https://example.com", "web")["allowed"])

        lab = _unique("lab")
        r = self.client.post("/api/projects", json={"name": lab, "lab_permissive": True})
        self.assertEqual(r.status_code, 200)
        self.assertFalse(r.json()["strict_mode"])
        self.assertTrue(r.json()["lab_permissive"])
        self.assertTrue(scope_policy.check(lab, "https://example.com", "web")["allowed"])

    def test_hitl_approval_gate_queue_and_decision(self):
        from backend import hitl
        name = _unique("hitl")
        old_env = os.environ.get("PROXSYNTH_AUTO_APPROVE_HIGH_RISK")
        os.environ["PROXSYNTH_AUTO_APPROVE_HIGH_RISK"] = "false"
        try:
            g1 = hitl.gate(name, "ot_write", "10.0.0.5:502", {"address": 1, "value": 2})
            self.assertFalse(g1["approved"])
            self.assertEqual(g1["status"], "PENDING_APPROVAL")
            rid = g1["request_id"]
            self.assertTrue(rid)
            listed = self.client.get("/api/hitl/approvals?status=PENDING&project=" + name).json()["approvals"]
            self.assertTrue(any(a["request_id"] == rid for a in listed))
            r = self.client.post(f"/api/hitl/approvals/{rid}/decide",
                                 json={"decision": "APPROVED", "reason": "operator ok"})
            self.assertEqual(r.status_code, 200)
            g2 = hitl.gate(name, "ot_write", "10.0.0.5:502", {"address": 1, "value": 2})
            self.assertTrue(g2["approved"])
            self.assertEqual(g2["status"], "APPROVED")
            # denial path
            g3 = hitl.gate(name, "cli_high_risk", "sqlmap --os-shell")
            self.assertFalse(g3["approved"])
            r = self.client.post(f"/api/hitl/approvals/{g3['request_id']}/decide", json={"decision": "DENIED", "reason": "nope"})
            self.assertEqual(r.status_code, 200)
            self.assertFalse(hitl.gate(name, "cli_high_risk", "sqlmap --os-shell")["approved"])
        finally:
            if old_env is None:
                os.environ.pop("PROXSYNTH_AUTO_APPROVE_HIGH_RISK", None)
            else:
                os.environ["PROXSYNTH_AUTO_APPROVE_HIGH_RISK"] = old_env
            db = SessionLocal()
            try:
                db.query(HitlApproval).filter(HitlApproval.project == name).delete(synchronize_session=False)
                db.commit()
            finally:
                db.close()

    def test_hitl_fingerprint_prevents_cross_action_replay(self):
        from backend import hitl
        name = _unique("hitl")
        old_env = os.environ.get("PROXSYNTH_AUTO_APPROVE_HIGH_RISK")
        os.environ["PROXSYNTH_AUTO_APPROVE_HIGH_RISK"] = "false"
        try:
            # Approve OT write to register 100 on a PLC.
            g100 = hitl.gate(name, "ot_write", "10.0.0.5:502", {"address": 100, "value": 2, "function": "holding_register"})
            self.assertEqual(g100["status"], "PENDING_APPROVAL")
            r = self.client.post(f"/api/hitl/approvals/{g100['request_id']}/decide",
                                 json={"decision": "APPROVED", "reason": "register 100 only"})
            self.assertEqual(r.status_code, 200)
            self.assertNotEqual(r.json()["approval"].get("action_fingerprint", ""), "")

            # Different details (register 200) on the same target must NOT be approved.
            g200 = hitl.gate(name, "ot_write", "10.0.0.5:502", {"address": 200, "value": 2, "function": "holding_register"})
            self.assertFalse(g200["approved"])
            self.assertEqual(g200["status"], "PENDING_APPROVAL")
            self.assertNotEqual(g200["request_id"], g100["request_id"])

            # The original action is approved and consumed single-use.
            ok = hitl.gate(name, "ot_write", "10.0.0.5:502", {"address": 100, "value": 2, "function": "holding_register"})
            self.assertTrue(ok["approved"])
            self.assertTrue(ok.get("consumed"))
            # A second execution with the same details requires fresh approval.
            again = hitl.gate(name, "ot_write", "10.0.0.5:502", {"address": 100, "value": 2, "function": "holding_register"})
            self.assertFalse(again["approved"])
            self.assertEqual(again["status"], "PENDING_APPROVAL")
            self.assertNotEqual(again["request_id"], ok["request_id"])

            # Expired approval also requires fresh approval.
            g_exp = hitl.gate(name, "cli_high_risk", "sqlmap --os-shell", {"cmd": "sqlmap --os-shell"})
            self.assertEqual(g_exp["status"], "PENDING_APPROVAL")
            self.client.post(f"/api/hitl/approvals/{g_exp['request_id']}/decide", json={"decision": "APPROVED"})
            db = SessionLocal()
            try:
                from datetime import datetime, timedelta
                row = db.query(HitlApproval).filter(HitlApproval.request_id == g_exp["request_id"]).first()
                row.expires_at = datetime(2000, 1, 1)
                db.commit()
            finally:
                db.close()
            stale = hitl.gate(name, "cli_high_risk", "sqlmap --os-shell", {"cmd": "sqlmap --os-shell"})
            self.assertFalse(stale["approved"])
            self.assertEqual(stale["status"], "PENDING_APPROVAL")
        finally:
            if old_env is None:
                os.environ.pop("PROXSYNTH_AUTO_APPROVE_HIGH_RISK", None)
            else:
                os.environ["PROXSYNTH_AUTO_APPROVE_HIGH_RISK"] = old_env
            _cleanup_test_artifacts()

    def test_hitl_env_auto_approve_for_lab_ci(self):
        from backend import hitl
        old_env = os.environ.get("PROXSYNTH_AUTO_APPROVE_HIGH_RISK")
        os.environ["PROXSYNTH_AUTO_APPROVE_HIGH_RISK"] = "true"
        try:
            g = hitl.gate(_unique("ci"), "ot_write", "10.0.0.9:502")
            self.assertTrue(g["approved"])
            self.assertEqual(g["reason"], "AUTO_APPROVE_ENV")
        finally:
            if old_env is None:
                os.environ.pop("PROXSYNTH_AUTO_APPROVE_HIGH_RISK", None)
            else:
                os.environ["PROXSYNTH_AUTO_APPROVE_HIGH_RISK"] = old_env

    def test_manual_finding_triage_audit_and_hash_chain(self):
        from backend import audit_log
        name = _unique("find")
        r = self.client.post("/api/findings/manual", json={
            "project": name, "title": "Manual IDOR", "severity": "HIGH",
            "platform": "WEB", "description": "operator observed", "evidence_text": "diff",
        })
        self.assertEqual(r.status_code, 200)
        fid = r.json()["finding"]["id"]
        self.assertEqual(r.json()["finding"]["verification_status"], "MANUAL_OPERATOR")
        listed_data = self.client.get(f"/api/findings?project={name}").json()
        listed = listed_data.get("findings", []) if isinstance(listed_data, dict) else listed_data
        self.assertTrue(any(f["id"] == fid for f in listed))
        r = self.client.patch(f"/api/findings/{fid}", json={
            "verification_status": "CONFIRMED", "description": "updated", "remediation": "check owner",
        })
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["finding"]["verification_status"], "CONFIRMED")
        r = self.client.patch(f"/api/findings/{fid}", json={
            "verification_status": "FALSE_POSITIVE", "reason": "duplicate",
        })
        self.assertEqual(r.status_code, 200)
        chain = audit_log.verify_chain(name)
        self.assertTrue(chain["valid"], chain)
        actions = [e["action"] for e in audit_log.list_entries(name)]
        self.assertIn("MANUAL_FINDING_CREATED", actions)
        self.assertIn("FINDING_TRIAGED", actions)
        r = self.client.delete(f"/api/findings/{fid}")
        self.assertEqual(r.status_code, 200)
        actions = [e["action"] for e in audit_log.list_entries(name)]
        self.assertIn("FINDING_DELETED", actions)
        self.assertTrue(audit_log.verify_chain(name)["valid"])

    def test_findings_bulk_export_formats(self):
        for fmt in ("sarif", "markdown", "nuclei"):
            r = self.client.get(f"/api/findings/export?project=default&format={fmt}")
            self.assertEqual(r.status_code, 200, fmt)

    def test_manual_finding_cross_project_log_id_rejected(self):
        proj_a = _unique("find")
        proj_b = _unique("find")
        db = SessionLocal()
        try:
            log_a = HttpLog(project=proj_a, agent_id="primary_agent", source="FORWARD_PROXY",
                            method="GET", url="http://127.0.0.1:8000/api/a/1", host="127.0.0.1",
                            path="/api/a/1", status_code=200, duration_ms=1,
                            request_headers="{}", request_body="", response_headers="{}",
                            response_body="{}", flag_status="CLEAN")
            db.add(log_a)
            db.commit()
            db.refresh(log_a)
            log_a_id = log_a.id
        finally:
            db.close()
        # Cross-project linkage must be rejected with a clear 400 error.
        r = self.client.post("/api/findings/manual", json={
            "project": proj_b, "log_id": log_a_id, "title": "Cross Tenant Link", "severity": "HIGH",
            "platform": "WEB", "evidence_text": "should fail",
        })
        self.assertEqual(r.status_code, 400)
        self.assertIn("log_id does not belong to target project", r.json().get("detail", ""))
        # Missing log_id must also be rejected when explicitly supplied.
        r_missing = self.client.post("/api/findings/manual", json={
            "project": proj_b, "log_id": 99999999, "title": "Missing Link", "severity": "HIGH",
        })
        self.assertEqual(r_missing.status_code, 400)
        # Same-project linkage succeeds.
        r_ok = self.client.post("/api/findings/manual", json={
            "project": proj_a, "log_id": log_a_id, "title": "Same Project Link", "severity": "HIGH",
            "platform": "WEB", "evidence_text": "same project ok",
        })
        self.assertEqual(r_ok.status_code, 200)
        self.assertEqual(r_ok.json()["finding"]["log_id"], log_a_id)

    def test_manual_finding_context_links_httplog_and_requires_concrete_project(self):
        proj = _unique("find")
        db = SessionLocal()
        try:
            log = HttpLog(project=proj, agent_id="primary_agent", source="FORWARD_PROXY",
                          method="POST", url="http://127.0.0.1:8000/api/items/1", host="127.0.0.1",
                          path="/api/items/1", status_code=200, duration_ms=5,
                          request_headers="{}", request_body='{"id":1}', response_headers="{}",
                          response_body='{"item":"ok"}', flag_status="CLEAN")
            db.add(log)
            db.commit()
            db.refresh(log)
            log_id = log.id
        finally:
            db.close()
        r = self.client.post("/api/findings/manual", json={
            "project": proj, "log_id": log_id, "title": "Promoted BOLA", "severity": "HIGH",
            "platform": "WEB", "evidence_text": "POST /api/items/1\nStatus: 200",
            "description": "Manual promote from inspector",
        })
        self.assertEqual(r.status_code, 200)
        finding = r.json()["finding"]
        self.assertEqual(finding["log_id"], log_id)
        self.assertEqual(finding["project"], proj)
        self.assertEqual(finding["verification_status"], "MANUAL_OPERATOR")
        # Viewing the linked log still works
        self.assertEqual(self.client.get(f"/api/logs/{log_id}").status_code, 200)

    def test_ws_frames_endpoint_project_scoped_and_filtered(self):
        p1 = _unique("wsview"); p2 = _unique("wsview")
        db = SessionLocal()
        try:
            db.add_all([
                WebSocketFrameLog(project=p1, url="ws://target/a", direction="CLIENT_TO_SERVER", opcode="TEXT", payload="hello-one"),
                WebSocketFrameLog(project=p1, url="ws://target/a", direction="SERVER_TO_CLIENT", opcode="TEXT", payload="reply-one"),
                WebSocketFrameLog(project=p1, url="ws://target/b", direction="CLIENT_TO_SERVER", opcode="PING", payload="ping-one"),
                WebSocketFrameLog(project=p2, url="ws://other/x", direction="CLIENT_TO_SERVER", opcode="TEXT", payload="other-project"),
            ])
            db.commit()
        finally:
            db.close()
        r = self.client.get(f"/api/ws-frames?project={p1}&limit=200")
        self.assertEqual(r.status_code, 200)
        data = r.json()
        self.assertEqual(data["project"], p1)
        self.assertEqual(data["count"], 3)
        self.assertEqual({f["project"] for f in data["frames"]}, {p1})
        self.assertEqual(len(data["frames"]), 3)
        r = self.client.get(f"/api/ws-frames?project={p1}&direction=SERVER_TO_CLIENT")
        self.assertEqual(r.json()["count"], 1)
        self.assertEqual(r.json()["frames"][0]["payload"], "reply-one")
        r = self.client.get(f"/api/ws-frames?project={p1}&opcode=PING")
        self.assertEqual(r.json()["count"], 1)
        self.assertEqual(r.json()["frames"][0]["opcode"], "PING")
        r = self.client.get(f"/api/ws-frames?project={p1}&search=hello")
        self.assertEqual(r.json()["count"], 1)
        self.assertEqual(r.json()["frames"][0]["payload"], "hello-one")
        r = self.client.get(f"/api/ws-frames?project=does-not-exist-{uuid.uuid4().hex[:6]}")
        self.assertEqual(r.json()["count"], 0)

    def test_payload_vault_endpoint_filters(self):
        db = SessionLocal()
        try:
            if db.query(FuzzerPayloadEntry).count() == 0:
                self.client.post("/api/fuzzer/vault/seed")
        finally:
            db.close()
        r = self.client.get("/api/vault/payloads?limit=10")
        self.assertEqual(r.status_code, 200)
        data = r.json()
        self.assertIn("payloads", data)
        self.assertIn("categories", data)
        self.assertIn("stacks", data)
        first = data["payloads"][0]
        cat = first.get("vuln_category") or first.get("category") or ""
        if cat:
            r2 = self.client.get("/api/vault/payloads?category=" + cat + "&limit=5")
            self.assertEqual(r2.status_code, 200)
            for p in r2.json()["payloads"]:
                got = p.get("vuln_category") or p.get("category")
                self.assertEqual(str(got).upper(), cat.upper())

    def test_engagement_controls_and_steering_note(self):
        from backend import engagement_orchestrator as eo
        cid = _unique("eng")
        name = _unique("engproj")
        r = self.client.post(f"/api/engagements/{cid}/pause")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["status"], "PAUSED")
        self.assertIn(cid, eo.PAUSED_ENGAGEMENTS)
        r = self.client.post(f"/api/engagements/{cid}/steer", json={"note": "focus on /admin", "project": name})
        self.assertEqual(r.status_code, 200)
        art = r.json().get("artifact") or {}
        self.assertEqual(art.get("kind"), "operator_note")
        r = self.client.post(f"/api/engagements/{cid}/cancel")
        self.assertEqual(r.status_code, 200)
        self.assertNotIn(cid, eo.PAUSED_ENGAGEMENTS)
        # Kill active command registry
        class DummyProc:
            def __init__(self): self.killed = False
            def kill(self): self.killed = True
        proc = DummyProc()
        app_module._ACTIVE_SUBPROCESSES["run_testkill"] = {"proc": proc, "project": "killproj", "command": "sleep 100"}
        r = self.client.post("/api/commands/kill?project=killproj")
        self.assertEqual(r.status_code, 200)
        self.assertIn("run_testkill", r.json()["killed"])
        self.assertTrue(proc.killed)
        app_module._ACTIVE_SUBPROCESSES.pop("run_testkill", None)


class P2ProtocolAndGovernanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app_module.app)

    def tearDown(self):
        _cleanup_test_artifacts()

    def test_audit_log_hash_chain_concurrent_writers_and_utc(self):
        from backend import audit_log
        from concurrent.futures import ThreadPoolExecutor
        from datetime import datetime, timezone
        name = _unique("audit")
        n = 12

        def write_one(i):
            return audit_log.append_entry(
                name, "AI_AGENT", f"thread-{i}", "TOOL_EXECUTED", "command", str(i),
                {"i": i, "cmd": f"echo {i}"},
            )

        with ThreadPoolExecutor(max_workers=n) as pool:
            results = list(pool.map(write_one, range(n)))
        self.assertEqual(len(results), n)
        chain = audit_log.verify_chain(name)
        self.assertTrue(chain["valid"], chain)
        self.assertEqual(chain["entries"], n)
        entries = audit_log.list_entries(name, limit=100)
        self.assertEqual(len(entries), n)
        self.assertEqual({e["resource_id"] for e in entries}, {str(i) for i in range(n)})
        # Timestamps are UTC clock values (within a minute of utcnow).
        now_utc = datetime.now(timezone.utc).replace(tzinfo=None)
        first_ts = datetime.fromisoformat(entries[0]["created_at"])
        self.assertLess(abs((now_utc - first_ts).total_seconds()), 60)

    def test_audit_log_hash_chain_tamper_detection(self):
        from backend import audit_log
        name = _unique("audit")
        audit_log.append_entry(name, "OPERATOR", "tester", "SCOPE_UPDATED", "project", name, {"a": 1})
        audit_log.append_entry(name, "AI_AGENT", "agent-1", "TOOL_EXECUTED", "command", "1", {"cmd": "nmap"})
        res = audit_log.verify_chain(name)
        self.assertTrue(res["valid"])
        self.assertEqual(res["entries"], 2)
        db = SessionLocal()
        try:
            row = db.query(EngagementAuditLog).filter(EngagementAuditLog.project == name).order_by(EngagementAuditLog.id.asc()).first()
            row.details_json = '{"a":999}'
            db.commit()
        finally:
            db.close()
        res2 = audit_log.verify_chain(name)
        self.assertFalse(res2["valid"])
        r = self.client.get(f"/api/audit/log?project={name}")
        self.assertEqual(r.status_code, 200)
        self.assertFalse(r.json()["integrity"]["valid"])
        r = self.client.post(f"/api/audit/log/verify?project={name}")
        self.assertEqual(r.status_code, 200)
        self.assertFalse(r.json()["integrity"]["valid"])

    def test_project_bundle_export_import_roundtrip(self):
        name = _unique("bundle")
        self.client.post("/api/projects", json={"name": name, "lab_permissive": True})
        r = self.client.put(f"/api/projects/{name}/engagement-scope", json={
            "allowed_domains": ["example.com"], "strict_mode": True,
        })
        self.assertEqual(r.status_code, 200)
        self.client.post("/api/findings/manual", json={
            "project": name, "title": "Bundle Finding", "severity": "HIGH", "description": "d",
        })
        r = self.client.get(f"/api/projects/{name}/bundle/export?include_http_logs=false")
        self.assertEqual(r.status_code, 200)
        bundle = r.json()
        self.assertEqual(bundle["format"], "proxsynth-project-bundle")
        self.assertEqual(bundle["counts"]["findings"], 1)
        self.assertEqual(bundle["engagement_scope"]["allowed_domains"], ["example.com"])
        self.assertTrue(bundle["engagement_scope"]["strict_mode"])
        new_name = _unique("imported")
        r = self.client.post("/api/projects/bundle/import", json={"bundle": bundle, "project": new_name})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["findings_imported"], 1)
        listed_data = self.client.get(f"/api/findings?project={new_name}").json()
        listed = listed_data.get("findings", []) if isinstance(listed_data, dict) else listed_data
        self.assertTrue(any(f["title"] == "Bundle Finding" for f in listed))
        # Duplicate import is idempotent
        r = self.client.post("/api/projects/bundle/import", json={"bundle": bundle, "project": new_name})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["findings_imported"], 0)

    def test_bundle_import_rejects_unsafe_evidence_paths_and_defaults_fail_closed(self):
        from backend.evidence_store import verify_evidence
        name = _unique("bundle")
        bundle = {
            "format": "proxsynth-project-bundle",
            "version": 1,
            "project": {"name": name, "description": "hostile import"},
            "evidence": [
                {
                    "evidence_id": "ev-traversal-1", "kind": "TOOL_OUTPUT", "platform": "WEB",
                    "path": "../../etc/passwd", "sha256": "deadbeef", "raw_excerpt": "x",
                    "summary": {"source": "hostile"},
                },
                {
                    "evidence_id": "ev-win-2", "kind": "TOOL_OUTPUT", "platform": "WEB",
                    "path": "C:\\Windows\\win.ini", "sha256": "deadbeef", "raw_excerpt": "y",
                    "summary": {"source": "hostile"},
                },
                {
                    "evidence_id": "ev-abs-3", "kind": "TOOL_OUTPUT", "platform": "WEB",
                    "path": "/etc/hosts", "sha256": "deadbeef", "raw_excerpt": "z",
                    "summary": {"source": "hostile"},
                },
            ],
            "findings": [], "http_logs": [],
        }
        r = self.client.post("/api/projects/bundle/import", json={"bundle": bundle, "project": name})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["evidence_imported"], 3)
        db = SessionLocal()
        try:
            p = db.query(Project).filter(Project.name == name).first()
            self.assertIsNotNone(p)
            # Missing flags default fail-closed.
            self.assertTrue(p.strict_mode)
            self.assertFalse(p.lab_permissive)
            rows = db.query(EvidenceRecord).filter(EvidenceRecord.project == name).all()
            self.assertEqual(len(rows), 3)
            for row in rows:
                self.assertEqual(row.path, "", f"unsafe path persisted: {row.path!r}")
                summary = json.loads(row.summary_json or "{}")
                self.assertTrue(summary.get("_import_external_metadata"))
                self.assertTrue(summary.get("_import_path_rejected"))
            # verify_evidence must never read outside evidence root (path is empty -> hash mismatch via raw_excerpt)
            for eid in ("ev-traversal-1", "ev-win-2", "ev-abs-3"):
                v = verify_evidence(eid, db=db)
                self.assertFalse(v["valid"])
                self.assertNotIn("win.ini", json.dumps(v))
        finally:
            db.close()

        # Defense in depth inside verify_evidence: even a pre-existing malicious
        # record pointing outside evidence/ is rejected without reading the file.
        import tempfile
        outside = tempfile.NamedTemporaryFile("w", delete=False, suffix=".txt")
        outside.write("outside-secret")
        outside.close()
        try:
            from backend.evidence_store import sha256_file
            sha = sha256_file(outside.name)
            evil = _unique("bundle")
            db = SessionLocal()
            try:
                db.add(EvidenceRecord(
                    evidence_id="ev-evil-outside-" + uuid.uuid4().hex[:8], project=evil,
                    campaign_id="adhoc", kind="TOOL_OUTPUT", platform="WEB",
                    sha256=sha, path=outside.name, size_bytes=14, mime="text/plain",
                ))
                db.commit()
                rec = db.query(EvidenceRecord).filter(EvidenceRecord.project == evil).first()
                v = verify_evidence(rec.evidence_id, db=db)
                self.assertFalse(v["valid"])
                self.assertIn("EVIDENCE_PATH_OUTSIDE_ROOT", v["reason"])
            finally:
                db.close()
        finally:
            try:
                os.unlink(outside.name)
            except Exception:
                pass

    def test_ca_exports_pem_der_android_hash_and_frida_snippet(self):
        from backend.ca_manager import init_ca, get_ca_pem_bytes
        init_ca()
        pem = get_ca_pem_bytes()
        self.assertTrue(pem)
        for fmt in ("pem", "der", "android"):
            r = self.client.get(f"/api/ca/export?format={fmt}")
            self.assertEqual(r.status_code, 200, fmt)
            self.assertGreater(len(r.content), 0)
        r = self.client.get("/api/ca/export?format=android")
        from cryptography import x509
        cert = x509.load_pem_x509_certificate(pem)
        digest = hashlib.md5(cert.subject.public_bytes()).digest()
        expected = digest[:4][::-1].hex() + ".0"
        self.assertEqual(r.headers.get("X-Android-CA-Filename"), expected)
        r = self.client.get("/api/ca/frida-snippet?host=127.0.0.1&port=8088")
        self.assertEqual(r.status_code, 200)
        data = r.json()
        self.assertIn("frida", data["launch_snippet"])
        self.assertIn("TrustManagerImpl", data["frida_script"])

    def test_mtls_config_encrypted_and_loaded_into_ssl_context(self):
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        import datetime as _dt
        from backend.forward_proxy import _get_project_ssl_verify

        def make_ca():
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")])
            cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                    .public_key(key.public_key()).serial_number(x509.random_serial_number())
                    .not_valid_before(_dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=1))
                    .not_valid_after(_dt.datetime.now(_dt.timezone.utc) + _dt.timedelta(days=30))
                    .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                    .sign(key, hashes.SHA256()))
            return key, cert

        def make_leaf(cn, issuer_key, issuer_cert, ca=False):
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
            b = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer_cert.subject)
                 .public_key(key.public_key()).serial_number(x509.random_serial_number())
                 .not_valid_before(_dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=1))
                 .not_valid_after(_dt.datetime.now(_dt.timezone.utc) + _dt.timedelta(days=30)))
            if ca:
                b = b.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            cert = b.sign(issuer_key, hashes.SHA256())
            return key, cert

        def pem_cert(c):
            return c.public_bytes(serialization.Encoding.PEM).decode()

        def pem_key(k):
            return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                   serialization.NoEncryption()).decode()

        ca_key, ca_cert = make_ca()
        srv_key, srv_cert = make_leaf("127.0.0.1", ca_key, ca_cert)
        cli_key, cli_cert = make_leaf("proxsynth-mtls-client", ca_key, ca_cert)

        name = "mtls-" + uuid.uuid4().hex[:8]
        self.client.post("/api/projects", json={"name": name, "lab_permissive": True})
        r = self.client.put(f"/api/projects/{name}/mtls", json={
            "client_cert_pem": pem_cert(cli_cert), "client_key_pem": pem_key(cli_key),
        })
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.json()["configured"])
        # API never returns the raw cert/key
        g = self.client.get(f"/api/projects/{name}/mtls").json()
        self.assertTrue(g["configured"])
        self.assertEqual(g["client_cert_pem"], "")
        self.assertEqual(g["client_key_pem"], "")
        db = SessionLocal()
        try:
            p = db.query(Project).filter(Project.name == name).first()
            self.assertNotEqual(p.client_cert_enc, pem_cert(cli_cert))
            self.assertTrue(p.client_cert_enc)
        finally:
            db.close()

        # Local TLS server requiring a client certificate
        srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv_ctx.load_cert_chain(certfile=self._write_tmp(pem_cert(srv_cert)), keyfile=self._write_tmp(pem_key(srv_key)))
        srv_ctx.verify_mode = ssl.CERT_REQUIRED
        srv_ctx.load_verify_locations(cadata=pem_cert(ca_cert))

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = b'{"mtls":"ok"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            def log_message(self, *args):
                pass

        class TLSServer(http.server.ThreadingHTTPServer):
            pass

        server = TLSServer(("127.0.0.1", 0), Handler)
        server.socket = srv_ctx.wrap_socket(server.socket, server_side=True)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            import httpx
            # Without mTLS client cert the TLS handshake fails (SSL error is not HTTP 200)
            failed = False
            try:
                r = httpx.get(f"https://127.0.0.1:{port}/", verify=False, timeout=3.0, trust_env=False)
                failed = r.status_code != 200
            except Exception:
                failed = True
            self.assertTrue(failed, "TLS server should reject clients without a client certificate")
            ctx = _get_project_ssl_verify(name)
            self.assertIsInstance(ctx, ssl.SSLContext)
            # No plaintext client key/cert is left persisted on disk (only temp file during load).
            mtls_dir = Path(app_module.__file__).resolve().parents[1] / ".proxsynth_ca" / "mtls"
            persisted = []
            if mtls_dir.exists():
                persisted = [p.name for p in mtls_dir.iterdir() if p.name.endswith((".client.key", ".client.crt"))]
            self.assertEqual(persisted, [], f"plaintext mTLS files persisted: {persisted}")
            # Stale legacy files are cleaned up on next use.
            mtls_dir.mkdir(parents=True, exist_ok=True)
            stale = mtls_dir / "legacy.client.key"
            stale.write_text("LEGACY-PLAINTEXT-KEY", encoding="utf-8")
            from backend.forward_proxy import _cleanup_stale_mtls_files
            _cleanup_stale_mtls_files()
            self.assertFalse(stale.exists())
            # Force rebuild cache miss to re-exercise temp materialization path.
            from backend.forward_proxy import _mtls_verify_cache
            _mtls_verify_cache.pop(name, None)
            ctx2 = _get_project_ssl_verify(name)
            self.assertIsInstance(ctx2, ssl.SSLContext)
            self.assertEqual([p.name for p in mtls_dir.iterdir() if p.name.endswith(".client.key")], [])
            r = httpx.get(f"https://127.0.0.1:{port}/", verify=ctx, timeout=3.0, trust_env=False)
            self.assertEqual(r.status_code, 200)
            self.assertIn(b"mtls", r.content)
        finally:
            server.shutdown()
            server.server_close()

    @staticmethod
    def _write_tmp(text: str) -> str:
        import tempfile
        f = tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False, encoding="utf-8")
        f.write(text)
        f.close()
        return f.name

    def test_forward_proxy_ws_relay_persists_frames(self):
        from backend import forward_proxy as fp

        project = _unique("wsrelay")
        before = self._ws_frame_count(project)
        echo_payload = b"hello-ws-" + uuid.uuid4().hex[:6].encode()

        async def main():
            server_holder = {}

            async def ws_server(reader, writer):
                # Read HTTP upgrade request
                head = await reader.readuntil(b"\r\n\r\n")
                req_text = head.decode("utf-8", errors="replace")
                upgraded = "upgrade: websocket" in req_text.lower()
                if upgraded:
                    writer.write(
                        b"HTTP/1.1 101 Switching Protocols\r\n"
                        b"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                        b"Sec-WebSocket-Accept: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
                    )
                    await writer.drain()
                    client_frame = await fp._read_ws_frame(reader)
                    if client_frame:
                        # echo back unmasked server frame
                        writer.write(fp._encode_ws_frame(0x1, client_frame["payload_bytes"], masked=False))
                        await writer.drain()
                    try:
                        await asyncio.wait_for(reader.read(1), timeout=1.0)
                    except Exception:
                        pass
                writer.close()

            ws_srv = await asyncio.start_server(ws_server, "127.0.0.1", 0)
            ws_port = ws_srv.sockets[0].getsockname()[1]
            proxy_port = _free_port()
            await fp.start_forward_proxy(host="127.0.0.1", port=proxy_port)
            try:
                reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
                req = (
                    f"GET http://127.0.0.1:{ws_port}/ws HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{ws_port}\r\n"
                    f"X-Proxsynth-Project: {project}\r\n"
                    "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
                )
                writer.write(req.encode())
                await writer.drain()
                resp_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5.0)
                self.assertIn(b"101", resp_head)
                writer.write(fp._encode_ws_frame(0x1, echo_payload, masked=True))
                await writer.drain()
                frame = await asyncio.wait_for(fp._read_ws_frame(reader), timeout=5.0)
                self.assertIsNotNone(frame)
                self.assertEqual(frame["payload_bytes"], echo_payload)
                writer.write(fp._encode_ws_frame(0x8, b"", masked=True))
                await writer.drain()
                writer.close()
                for _ in range(30):
                    if self._ws_frame_count(project) >= before + 2:
                        break
                    await asyncio.sleep(0.05)
            finally:
                ws_srv.close()
                await ws_srv.wait_closed()
                await fp.stop_forward_proxy()

        asyncio.run(main())
        db = SessionLocal()
        try:
            rows = (db.query(WebSocketFrameLog).filter(WebSocketFrameLog.project == project)
                    .order_by(WebSocketFrameLog.id.desc()).limit(60).all())
        finally:
            db.close()
        payloads = {(r.direction, r.opcode, r.payload) for r in rows}
        self.assertTrue(any(r.payload == echo_payload.decode() and r.direction == "CLIENT_TO_SERVER" for r in rows),
                        f"missing client->server frame in {list(payloads)[:5]}")
        self.assertTrue(any(r.payload == echo_payload.decode() and r.direction == "SERVER_TO_CLIENT" for r in rows),
                        f"missing server->client frame in {list(payloads)[:5]}")

    def _ws_frame_count(self, project):
        db = SessionLocal()
        try:
            return db.query(WebSocketFrameLog).filter(WebSocketFrameLog.project == project).count()
        finally:
            db.close()

    def test_forward_proxy_sse_streaming_and_large_event(self):
        from backend import forward_proxy as fp
        big_blob = "X" * 120000
        max_log_id = _max_http_log_id()

        async def main():
            first_event_sent = asyncio.Event()

            async def sse_server(reader, writer):
                await reader.readuntil(b"\r\n\r\n")
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                    b"Cache-Control: no-cache\r\nConnection: close\r\n\r\n"
                )
                writer.write(b"data: first-event\n\n")
                await writer.drain()
                first_event_sent.set()
                await asyncio.sleep(0.55)
                writer.write(("data: " + big_blob + "\n\n").encode())
                await writer.drain()
                await asyncio.sleep(0.15)
                writer.write(b"data: final-event\n\n")
                await writer.drain()
                writer.close()

            srv = await asyncio.start_server(sse_server, "127.0.0.1", 0)
            port = srv.sockets[0].getsockname()[1]
            proxy_port = _free_port()
            await fp.start_forward_proxy(host="127.0.0.1", port=proxy_port)
            try:
                reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
                req = (
                    f"GET http://127.0.0.1:{port}/events HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\nAccept: text/event-stream\r\n\r\n"
                )
                writer.write(req.encode())
                await writer.drain()
                head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5.0)
                self.assertIn(b"text/event-stream", head)
                self.assertIn(b"X-Proxsynth-Protocol: SSE", head)
                t0 = time.time()
                first_chunk = await asyncio.wait_for(reader.read(64), timeout=2.0)
                t_first = time.time() - t0
                self.assertIn(b"first-event", first_chunk)
                # Streaming: first chunk must arrive well before the server's second event delay completes.
                self.assertLess(t_first, 0.5, f"SSE was buffered (first chunk took {t_first:.2f}s)")
                rest = await asyncio.wait_for(reader.read(), timeout=8.0)
                combined = first_chunk + rest
                self.assertIn(b"final-event", combined)
                self.assertIn(big_blob.encode(), combined, "large SSE event was truncated")
                writer.close()
            finally:
                srv.close()
                await srv.wait_closed()
                await fp.stop_forward_proxy()

        try:
            asyncio.run(main())
        finally:
            _cleanup_test_artifacts()
            _delete_logs_after(max_log_id)

    def test_forward_proxy_grpc_detection_and_tagging(self):
        from backend import forward_proxy as fp
        max_log_id = _max_http_log_id()

        async def main():
            async def grpc_server(reader, writer):
                await reader.readuntil(b"\r\n\r\n")
                body = b"\x00\x00\x00\x00\x00"
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/grpc\r\n"
                    b"grpc-status: 0\r\nGrpc-Message: OK\r\ntrailer: grpc-status\r\n"
                    + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                    + body
                )
                await writer.drain()
                writer.close()

            srv = await asyncio.start_server(grpc_server, "127.0.0.1", 0)
            port = srv.sockets[0].getsockname()[1]
            proxy_port = _free_port()
            await fp.start_forward_proxy(host="127.0.0.1", port=proxy_port)
            try:
                reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
                req = (
                    f"POST http://127.0.0.1:{port}/pkg.Svc/Method HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\nContent-Type: application/grpc\r\n"
                    "TE: trailers\r\nContent-Length: 5\r\nConnection: close\r\n\r\n"
                ).encode() + b"\x00\x00\x00\x00\x00"
                writer.write(req)
                await writer.drain()
                raw = await asyncio.wait_for(reader.read(), timeout=5.0)
                text = raw.decode("utf-8", errors="replace")
                self.assertIn("200", text.splitlines()[0])
                self.assertIn("X-Proxsynth-Protocol: GRPC", text)
                self.assertIn("grpc-status: 0", text.lower())
                self.assertIn("application/grpc", text.lower())
                writer.close()
            finally:
                srv.close()
                await srv.wait_closed()
                await fp.stop_forward_proxy()

        try:
            asyncio.run(main())
        finally:
            _cleanup_test_artifacts()
            _delete_logs_after(max_log_id)

    def test_forward_proxy_alpn_http11_fallback_ready(self):
        from backend.forward_proxy import get_ssl_context_for_host, _wants_sse, _is_grpc_headers
        ctx = get_ssl_context_for_host("localhost")
        self.assertIsInstance(ctx, ssl.SSLContext)
        self.assertTrue(_wants_sse({"Accept": "text/event-stream"}))
        self.assertFalse(_wants_sse({"Accept": "application/json"}))
        self.assertTrue(_is_grpc_headers({"Content-Type": "application/grpc+proto"}))
        self.assertFalse(_is_grpc_headers({"Content-Type": "application/json"}))


class P3FrontendModularizationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = (FRONTEND / "index.html").read_text(encoding="utf-8")
        cls.store = (FRONTEND / "js" / "core" / "store.js").read_text(encoding="utf-8")
        cls.domains = (FRONTEND / "js" / "domains.js").read_text(encoding="utf-8")
        cls.ds_css = (FRONTEND / "css" / "design-system.css").read_text(encoding="utf-8")

    def tearDown(self):
        _cleanup_test_artifacts()

    def test_modular_js_files_exist_and_are_loaded(self):
        for rel in ("js/core/api.js", "js/core/store.js", "js/views/proxy.js", "js/views/findings.js",
                    "js/views/repeater.js", "js/views/fuzzer.js", "js/views/campaigns.js",
                    "js/views/scope.js", "js/views/audit.js", "js/views/settings.js",
                    "js/modals/wizard.js", "js/modals/auth.js"):
            self.assertTrue((FRONTEND / rel).exists(), f"missing module {rel}")
        for src in ("/static/js/core/store.js", "/static/js/views/repeater.js",
                    "/static/js/views/fuzzer.js", "/static/js/views/campaigns.js",
                    "/static/js/views/scope.js", "/static/js/views/audit.js",
                    "/static/js/views/settings.js", "/static/js/modals/auth.js"):
            self.assertIn(src, self.html)

    def test_consolidated_eight_workspaces_and_hash_deep_links(self):
        for label in ("Traffic & Intercept", "Manual Testing", "Findings", "Attack Surface",
                      "Autonomous Ops", "Auth & OAST", "Audit & Compliance", "Scope & Settings"):
            self.assertIn(label, self.store)
        self.assertIn("hashchange", self.store)
        self.assertIn("syncHashToTab", self.store)
        self.assertIn("Alt+Shift+", self.store)
        self.assertEqual(self.store.count("id: \"traffic\"") + self.store.count("id: \"manual\"") +
                         self.store.count("id: \"findings\"") + self.store.count("id: \"surface\"") +
                         self.store.count("id: \"autonomous\"") + self.store.count("id: \"auth\"") +
                         self.store.count("id: \"audit\"") + self.store.count("id: \"settings\""), 8)

    def test_domains_native_workspace_integration(self):
        self.assertIn("domainsWorkspaceMount", self.html)
        self.assertIn("domainsWorkspaceMount", self.domains)
        self.assertIn("mountInlinePanel", self.domains)
        self.assertNotIn("document.body.appendChild(launcher)", self.domains)
        self.assertIn("proxsynth-project-changed", self.domains)
        self.assertIn("proxsynth-ws-message", self.domains)
        self.assertIn("var(--ds-", self.domains)
        self.assertNotIn("innerHTML", self.domains)

    def test_audit_settings_views_wired(self):
        self.assertIn("auditLogMount", self.html)
        self.assertIn("settingsMount", self.html)
        self.assertIn("proxsynthAudit", (FRONTEND / "js" / "views" / "audit.js").read_text(encoding="utf-8"))
        settings_js = (FRONTEND / "js" / "views" / "settings.js").read_text(encoding="utf-8")
        self.assertIn("/api/ca/export", settings_js)
        self.assertIn("/api/projects/", settings_js)
        self.assertIn("bundle/import", settings_js)
        self.assertIn("frida", settings_js.lower())

    def test_legacy_static_sidebar_removed_and_nav_mount_used(self):
        self.assertIn('id="proxsynth-nav-rail"', self.html)
        self.assertNotIn("CLUSTER 1: CORE TRAFFIC", self.html)
        self.assertNotIn("CLUSTER 4: GATEWAY & GUARDRAILS", self.html)
        self.assertLess(len(self.html.encode("utf-8")), 720_000, "index.html should shrink after removing legacy static nav")
        self.assertIn('getElementById("proxsynth-nav-rail")', self.store)

    def test_domains_inline_default_and_explicit_modal(self):
        domains_js = (FRONTEND / "js" / "domains.js").read_text(encoding="utf-8")
        self.assertIn("function openModal", domains_js)
        self.assertIn("openModal: openModal", domains_js)
        self.assertIn("mountInlinePanel()", domains_js)
        self.assertNotIn("document.body.appendChild(launcher)", domains_js)
        self.assertNotIn("document.body.appendChild(overlay)", domains_js)
        # Default open path is inline; openModal is the only path that attaches an overlay.
        open_fn = domains_js[domains_js.index("function openPanel()"):domains_js.index("// Explicit modal overlay mode")]
        self.assertIn("mountInlinePanel", open_fn)
        self.assertNotIn("is-open", open_fn)
        self.assertNotIn("appendChild(state.els.overlay)", open_fn)
        modal_fn = domains_js[domains_js.index("function openModal()"):domains_js.index("function closePanel()")]
        self.assertIn("is-open", modal_fn)

    def test_frontend_js_encoding_clean_and_no_dead_reconnect_branch(self):
        for p in (FRONTEND / "js").rglob("*.js"):
            raw = p.read_bytes()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"BOM found in {p}")
            text = raw.decode("utf-8")
            for bad in ("\u00e2\u20ac\u201d", "\u00c2\u00b7", "\ufffd"):
                self.assertNotIn(bad, text, f"mojibake {bad!r} in {p}")
        api_js = (FRONTEND / "js" / "core" / "api.js").read_text(encoding="utf-8")
        self.assertNotIn("window.proxsynthApp.reconnectAfterAuth", api_js)
        self.assertIn("proxsynth-auth-changed", api_js)

    def test_shell_uses_design_system_tokens(self):
        shell_start = self.html.index("<aside")
        shell_end = self.html.index("<main id=\"main-content\"")
        shell = self.html[shell_start:shell_end]
        for legacy in ("bg-[#0B0F17]", "bg-[#111827]", "border-[#1E293B]", "glow-rose"):
            self.assertNotIn(legacy, shell, f"legacy shell class remains: {legacy}")
        for token_class in ("ds-bg-raised", "ds-bg-void", "ds-border-line", "ds-pill--potential", "ds-card", "ds-btn"):
            self.assertIn(token_class, shell, f"expected token class in shell: {token_class}")
        self.assertIn(".ds-bg-void", self.ds_css)
        self.assertIn(".ds-border-line", self.ds_css)
        # Glow classes are neutralized and no longer present in the shell markup.
        self.assertNotIn("glow-rose", shell)
        self.assertIn("glow-rose, .glow-sky, .glow-amber { box-shadow: none !important; }", self.ds_css)

    def test_vault_fuzzer_uses_section_marker_not_corrupted_a1a(self):
        vault_js = (FRONTEND / "js" / "views" / "vault.js").read_text(encoding="utf-8")
        fuzzer_js = (FRONTEND / "js" / "views" / "fuzzer.js").read_text(encoding="utf-8")
        self.assertNotIn("A1A", vault_js)
        self.assertNotIn("A1A", fuzzer_js)
        self.assertIn("\\u00a7PAYLOAD\\u00a7", vault_js)
        self.assertIn("ensureFuzzerMarker", vault_js)
        self.assertIn("\\u00a7PAYLOAD\\u00a7", fuzzer_js)
        # No corrupted replacement chars in any frontend JS module.
        for p in (FRONTEND / "js").rglob("*.js"):
            txt = p.read_text(encoding="utf-8")
            self.assertNotIn("\ufffd", txt, f"replacement char in {p}")

    def test_agent_controls_rest_single_dispatch(self):
        ac_js = (FRONTEND / "js" / "agent_controls.js").read_text(encoding="utf-8")
        self.assertNotIn("termSocket.send", ac_js)
        self.assertNotIn('type: "ENGAGEMENT_CONTROL"', ac_js)
        self.assertIn("/api/engagements/", ac_js)
        self.assertIn("REST POST is the single authoritative dispatch path", ac_js)

    def test_hitl_trigger_in_header_drawer_top_right_with_history(self):
        hitl_js = (FRONTEND / "js" / "modals" / "hitl.js").read_text(encoding="utf-8")
        self.assertIn("headerRightControls", hitl_js)
        self.assertIn("hitlHeaderMount", hitl_js)
        self.assertIn('top: "56px"', hitl_js)
        self.assertIn('right: "16px"', hitl_js)
        self.assertNotIn('left: "12px"', hitl_js)
        self.assertNotIn('bottom: "12px"', hitl_js)
        self.assertIn("History", hitl_js)
        self.assertIn("/api/hitl/approvals?limit=30", hitl_js)
        self.assertIn("CONSUMED", hitl_js)
        self.assertIn('id="headerRightControls"', self.html)
        self.assertNotIn("window.alert", hitl_js)

    def test_settings_frida_proxy_selector_dynamic(self):
        settings_js = (FRONTEND / "js" / "views" / "settings.js").read_text(encoding="utf-8")
        self.assertIn("proxyPort", settings_js)
        self.assertIn("fridaHostInput", settings_js)
        self.assertIn("10.0.2.2", settings_js)
        self.assertIn("Custom LAN IP", settings_js)
        self.assertIn("/api/ca/frida-snippet?host=", settings_js)
        self.assertNotIn("frida-snippet?host=127.0.0.1&port=8088", settings_js)
        self.assertIn("encodeURIComponent(host)", settings_js)

    def test_wizard_direct_wiring_and_quick_blank_project(self):
        self.assertIn("proxsynthWizard ? window.proxsynthWizard.open()", self.html)
        self.assertIn("act_new_engagement", self.html)
        self.assertIn("proxsynth-open-wizard", self.html)
        wizard_js = (FRONTEND / "js" / "modals" / "wizard.js").read_text(encoding="utf-8")
        self.assertIn("Quick Blank Project", wizard_js)
        self.assertIn("quickBlankProject", wizard_js)
        # Quick blank must still send fail-closed strict flags.
        fn = wizard_js[wizard_js.index("function quickBlankProject()"):wizard_js.index("function render()")]
        self.assertIn("strict_mode: true", fn)
        self.assertIn("lab_permissive: false", fn)

    def test_promote_to_finding_in_inspector_and_repeater(self):
        proxy_js = (FRONTEND / "js" / "views" / "proxy.js").read_text(encoding="utf-8")
        findings_js = (FRONTEND / "js" / "views" / "findings.js").read_text(encoding="utf-8")
        self.assertIn("Promote to Finding", proxy_js)
        self.assertIn("promoteToFinding", proxy_js)
        self.assertIn("openManualWithContext", findings_js)
        self.assertIn("buildEvidenceExcerpt", findings_js)
        self.assertIn("log_id: state.manualLogId", findings_js)
        self.assertIn("Global scope (ALL PROJECTS) is active", findings_js)
        self.assertIn("openManualWithContext", self.html)
        self.assertIn("Promote to Finding", self.html)
        self.assertIn("promoteToFinding", self.html)
        self.assertIn("promoteToFinding", (FRONTEND / "js" / "views" / "repeater.js").read_text(encoding="utf-8"))
        self.assertIn("log_id: Optional[int] = None", Path("backend/app.py").read_text(encoding="utf-8"))

    def test_websocket_frames_viewer_wired(self):
        ws_js = (FRONTEND / "js" / "views" / "websockets.js").read_text(encoding="utf-8")
        self.assertIn("/api/ws-frames", ws_js)
        self.assertIn("CLIENT → SERVER", ws_js)
        self.assertIn("webSocketFramesMount" if False else "websocketFramesMount", ws_js)
        self.assertIn("WS_FRAME", ws_js)
        self.assertIn("Copy Payload", ws_js)
        self.assertIn("websocket_frames", self.store)
        self.assertIn("websocketFramesMount", self.html)
        self.assertIn("/static/js/views/websockets.js", self.html)
        app_py = Path("backend/app.py").read_text(encoding="utf-8")
        self.assertIn("search: Optional[str] = None", app_py)
        self.assertIn("direction: Optional[str] = None", app_py)

    def test_proxy_static_filter_pretty_raw_decoder_and_diff(self):
        self.assertIn("Hide Static Assets", self.html)
        self.assertIn("toggleHideStaticAssets", self.html)
        self.assertIn("proxsynth_hide_static_assets", self.html)
        self.assertIn("method || '').toUpperCase() === 'OPTIONS'", self.html)
        proxy_js = (FRONTEND / "js" / "views" / "proxy.js").read_text(encoding="utf-8")
        self.assertIn("renderJsonHighlight", proxy_js)
        self.assertIn("ds-json-key", proxy_js)
        self.assertIn("Pretty", proxy_js)
        self.assertIn("Raw", proxy_js)
        self.assertIn("collectDecoders", proxy_js)
        self.assertIn("JWT", proxy_js)
        self.assertIn("Base64", proxy_js)
        self.assertIn("URL-encoded", proxy_js)
        self.assertIn("INLINE DECODERS", proxy_js)
        repeater_js = (FRONTEND / "js" / "views" / "repeater.js").read_text(encoding="utf-8")
        self.assertIn("lineDiff", repeater_js)
        self.assertIn("renderSideBySide", repeater_js)
        self.assertIn("ds-diff-add", repeater_js)
        self.assertIn("ds-diff-del", repeater_js)
        self.assertNotIn("innerHTML", repeater_js)
        self.assertIn("repeaterDomDiffMount", self.html)
        self.assertIn("Pin Baseline", self.html)
        self.assertIn("setRepeaterBaseline", self.html)
        self.assertIn(".ds-diff-add", self.ds_css)
        self.assertIn(".ds-diff-del", self.ds_css)
        self.assertIn(".ds-json-key", self.ds_css)

    def test_all_projects_banner_across_mutating_views(self):
        ui_js = (FRONTEND / "js" / "core" / "ui.js").read_text(encoding="utf-8")
        self.assertIn("renderAllProjectBanner", ui_js)
        self.assertIn("isGlobalProject", ui_js)
        self.assertIn("Global scope (ALL PROJECTS) is selected", ui_js)
        self.assertIn("apply to project 'default'", ui_js)
        for rel in ("js/views/settings.js", "js/views/audit.js", "js/views/vault.js",
                    "js/agent_controls.js", "js/views/scope.js"):
            txt = (FRONTEND / rel).read_text(encoding="utf-8")
            self.assertRegex(txt, r"renderAllProjectBanner|renderBanner|renderScopeBanner", f"missing ALL banner usage in {rel}")
        self.assertIn("scopeAllProjectBanner", self.html)
        self.assertIn("/static/js/core/ui.js", self.html)

    def test_ui_core_shared_and_modules_refactored(self):
        ui_path = FRONTEND / "js" / "core" / "ui.js"
        self.assertTrue(ui_path.exists())
        ui_js = ui_path.read_text(encoding="utf-8")
        for symbol in ("el", "clear", "api", "getApp", "currentProject", "isGlobalProject",
                       "toast", "copyText", "badge", "renderAllProjectBanner", "confirmDialog"):
            self.assertIn(symbol, ui_js, f"ui.js missing {symbol}")
        self.assertIn("window.proxsynthUi", ui_js)
        api_pos = self.html.index("/static/js/core/api.js")
        ui_pos = self.html.index("/static/js/core/ui.js")
        store_pos = self.html.index("/static/js/core/store.js")
        self.assertLess(api_pos, ui_pos)
        self.assertLess(ui_pos, store_pos)
        for rel in ("js/views/findings.js", "js/views/vault.js", "js/views/proxy.js",
                    "js/views/settings.js", "js/views/audit.js", "js/modals/wizard.js",
                    "js/modals/hitl.js", "js/agent_controls.js", "js/core/store.js"):
            txt = (FRONTEND / rel).read_text(encoding="utf-8")
            self.assertIn("window.proxsynthUi", txt, f"{rel} does not consume proxsynthUi")
            self.assertRegex(txt, r"return window\.proxsynthUi\.", f"{rel} missing delegated helper alias")
        self.assertIn("confirmDialog", (FRONTEND / "js" / "views" / "findings.js").read_text(encoding="utf-8"))

    def test_template_balance_and_single_hide_static_button(self):
        import re
        opens = len(re.findall(r"<template\b", self.html))
        closes = len(re.findall(r"</template>", self.html))
        self.assertEqual(opens, closes, f"unbalanced <template>: {opens} opens vs {closes} closes")
        self.assertEqual(opens, 123)
        self.assertEqual(self.html.count('id="hideStaticToggle"'), 1)
        self.assertEqual(self.html.count('<span>Hide Static Assets</span>'), 1)
        self.assertNotIn('@click="applyFilterPreset(\'hide_static\')"', self.html)
        self.assertIn("repeaterDomDiffMount", self.html)

    def test_zero_xss_sinks_native_dialogs_repo_wide(self):
        banned = ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write",
                  "window.alert(", "window.confirm(", "window.prompt(",
                  "alert(", "confirm(", "prompt(")
        # Stronger targeted tokens to avoid false positives on words like "promptTarget".
        strict_banned = ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write",
                         "window.alert(", "window.confirm(", "window.prompt(")
        js_files = sorted((FRONTEND / "js").rglob("*.js"))
        self.assertGreaterEqual(len(js_files), 20)
        for p in js_files:
            txt = p.read_text(encoding="utf-8")
            for token in strict_banned:
                self.assertNotIn(token, txt, f"forbidden XSS/dialog sink {token} in {p}")
        # Confirm the harness component was refactored safely and labels are no longer stale.
        harness = (FRONTEND / "js" / "components" / "harness-token-monitor.js").read_text(encoding="utf-8")
        self.assertIn("Cognitive Hexagon (8 Super-Tools)", harness)
        self.assertNotIn("Cognitive Hexagon (7 Tools)", harness)
        self.assertIn("Example Distillation Preview", harness)
        self.assertIn("fetchLiveStats", harness)
        self.assertIn("/api/stats", harness)
        self.assertNotIn("148250", harness)
        self.assertIn("proxsynthUi", harness)

    def test_zero_xss_sinks_alerts_and_shared_css_utilities(self):
        import re
        check_dirs = [FRONTEND / "js" / "views", FRONTEND / "js" / "modals", FRONTEND / "js" / "core"]
        targets = []
        for d in check_dirs:
            targets.extend(d.rglob("*.js"))
        targets.append(FRONTEND / "js" / "agent_controls.js")
        for p in targets:
            txt = p.read_text(encoding="utf-8")
            self.assertNotIn("innerHTML", txt, f"innerHTML sink in {p}")
            self.assertNotIn("outerHTML", txt, f"outerHTML sink in {p}")
            self.assertNotIn("insertAdjacentHTML", txt, f"insertAdjacentHTML sink in {p}")
            self.assertIsNone(re.search(r"window\.(alert|confirm|prompt)\s*\(", txt), f"native dialog in {p}")
        for cls in (".ds-toolbar", ".ds-input", ".ds-select", ".ds-textarea", ".ds-banner--warn",
                    ".ds-diff-add", ".ds-diff-del", ".ds-json-key", ".ds-json-str", ".ds-json-num"):
            self.assertIn(cls, self.ds_css, f"missing design-system utility {cls}")

    def test_zero_external_cdn_in_frontend_and_all_js_assets_200(self):
        for p in FRONTEND.rglob("*"):
            if not p.is_file() or p.suffix.lower() not in (".html", ".js", ".css"):
                continue
            txt = p.read_text(encoding="utf-8", errors="ignore").lower()
            for dom in ("unpkg.com", "cdn.jsdelivr.net", "cdnjs.cloudflare.com",
                        "fonts.googleapis.com", "fonts.gstatic.com", "cdn.tailwindcss.com"):
                self.assertNotIn(dom, txt, f"external CDN reference {dom} in {p}")
        client = TestClient(app_module.app)
        js_root = FRONTEND / "js"
        files = sorted(js_root.rglob("*.js"))
        self.assertGreaterEqual(len(files), 12)
        for p in files:
            rel = p.relative_to(FRONTEND).as_posix()
            r = client.get("/static/" + rel)
            self.assertEqual(r.status_code, 200, f"/static/{rel} -> {r.status_code}")

    def test_bundle_export_zip_includes_only_safe_verified_evidence(self):
        import io
        import shutil
        import tempfile
        import zipfile
        from backend.evidence_store import EVIDENCE_ROOT, sha256_file
        client = TestClient(app_module.app)
        proj = _unique("bundle")
        client.post("/api/projects", json={"name": proj, "lab_permissive": True})
        safe_dir = EVIDENCE_ROOT / proj / "adhoc" / "abc123abc123"
        safe_dir.mkdir(parents=True, exist_ok=True)
        safe_file = safe_dir / "safe-artifact.txt"
        safe_file.write_text("safe-evidence-content", encoding="utf-8")
        safe_sha = sha256_file(str(safe_file))
        outside = tempfile.NamedTemporaryFile("w", delete=False, suffix=".txt")
        outside.write("outside-secret")
        outside.close()
        outside_sha = sha256_file(outside.name)
        db = SessionLocal()
        try:
            db.add(EvidenceRecord(
                evidence_id="zip-safe-" + uuid.uuid4().hex[:8], project=proj, campaign_id="adhoc",
                kind="TOOL_OUTPUT", platform="WEB", sha256=safe_sha, path=str(safe_file),
                size_bytes=safe_file.stat().st_size, mime="text/plain",
            ))
            db.add(EvidenceRecord(
                evidence_id="zip-evil-" + uuid.uuid4().hex[:8], project=proj, campaign_id="adhoc",
                kind="TOOL_OUTPUT", platform="WEB", sha256=outside_sha, path=outside.name,
                size_bytes=14, mime="text/plain",
            ))
            db.add(EvidenceRecord(
                evidence_id="zip-traversal-" + uuid.uuid4().hex[:8], project=proj, campaign_id="adhoc",
                kind="TOOL_OUTPUT", platform="WEB", sha256="deadbeef", path="../../etc/passwd",
                size_bytes=10, mime="text/plain",
            ))
            db.commit()
        finally:
            db.close()
        try:
            r = client.get(f"/api/projects/{proj}/bundle/export?format=zip")
            self.assertEqual(r.status_code, 200)
            self.assertIn("application/zip", r.headers.get("content-type", ""))
            zf = zipfile.ZipFile(io.BytesIO(r.content))
            names = zf.namelist()
            self.assertIn("bundle.json", names)
            safe_names = [n for n in names if n.endswith("safe-artifact.txt")]
            self.assertEqual(len(safe_names), 1)
            self.assertTrue(safe_names[0].startswith("evidence/" + proj + "/"))
            self.assertEqual(zf.read(safe_names[0]).decode("utf-8"), "safe-evidence-content")
            self.assertFalse(any("passwd" in n or "outside" in n or "etc" in n for n in names))
            self.assertEqual(len(names), 2, f"only bundle.json + safe evidence expected, got {names}")
            bundle = json.loads(zf.read("bundle.json").decode("utf-8"))
            self.assertEqual(bundle["format"], "proxsynth-project-bundle")
            # JSON default is unchanged / backward compatible.
            r2 = client.get(f"/api/projects/{proj}/bundle/export")
            self.assertEqual(r2.status_code, 200)
            self.assertEqual(r2.headers.get("content-type", "").split(";")[0], "application/json")
            self.assertEqual(r2.json()["format"], "proxsynth-project-bundle")
            settings_js = (FRONTEND / "js" / "views" / "settings.js").read_text(encoding="utf-8")
            self.assertIn("format=zip", settings_js)
        finally:
            try:
                os.unlink(outside.name)
            except Exception:
                pass
            shutil.rmtree(EVIDENCE_ROOT / proj, ignore_errors=True)

    def test_bundle_export_header_sanitized_for_malicious_project_name(self):
        import re
        import urllib.parse
        client = TestClient(app_module.app)
        crafted = 'bundle-bad"name;evil'
        quoted = urllib.parse.quote(crafted, safe="")
        for fmt, ext in (("zip", "zip"), ("json", "json")):
            r = client.get(f"/api/projects/{quoted}/bundle/export?format={fmt}")
            self.assertEqual(r.status_code, 200, f"{fmt}: {r.text[:100]}")
            cd = r.headers.get("content-disposition", "")
            self.assertRegex(cd, rf'^attachment; filename="proxsynth-bundle-bundle-bad_name_evil\.{ext}"$')
            self.assertNotIn('"evil"', cd)
            self.assertNotIn("\r", cd)
            self.assertNotIn("\n", cd)

    def test_bundle_zip_import_roundtrip_and_malicious_zip_rejection(self):
        import hashlib
        import io
        import shutil
        import zipfile
        from backend.evidence_store import EVIDENCE_ROOT, sha256_file
        client = TestClient(app_module.app)

        # ---- Round-trip: export project (with real evidence file) as .zip -> import into new project ----
        src_proj = _unique("bundle")
        client.post("/api/projects", json={"name": src_proj, "description": "zip source"})
        safe_dir = EVIDENCE_ROOT / src_proj / "adhoc" / "abc123def456"
        safe_dir.mkdir(parents=True, exist_ok=True)
        safe_file = safe_dir / "evidence-note.txt"
        safe_file.write_text("roundtrip-evidence-content", encoding="utf-8")
        safe_sha = sha256_file(str(safe_file))
        db = SessionLocal()
        try:
            db.add(EvidenceRecord(
                evidence_id="zip-roundtrip-" + uuid.uuid4().hex[:8], project=src_proj,
                campaign_id="adhoc", kind="TOOL_OUTPUT", platform="WEB", sha256=safe_sha,
                path=str(safe_file), size_bytes=safe_file.stat().st_size, mime="text/plain",
            ))
            db.commit()
        finally:
            db.close()
        client.post("/api/findings/manual", json={
            "project": src_proj, "title": "Zip Roundtrip Finding", "severity": "HIGH",
            "platform": "WEB", "evidence_text": "zip evidence",
        })
        r_exp = client.get(f"/api/projects/{src_proj}/bundle/export?format=zip")
        self.assertEqual(r_exp.status_code, 200)
        self.assertIn("application/zip", r_exp.headers.get("content-type", ""))
        dst_proj = _unique("imported")
        r_imp = client.post(
            "/api/projects/bundle/import-zip",
            files={"file": ("bundle.zip", r_exp.content, "application/zip")},
            data={"project": dst_proj},
        )
        self.assertEqual(r_imp.status_code, 200, r_imp.text[:300])
        imp = r_imp.json()
        self.assertEqual(imp["project"], dst_proj)
        self.assertEqual(imp["findings_imported"], 1)
        self.assertGreaterEqual(imp["evidence_imported"], 1)
        self.assertGreaterEqual(imp["extracted_evidence"], 1)
        db = SessionLocal()
        try:
            p = db.query(Project).filter(Project.name == dst_proj).first()
            self.assertIsNotNone(p)
            self.assertTrue(p.strict_mode)
            self.assertFalse(p.lab_permissive)
            ev = db.query(EvidenceRecord).filter(EvidenceRecord.project == dst_proj).first()
            self.assertIsNotNone(ev)
            self.assertEqual(ev.sha256.lower(), safe_sha.lower())
            self.assertTrue(ev.path)
            extracted = (EVIDENCE_ROOT / ev.path).resolve()
            self.assertTrue(str(extracted).lower().startswith(str((EVIDENCE_ROOT / dst_proj).resolve()).lower()))
            self.assertTrue(extracted.exists())
            self.assertEqual(sha256_file(str(extracted)).lower(), safe_sha.lower())
            self.assertEqual(extracted.read_text(encoding="utf-8"), "roundtrip-evidence-content")
            # Imported finding must reference target-project evidence or none (never foreign evidence).
            f = db.query(Finding).filter(Finding.project == dst_proj, Finding.title == "Zip Roundtrip Finding").first()
            self.assertIsNotNone(f)
            self.assertIn(f.evidence_id, (None, ev.evidence_id))
            # Audit log records BUNDLE_IMPORTED for the imported project.
            from backend import audit_log
            self.assertIn("BUNDLE_IMPORTED", [e["action"] for e in audit_log.list_entries(dst_proj)])
        finally:
            db.close()

        # ---- Malicious zip: Zip Slip + symlink + hash-tampered evidence + fail-closed override attempt ----
        evil_proj = _unique("imported")
        tampered_path = f"{evil_proj}/adhoc/abc123abc123/tampered.txt"
        bundle = {
            "format": "proxsynth-project-bundle", "version": 1,
            "project": {"name": evil_proj, "strict_mode": False, "lab_permissive": True},
            "evidence": [{
                "evidence_id": "evil-tampered-" + uuid.uuid4().hex[:8],
                "path": tampered_path,
                "sha256": hashlib.sha256(b"original-safe-content").hexdigest(),
                "summary": {},
            }],
            "findings": [], "http_logs": [],
        }
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("bundle.json", json.dumps(bundle))
            zf.writestr("evidence/" + tampered_path, b"TAMPERED-CONTENT")
            zf.writestr("../../evil.txt", b"zip-slip")
            sym = zipfile.ZipInfo(f"evidence/{evil_proj}/adhoc/abc123abc123/link.txt")
            sym.external_attr = (0o120777 << 16)
            zf.writestr(sym, b"symlink-target")
        r_bad = client.post(
            "/api/projects/bundle/import-zip",
            files={"file": ("evil.zip", buf.getvalue(), "application/zip")},
            data={"project": evil_proj},
        )
        self.assertEqual(r_bad.status_code, 200, r_bad.text[:300])
        bad = r_bad.json()
        self.assertGreaterEqual(bad["hash_mismatch"], 1)
        self.assertGreaterEqual(bad["rejected_entries"], 2)
        self.assertEqual(bad["extracted_evidence"], 0)
        self.assertFalse((EVIDENCE_ROOT / evil_proj / "adhoc" / "abc123abc123" / "tampered.txt").exists())
        self.assertFalse((EVIDENCE_ROOT / evil_proj / "adhoc" / "abc123abc123" / "link.txt").exists())
        self.assertFalse((ROOT / "evil.txt").exists())
        self.assertFalse((EVIDENCE_ROOT.parent / "evil.txt").exists())
        db = SessionLocal()
        try:
            p = db.query(Project).filter(Project.name == evil_proj).first()
            self.assertIsNotNone(p)
            self.assertTrue(p.strict_mode, "bundle must not relax strict_mode")
            self.assertFalse(p.lab_permissive, "bundle must not enable lab_permissive")
            ev = db.query(EvidenceRecord).filter(EvidenceRecord.project == evil_proj).first()
            self.assertIsNotNone(ev)
            self.assertEqual(ev.path, "")
            summary = json.loads(ev.summary_json or "{}")
            self.assertTrue(summary.get("_import_hash_mismatch"))
        finally:
            db.close()

        # ---- Zip-bomb/limit guards ----
        huge = io.BytesIO()
        with zipfile.ZipFile(huge, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("bundle.json", json.dumps({"format": "proxsynth-project-bundle", "project": {"name": _unique("imported")}}))
            zf.writestr("evidence/big/zeros.bin", b"\x00" * (3 * 1024 * 1024))
        r_bomb = client.post(
            "/api/projects/bundle/import-zip",
            files={"file": ("bomb.zip", huge.getvalue(), "application/zip")},
            data={"project": _unique("imported")},
        )
        self.assertEqual(r_bomb.status_code, 400)
        self.assertIn("compression ratio", r_bomb.text.lower())

        many = io.BytesIO()
        with zipfile.ZipFile(many, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("bundle.json", json.dumps({"format": "proxsynth-project-bundle", "project": {"name": _unique("imported")}}))
            for i in range(501):
                zf.writestr(f"evidence/x/f{i}.txt", b"x")
        r_many = client.post(
            "/api/projects/bundle/import-zip",
            files={"file": ("many.zip", many.getvalue(), "application/zip")},
            data={"project": _unique("imported")},
        )
        self.assertEqual(r_many.status_code, 400)
        self.assertIn("entry count", r_many.text.lower())

        try:
            shutil.rmtree(EVIDENCE_ROOT / src_proj, ignore_errors=True)
            shutil.rmtree(EVIDENCE_ROOT / dst_proj, ignore_errors=True)
            shutil.rmtree(EVIDENCE_ROOT / evil_proj, ignore_errors=True)
        except Exception:
            pass

    def test_bola_diff_label_preserved_and_websocket_promote_actions(self):
        rep_js = (FRONTEND / "js" / "views" / "repeater.js").read_text(encoding="utf-8")
        fn = rep_js[rep_js.index("function showBolaDiff("):rep_js.index("window.proxsynthRepeater =")]
        self.assertIn("diffHost", fn)
        self.assertIn("body.appendChild(label)", fn)
        self.assertIn("body.appendChild(diffHost)", fn)
        self.assertIn("renderSideBySide(diffHost, baseline, current)", fn)
        self.assertNotIn("renderSideBySide(body, baseline, current)", fn)
        ws_js = (FRONTEND / "js" / "views" / "websockets.js").read_text(encoding="utf-8")
        self.assertIn("wsSearchInput", ws_js)
        self.assertIn("state.searchDebounce = null; refresh(); }, 300)", ws_js)
        self.assertIn("Promote to Finding", ws_js)
        self.assertIn("promoteFrame", ws_js)
        self.assertIn('method: "WS " + (fr.direction || "FRAME")', ws_js)
        self.assertIn('"WebSocket Finding on "', ws_js)
        self.assertIn('"WebSocket Frames Viewer"', ws_js)
        self.assertIn("openManualWithContext", ws_js)
        settings_js = (FRONTEND / "js" / "views" / "settings.js").read_text(encoding="utf-8")
        self.assertIn(".json,.zip,application/json,application/zip", settings_js)
        self.assertIn("/api/projects/bundle/import-zip", settings_js)
        self.assertIn("FormData", settings_js)
        self.assertIn("extracted evidence file", settings_js)
        self.assertNotIn("multipart/form-data", settings_js)

    def test_bola_matrix_side_by_side_diff_wired(self):
        self.assertIn("bolaDomDiffMount", self.html)
        self.assertIn("showBolaDiff", (FRONTEND / "js" / "views" / "repeater.js").read_text(encoding="utf-8"))
        bola_py = Path("backend/bola_matrix.py").read_text(encoding="utf-8")
        self.assertIn('"response_body":', bola_py)
        self.assertIn('"evidence":', bola_py)

    def test_token_migration_and_wcag_overrides(self):
        self.assertIn("P3.4 Token migration", self.ds_css)
        self.assertIn("glow-rose, .glow-sky, .glow-amber", self.ds_css)
        self.assertIn("prefers-reduced-motion", self.ds_css)
        self.assertIn("focus-visible", self.ds_css)
        self.assertIn("--ds-void", self.ds_css)
        self.assertIn("tabular-nums", self.ds_css)


if __name__ == "__main__":
    unittest.main()
