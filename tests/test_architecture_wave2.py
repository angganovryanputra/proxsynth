"""Architecture hardening wave 2 regression tests (offline, deterministic).

Covers modular FastAPI routers, GHCR worker workflow, visual WebSocket
intercept APIs + UI safety, HTTP/2 readiness metadata, and unified WEB oracles.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import unittest
import uuid
from pathlib import Path
from unittest import mock

import yaml
from fastapi.testclient import TestClient

import backend.app as app_module
from backend import forward_proxy
from backend.database import (
    EvidenceRecord,
    Finding,
    HttpLog,
    Project,
    SessionLocal,
    init_db,
)
from backend.evidence_store import EVIDENCE_ROOT, store_blob
from backend.finding_store import record_finding
from backend.oracles.registry import registered_oracles, verify_finding

ROOT = Path(__file__).resolve().parents[1]
FRONTEND = ROOT / "frontend"


class RouterModularizationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app_module.app)

    def setUp(self):
        self._old_key = app_module.PROXSYNTH_API_KEY

    def tearDown(self):
        app_module.PROXSYNTH_API_KEY = self._old_key
        forward_proxy.reset_ws_intercept_state()

    def test_router_modules_exist_and_define_expected_paths(self):
        expected = {
            "mcp_routes.py": ("/api/mcp/info", "mount_mcp_transports"),
            "hitl_routes.py": ("/api/hitl/approvals", "/api/tools/custom-install"),
            "tools_routes.py": ("/api/tools/capabilities", "/api/tools/versions", "/api/worker/status"),
            "domains_routes.py": ("/api/domains/summary", "/api/engagements/upload", "/api/evidence/prune"),
            "audit_bundle_routes.py": ("/api/audit/log", "/api/projects/bundle/import", "/api/ws-frames"),
            "proxy_routes.py": ("/api/ws-intercept/status", "/api/proxy/capabilities"),
        }
        for fname, markers in expected.items():
            p = ROOT / "backend" / "routers" / fname
            self.assertTrue(p.exists(), f"missing router {fname}")
            text = p.read_text(encoding="utf-8")
            for marker in markers:
                self.assertIn(marker, text, f"{fname} missing {marker}")

    def test_moved_endpoints_keep_behavior(self):
        app_module.PROXSYNTH_API_KEY = ""
        checks = [
            ("get", "/api/mcp/info"),
            ("get", "/api/hitl/approvals"),
            ("get", "/api/tools/capabilities?platform=all"),
            ("get", "/api/tools/versions"),
            ("get", "/api/worker/status"),
            ("get", "/api/ws-frames?project=architecture-wave2"),
            ("get", "/api/audit/log?project=architecture-wave2"),
            ("get", "/api/domains/summary?project=architecture-wave2"),
            ("get", "/api/ws-intercept/status"),
            ("get", "/api/proxy/capabilities"),
        ]
        for method, path in checks:
            r = getattr(self.client, method)(path)
            self.assertEqual(r.status_code, 200, f"{method.upper()} {path} -> {r.status_code}: {r.text[:200]}")
        invalid = self.client.post("/api/tools/custom-install", json={
            "project": "architecture-wave2", "package_name": "; rm -rf /", "source": "apt",
        })
        self.assertEqual(invalid.status_code, 400)

    def test_api_key_auth_still_enforced_for_moved_routes(self):
        app_module.PROXSYNTH_API_KEY = "wave2-auth-key"
        r = self.client.get("/api/tools/capabilities")
        self.assertEqual(r.status_code, 401)
        r2 = self.client.get("/api/tools/capabilities", headers={"X-Proxsynth-Key": "wave2-auth-key"})
        self.assertEqual(r2.status_code, 200)
        r3 = self.client.get("/api/hitl/approvals", headers={"Authorization": "Bearer wave2-auth-key"})
        self.assertEqual(r3.status_code, 200)
        # Public discovery/health endpoints remain exempt.
        self.assertEqual(self.client.get("/api/mcp/info").status_code, 200)
        self.assertEqual(self.client.get("/api/health").status_code, 200)

    def test_backward_compatible_app_symbols_remain(self):
        for name in ("app", "PROXSYNTH_API_KEY", "host_and_auth_security_middleware", "ConnectionManager"):
            self.assertTrue(hasattr(app_module, name), f"backend.app missing backward-compatible symbol {name}")


class WorkerImageWorkflowTests(unittest.TestCase):
    def test_ghcr_workflow_valid_yaml_and_permissions(self):
        wf_path = ROOT / ".github" / "workflows" / "kali-worker-image.yml"
        self.assertTrue(wf_path.exists())
        text = wf_path.read_text(encoding="utf-8")
        data = yaml.safe_load(text)
        self.assertIsInstance(data, dict)
        # PyYAML parses bare "on" as boolean True; accept both key representations.
        triggers = data.get("on") if "on" in data else data.get(True)
        self.assertIsInstance(triggers, dict)
        self.assertIn("workflow_dispatch", triggers)
        self.assertIn("schedule", triggers)
        self.assertIn("push", triggers)
        self.assertEqual(data.get("permissions", {}).get("packages"), "write")
        self.assertIn("docker/login-action", text)
        self.assertIn("docker/build-push-action", text)
        self.assertIn("ghcr.io/${{ github.repository_owner }}/proxsynth-kali-worker:latest", text)
        self.assertIn("cache-from: type=gha", text)
        self.assertIn("cache-to: type=gha,mode=max", text)
        self.assertIn("docker/kali-worker.Dockerfile", text)

    def test_compose_image_parameter_and_mounts(self):
        compose = (ROOT / "docker" / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn("image: ${PROXSYNTH_KALI_IMAGE:-kalilinux/kali-rolling:latest}", compose)
        self.assertIn("${PROXSYNTH_EVIDENCE_HOST:-../evidence}:/work/evidence", compose)
        self.assertIn("${PROXSYNTH_CA_HOST:-../.proxsynth_ca}:/work/ca:ro", compose)
        self.assertIn("${PROXSYNTH_PIPX_STATE_HOST:-./state/pipx}:/root/.local", compose)
        self.assertIn("host.docker.internal:host-gateway", compose)

    def test_dockerfile_bakes_core_fast_start_tools_without_secrets(self):
        df = (ROOT / "docker" / "kali-worker.Dockerfile").read_text(encoding="utf-8")
        for pkg in ("ca-certificates", "python3", "python3-pip", "pipx", "curl", "jq",
                    "file", "unzip", "nmap", "dnsutils", "tshark", "httpx-toolkit", "testssl.sh"):
            self.assertIn(pkg, df, f"Dockerfile missing core package {pkg}")
        low = df.lower()
        for forbidden in ("proxsynth_api_key=", "github_token=", "private key", "id_rsa"):
            self.assertNotIn(forbidden, low)


class WsInterceptAndHttp2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app_module.app)

    def setUp(self):
        forward_proxy.reset_ws_intercept_state()
        self._old_key = app_module.PROXSYNTH_API_KEY
        app_module.PROXSYNTH_API_KEY = ""

    def tearDown(self):
        app_module.PROXSYNTH_API_KEY = self._old_key
        forward_proxy.reset_ws_intercept_state()

    def test_ws_intercept_toggle_pending_resolve_flow(self):
        st = self.client.get("/api/ws-intercept/status").json()
        self.assertFalse(st["enabled"])
        self.assertEqual(st["pending_count"], 0)
        self.assertEqual(st["timeout_seconds"], 30.0)

        r = self.client.post("/api/ws-intercept/toggle", json={"enabled": True})
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.json()["enabled"])
        self.assertTrue(self.client.get("/api/ws-intercept/status").json()["enabled"])

        fid = forward_proxy.queue_ws_intercept_frame(
            url="ws://example.test/socket", direction="CLIENT_TO_SERVER",
            opcode="TEXT", payload="hello", project="wswave2",
        )
        pending = self.client.get("/api/ws-intercept/pending").json()
        self.assertEqual(pending["count"], 1)
        self.assertEqual(pending["frames"][0]["frame_id"], fid)
        self.assertEqual(pending["frames"][0]["payload"], "hello")

        res = self.client.post(f"/api/ws-intercept/{fid}/resolve", json={
            "action": "forward", "payload": "edited-payload",
        })
        self.assertEqual(res.status_code, 200, res.text)
        body = res.json()["resolved"]
        self.assertEqual(body["action"], "forward")
        self.assertEqual(body["payload"], "edited-payload")
        self.assertEqual(self.client.get("/api/ws-intercept/pending").json()["count"], 0)
        # resolving again -> 404; invalid action -> 400
        self.assertEqual(self.client.post(f"/api/ws-intercept/{fid}/resolve",
                                          json={"action": "drop"}).status_code, 404)
        fid2 = forward_proxy.queue_ws_intercept_frame(url="ws://example.test/x", payload="abc")
        self.assertEqual(self.client.post(f"/api/ws-intercept/{fid2}/resolve",
                                          json={"action": "explode"}).status_code, 400)
        drop = self.client.post(f"/api/ws-intercept/{fid2}/resolve", json={"action": "drop"})
        self.assertEqual(drop.status_code, 200)
        self.assertEqual(drop.json()["resolved"]["action"], "drop")

        off = self.client.post("/api/ws-intercept/toggle", json={"enabled": False})
        self.assertFalse(off.json()["enabled"])

    def test_ws_intercept_timeout_auto_forwards_safely(self):
        async def scenario():
            fid = forward_proxy.queue_ws_intercept_frame(
                url="ws://example.test/timeout", payload="blocked-frame", project="wswave2",
            )
            dec = await forward_proxy.wait_ws_intercept_decision(fid, timeout=0.05)
            return fid, dec
        fid, dec = asyncio.run(scenario())
        self.assertEqual(dec["action"], "forward")
        self.assertTrue(dec["timeout"])
        self.assertTrue(dec["auto_forwarded"])
        self.assertEqual(forward_proxy.get_ws_intercept_pending(), [])
        self.assertNotIn(fid, forward_proxy._ws_intercept_pending)

    def test_http2_grpc_protocol_metadata_and_capabilities(self):
        meta = forward_proxy.protocol_metadata({"Content-Type": "application/grpc", "TE": "trailers"})
        self.assertTrue(meta["grpc_detected"])
        self.assertEqual(meta["http_version"], "HTTP/1.1")
        meta2 = forward_proxy.protocol_metadata({"Upgrade": "h2c", "HTTP2-Settings": "AAMAAABkAAQAAP__"})
        self.assertTrue(meta2["h2_upgrade_requested"])
        meta3 = forward_proxy.protocol_metadata({"Accept": "application/json"})
        self.assertFalse(meta3["grpc_detected"])
        self.assertFalse(meta3["h2_upgrade_requested"])
        caps = self.client.get("/api/proxy/capabilities")
        self.assertEqual(caps.status_code, 200)
        c = caps.json()
        self.assertEqual(c["status"], "success")
        self.assertEqual(c["http_version"], "HTTP/1.1")
        self.assertIn("http2", c)
        self.assertIn("available", c["http2"])
        self.assertFalse(c["http2"]["enabled"])
        self.assertEqual(c["http2"]["alpn_protocols"], ["http/1.1"])
        self.assertTrue(c["grpc_detection"])
        self.assertIn("ws_intercept", c)

    def test_captured_log_protocol_metadata_persists(self):
        project = f"wave2http2_{uuid.uuid4().hex[:8]}"
        try:
            r = self.client.post("/api/logs", json={
                "project": project, "agent_id": "primary_agent", "source": "HTTP_CLIENT",
                "method": "POST", "url": "http://grpc.example.test/pkg.Svc/Method",
                "host": "grpc.example.test", "path": "/pkg.Svc/Method", "status_code": 200,
                "request_headers": {"Content-Type": "application/grpc", "TE": "trailers"},
                "request_body": "", "response_headers": {"Content-Type": "application/grpc"},
                "response_body": "<gRPC response status=0>",
                "http_version": "HTTP/1.1", "grpc_detected": True, "h2_upgrade_requested": False,
            })
            self.assertEqual(r.status_code, 200, r.text)
            log_id = r.json()["id"]
            detail = self.client.get(f"/api/logs/{log_id}")
            self.assertEqual(detail.status_code, 200)
            d = detail.json()
            self.assertEqual(d["http_version"], "HTTP/1.1")
            self.assertTrue(d["grpc_detected"])
            self.assertFalse(d["h2_upgrade_requested"])
        finally:
            db = SessionLocal()
            try:
                db.query(Finding).filter(Finding.log_id.in_(
                    [x[0] for x in db.query(HttpLog.id).filter(HttpLog.project == project).all()]
                )).delete(synchronize_session=False)
                db.query(HttpLog).filter(HttpLog.project == project).delete(synchronize_session=False)
                db.query(Project).filter(Project.name == project).delete(synchronize_session=False)
                db.commit()
            finally:
                db.close()

    def test_websocket_ui_intercept_controls_are_dom_safe(self):
        txt = (FRONTEND / "js" / "views" / "websockets.js").read_text(encoding="utf-8")
        for token in ("innerHTML", "outerHTML", "insertAdjacentHTML"):
            self.assertNotIn(token, txt)
        for marker in ("WS Intercept", "/api/ws-intercept/status", "/api/ws-intercept/pending",
                       "/api/ws-intercept/toggle", "/resolve", "Forward", "Drop", "textarea"):
            self.assertIn(marker, txt)


class UnifiedWebOracleTests(unittest.TestCase):
    PROJECTS = []
    CREATED_FINDING_IDS = []

    @classmethod
    def setUpClass(cls):
        init_db()

    def tearDown(self):
        db = SessionLocal()
        try:
            if self.CREATED_FINDING_IDS:
                db.query(Finding).filter(Finding.id.in_(self.CREATED_FINDING_IDS)).delete(synchronize_session=False)
                db.commit()
                self.CREATED_FINDING_IDS.clear()
            for proj in self.PROJECTS:
                log_ids = [r[0] for r in db.query(HttpLog.id).filter(HttpLog.project == proj).all()]
                if log_ids:
                    db.query(Finding).filter(Finding.log_id.in_(log_ids)).delete(synchronize_session=False)
                db.query(Finding).filter(Finding.project == proj).delete(synchronize_session=False)
                db.query(HttpLog).filter(HttpLog.project == proj).delete(synchronize_session=False)
                db.query(EvidenceRecord).filter(EvidenceRecord.project == proj).delete(synchronize_session=False)
                db.query(Project).filter(Project.name == proj).delete(synchronize_session=False)
                db.commit()
                shutil.rmtree(EVIDENCE_ROOT / proj, ignore_errors=True)
        finally:
            db.close()

    def _proj(self, tag):
        p = f"wave2_{tag}_{uuid.uuid4().hex[:8]}"
        self.PROJECTS.append(p)
        return p

    def test_registry_includes_web_default_and_specific_oracles(self):
        reg = registered_oracles()
        for key in ("WEB:*", "WEB:XSS", "WEB:SQLI", "WEB:BOLA", "WEB:SSRF", "WEB:JWT", "WEB:CSRF"):
            self.assertIn(key, reg, f"missing oracle {key}")
            self.assertTrue(reg[key])

    def test_evidence_backed_web_finding_verifies_and_persists(self):
        proj = self._proj("webev")
        ev = store_blob(
            proj, "TOOL_OUTPUT",
            b"<script>alert(1)</script> reflected in response body; XSS proof confirmed",
            filename="xss-proof.txt", platform="WEB",
            summary={"verdict": "VERIFIED", "category": "XSS", "reflected": True},
        )
        rec = record_finding(proj, "Reflected XSS", "HIGH", "XSS", "WEB", ev["evidence_id"])
        self.assertEqual(rec["status"], "created")
        fid = rec["finding"]["id"]
        self.CREATED_FINDING_IDS.append(fid)
        res = verify_finding(finding_id=fid)
        self.assertEqual(res["verdict"], "VERIFIED")
        self.assertEqual(res["oracle_name"], "WEB_XSS_ORACLE")
        self.assertEqual(res["evidence_id"], ev["evidence_id"])
        db = SessionLocal()
        try:
            row = db.query(Finding).filter(Finding.id == fid).first()
            self.assertEqual(row.verification_status, "VERIFIED_BY_ORACLE")
            self.assertEqual(row.oracle_name, "WEB_XSS_ORACLE")
            self.assertEqual(row.oracle_verdict, "VERIFIED")
            self.assertTrue(row.oracle_meta)
        finally:
            db.close()

    def test_same_project_http_log_web_finding_uses_unified_oracle(self):
        proj = self._proj("weblog")
        db = SessionLocal()
        try:
            log = HttpLog(
                project=proj, agent_id="primary_agent", source="FORWARD_PROXY",
                method="GET", url="http://victim.test/search?q=test", host="victim.test",
                path="/search", status_code=200,
                request_headers=json.dumps({"Accept": "text/html"}),
                request_body="",
                response_headers=json.dumps({"Content-Type": "text/html"}),
                response_body="<html><body>Reflected: <script>alert(1)</script></body></html>",
                reasoning="proxy capture", flag_status="POTENTIAL",
            )
            db.add(log)
            db.commit()
            db.refresh(log)
            log_id = log.id
        finally:
            db.close()
        rec = record_finding(
            proj, "Reflected XSS in search", "HIGH", "XSS", "WEB", log_id=log_id,
            evidence_text="Payload reflected verbatim in response body: <script>alert(1)</script>",
        )
        self.assertEqual(rec["status"], "created")
        fid = rec["finding"]["id"]
        self.CREATED_FINDING_IDS.append(fid)
        res = verify_finding(finding_id=fid, project=proj)
        self.assertEqual(res["verdict"], "VERIFIED")
        self.assertEqual(res["oracle_name"], "WEB_XSS_ORACLE")
        self.assertEqual(res["proof_artifact"], f"http_log:{log_id}")
        db = SessionLocal()
        try:
            row = db.query(Finding).filter(Finding.id == fid).first()
            self.assertEqual(row.verification_status, "VERIFIED_BY_ORACLE")
            self.assertEqual(row.oracle_name, "WEB_XSS_ORACLE")
            self.assertEqual(row.oracle_verdict, "VERIFIED")
            persisted = json.loads(row.oracle_meta)
            meta = persisted.get("meta", persisted)
            self.assertEqual(meta.get("log_id"), log_id)
            self.assertEqual(meta.get("source"), "HTTP_LOG_ORACLE")
        finally:
            db.close()

    def test_cross_project_http_log_is_rejected_by_web_oracle(self):
        proj = self._proj("weblogproj")
        other = self._proj("weblogother")
        db = SessionLocal()
        try:
            log = HttpLog(
                project=proj, agent_id="primary_agent", source="FORWARD_PROXY",
                method="GET", url="http://victim.test/x", host="victim.test", path="/x",
                status_code=200, request_headers="{}", request_body="",
                response_headers="{}", response_body="<script>alert(1)</script>",
                flag_status="POTENTIAL",
            )
            db.add(log)
            db.commit()
            db.refresh(log)
            log_id = log.id
        finally:
            db.close()
        rec = record_finding(proj, "XSS cross project", "HIGH", "XSS", "WEB", log_id=log_id,
                             evidence_text="reflected <script>alert(1)</script>")
        fid = rec["finding"]["id"]
        self.CREATED_FINDING_IDS.append(fid)
        mismatch = verify_finding(finding_id=fid, project=other)
        self.assertEqual(mismatch["verdict"], "INCONCLUSIVE")
        self.assertIn("LOG_PROJECT_MISMATCH", json.dumps(mismatch))
        db = SessionLocal()
        try:
            row = db.query(Finding).filter(Finding.id == fid).first()
            self.assertEqual(row.oracle_name, "WEB_HTTP_DEFAULT_ORACLE")
            self.assertEqual(row.oracle_verdict, "INCONCLUSIVE")
        finally:
            db.close()

    def test_http_oracle_legacy_async_entrypoints_remain(self):
        from backend.oracles import http_oracle
        self.assertTrue(callable(http_oracle.verify_http_finding))
        self.assertTrue(callable(http_oracle.verify_http_finding_sync))

        async def fake_candidate(finding_id=None, project=None):
            return {"status": "completed", "verdict": "VERIFIED", "oracle_name": "HTTP_ORACLE"}
        with mock.patch("backend.verification_gate.verify_vulnerability_candidate", side_effect=fake_candidate):
            out = http_oracle.verify_http_finding_sync(123, project="default")
        self.assertEqual(out["verdict"], "VERIFIED")


if __name__ == "__main__":
    unittest.main()
