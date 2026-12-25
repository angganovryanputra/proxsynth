"""Tests for per-project custom headers (bug bounty headers), injection, redaction and UI."""

import asyncio
import json
import os
import unittest
import uuid
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

import backend.app as app_module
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
)
from backend.security_utils import decrypt_secret
from backend import custom_headers as ch

ROOT = Path(__file__).resolve().parents[1]
FRONTEND = ROOT / "frontend"
INDEX_HTML = FRONTEND / "index.html"
BOUNTY_JS = FRONTEND / "js" / "bounty_ui.js"

_PREFIX = "hdr-"


def _unique(tag: str = "t") -> str:
    return f"{_PREFIX}{tag}-{uuid.uuid4().hex[:8]}".lower()


def _cleanup_test_artifacts() -> None:
    db = SessionLocal()
    try:
        like = lambda col: col.like(_PREFIX + "%")
        log_ids = [r[0] for r in db.query(HttpLog.id).filter(like(HttpLog.project)).all()]
        if log_ids:
            db.query(Finding).filter(Finding.log_id.in_(log_ids)).delete(synchronize_session=False)
        db.query(Finding).filter(like(Finding.project)).delete(synchronize_session=False)
        db.query(ProjectHeader).filter(like(ProjectHeader.project)).delete(synchronize_session=False)
        db.query(HttpLog).filter(like(HttpLog.project)).delete(synchronize_session=False)
        db.query(EvidenceRecord).filter(like(EvidenceRecord.project)).delete(synchronize_session=False)
        db.query(EngagementAuditLog).filter(like(EngagementAuditLog.project)).delete(synchronize_session=False)
        db.query(EngagementScope).filter(like(EngagementScope.project)).delete(synchronize_session=False)
        db.query(ActiveSession).filter(like(ActiveSession.project)).delete(synchronize_session=False)
        db.query(CapturedPayload).filter(like(CapturedPayload.project)).delete(synchronize_session=False)
        db.query(Project).filter(like(Project.name)).delete(synchronize_session=False)
        db.commit()
    except Exception:
        db.rollback()
    finally:
        db.close()


class CustomHeadersApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app_module.app)

    def tearDown(self):
        _cleanup_test_artifacts()

    def _create_project(self, name):
        r = self.client.post("/api/projects", json={"name": name, "description": "custom headers test", "lab_permissive": True})
        self.assertEqual(r.status_code, 200, r.text)

    def test_crud_api_mask_encrypt_update_delete_isolation_and_audit(self):
        proj = _unique("crud")
        other = _unique("other")
        self._create_project(proj)
        self._create_project(other)

        secret_value = "secret-token-123"
        r = self.client.post(f"/api/projects/{proj}/headers", json={
            "name": "X-Bug-Bounty",
            "value": secret_value,
            "host_patterns": ["*.example.com"],
            "is_secret": True,
            "priority": 80,
        })
        self.assertEqual(r.status_code, 200, r.text)
        created = r.json()
        self.assertEqual(created["status"], "success")
        header = created["header"]
        self.assertEqual(header["name"], "X-Bug-Bounty")
        self.assertEqual(header["value_preview"], "***")
        self.assertEqual(header["host_patterns"], ["*.example.com"])
        self.assertTrue(header["is_secret"])
        self.assertTrue(header["enabled"])
        self.assertEqual(header["priority"], 80)
        self.assertTrue(header["has_value"])
        self.assertNotIn("value", header)
        self.assertNotIn(secret_value, json.dumps(created))
        secret_id = header["id"]

        r = self.client.post(f"/api/projects/{proj}/headers", json={
            "name": "X-Team",
            "value": "red-team",
            "host_patterns": "api.example.com, *.example.com",
            "is_secret": False,
            "priority": 40,
        })
        self.assertEqual(r.status_code, 200, r.text)
        team = r.json()["header"]
        self.assertEqual(team["value_preview"], "red-team")
        self.assertEqual(team["host_patterns"], ["api.example.com", "*.example.com"])
        self.assertFalse(team["is_secret"])

        # Raw DB column is encrypted with ENC: prefix and decrypts to original.
        db = SessionLocal()
        try:
            row = db.query(ProjectHeader).filter(ProjectHeader.id == secret_id).first()
            self.assertIsNotNone(row)
            self.assertTrue(row.value_enc.startswith("ENC:"))
            self.assertNotIn(secret_value, row.value_enc)
            self.assertEqual(decrypt_secret(row.value_enc), secret_value)
        finally:
            db.close()

        # GET masks secrets, shows non-secrets, ordered priority DESC.
        r = self.client.get(f"/api/projects/{proj}/headers")
        self.assertEqual(r.status_code, 200, r.text)
        data = r.json()
        self.assertEqual(data["status"], "success")
        self.assertEqual(data["project"], proj)
        self.assertEqual([h["name"] for h in data["headers"]], ["X-Bug-Bounty", "X-Team"])
        self.assertEqual(data["headers"][0]["value_preview"], "***")
        self.assertEqual(data["headers"][1]["value_preview"], "red-team")
        self.assertNotIn(secret_value, r.text)

        # Case-insensitive upsert updates the existing row instead of duplicating.
        new_secret = "secret-token-456"
        r = self.client.post(f"/api/projects/{proj}/headers", json={
            "name": "x-bug-bounty",
            "value": new_secret,
            "host_patterns": ["*.example.com"],
            "is_secret": True,
            "priority": 80,
        })
        self.assertEqual(r.status_code, 200, r.text)
        db = SessionLocal()
        try:
            rows = db.query(ProjectHeader).filter(ProjectHeader.project == proj).all()
            self.assertEqual(len(rows), 2)
            secret_row = next(x for x in rows if x.id == secret_id)
            self.assertEqual(decrypt_secret(secret_row.value_enc), new_secret)
        finally:
            db.close()

        # Update value/disable/priority on non-secret row.
        r = self.client.put(f"/api/projects/{proj}/headers/{team['id']}", json={
            "value": "red-team-2",
            "enabled": False,
            "priority": 90,
        })
        self.assertEqual(r.status_code, 200, r.text)
        updated = r.json()["header"]
        self.assertEqual(updated["value_preview"], "red-team-2")
        self.assertFalse(updated["enabled"])
        self.assertEqual(updated["priority"], 90)

        r = self.client.get(f"/api/projects/{proj}/headers")
        self.assertEqual([h["name"] for h in r.json()["headers"]], ["X-Team", "X-Bug-Bounty"])

        # Invalid name/value rejected with 400.
        for bad in (
            {"name": "Bad Header", "value": "ok"},
            {"name": "X-Bad\r\nInjected", "value": "ok"},
            {"name": "X-Empty", "value": ""},
            {"name": "X-CRLF", "value": "line1\r\nInjected: 1"},
        ):
            r = self.client.post(f"/api/projects/{proj}/headers", json=bad)
            self.assertEqual(r.status_code, 400, f"expected 400 for {bad!r}: {r.status_code} {r.text}")
        r = self.client.put(f"/api/projects/{proj}/headers/{secret_id}", json={"value": "bad\r\nvalue"})
        self.assertEqual(r.status_code, 400)

        # Project isolation: other project sees none and cannot update/delete.
        r = self.client.get(f"/api/projects/{other}/headers")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["headers"], [])
        r = self.client.put(f"/api/projects/{other}/headers/{secret_id}", json={"value": "hijack"})
        self.assertEqual(r.status_code, 404)
        r = self.client.delete(f"/api/projects/{other}/headers/{secret_id}")
        self.assertEqual(r.status_code, 404)

        # Delete works and second delete returns 404.
        r = self.client.delete(f"/api/projects/{proj}/headers/{team['id']}")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["status"], "deleted")
        self.assertEqual(r.json()["id"], team["id"])
        r = self.client.delete(f"/api/projects/{proj}/headers/{team['id']}")
        self.assertEqual(r.status_code, 404)
        remaining = self.client.get(f"/api/projects/{proj}/headers").json()["headers"]
        self.assertEqual([h["id"] for h in remaining], [secret_id])

        # Audit log records header names/patterns only, never secret/plain values.
        db = SessionLocal()
        try:
            audit_rows = db.query(EngagementAuditLog).filter(EngagementAuditLog.project == proj).all()
            actions = {r.action for r in audit_rows}
            self.assertIn("CUSTOM_HEADER_UPDATED", actions)
            self.assertIn("CUSTOM_HEADER_DELETED", actions)
            joined = "\n".join(r.details_json or "" for r in audit_rows)
            for forbidden in (secret_value, new_secret, "red-team", "red-team-2", "hijack"):
                self.assertNotIn(forbidden, joined)
            self.assertIn("X-Bug-Bounty", joined)
            self.assertIn("*.example.com", joined)
        finally:
            db.close()

    def test_upsert_and_put_preserve_omitted_fields_on_value_update(self):
        proj = _unique("preserve")
        self._create_project(proj)
        r = self.client.post(f"/api/projects/{proj}/headers", json={
            "name": "X-Preserve",
            "value": "v1",
            "host_patterns": ["*.example.com"],
            "is_secret": True,
            "enabled": True,
            "priority": 77,
        })
        self.assertEqual(r.status_code, 200, r.text)
        hid = r.json()["header"]["id"]

        # POST upsert with only name+value must preserve patterns/flags/priority.
        r = self.client.post(f"/api/projects/{proj}/headers", json={"name": "X-Preserve", "value": "v2"})
        self.assertEqual(r.status_code, 200, r.text)
        h = r.json()["header"]
        self.assertEqual(h["host_patterns"], ["*.example.com"])
        self.assertTrue(h["is_secret"])
        self.assertTrue(h["enabled"])
        self.assertEqual(h["priority"], 77)
        self.assertEqual(h["value_preview"], "***")

        # PUT with only value must preserve the rest.
        r = self.client.put(f"/api/projects/{proj}/headers/{hid}", json={"value": "v3"})
        self.assertEqual(r.status_code, 200, r.text)
        h = r.json()["header"]
        self.assertEqual(h["host_patterns"], ["*.example.com"])
        self.assertTrue(h["is_secret"])
        self.assertEqual(h["priority"], 77)

        # Explicit [] / false updates work; subsequent enabled toggle preserves them.
        r = self.client.put(f"/api/projects/{proj}/headers/{hid}", json={"host_patterns": [], "is_secret": False})
        self.assertEqual(r.status_code, 200, r.text)
        h = r.json()["header"]
        self.assertEqual(h["host_patterns"], [])
        self.assertFalse(h["is_secret"])
        self.assertEqual(h["priority"], 77)
        self.assertEqual(h["value_preview"], "v3")
        r = self.client.put(f"/api/projects/{proj}/headers/{hid}", json={"enabled": False})
        self.assertEqual(r.status_code, 200, r.text)
        h = r.json()["header"]
        self.assertFalse(h["enabled"])
        self.assertEqual(h["host_patterns"], [])
        self.assertFalse(h["is_secret"])
        self.assertEqual(h["priority"], 77)
        self.assertEqual(h["value_preview"], "v3")

    def test_migration_index_exists(self):
        import sqlite3
        from backend import database as dbmod
        con = sqlite3.connect(dbmod.DB_PATH)
        try:
            indexes = [r[1] for r in con.execute("PRAGMA index_list(project_headers)").fetchall()]
        finally:
            con.close()
        self.assertIn("ix_project_headers_project", indexes)


class CustomHeadersMatchingTests(unittest.TestCase):
    def tearDown(self):
        _cleanup_test_artifacts()

    def test_redaction_masks_disabled_secret_and_matching_skips_decrypt_failure(self):
        proj = _unique("redact")
        ch.upsert_project_header(proj, "X-Disabled-Secret", "disabled-secret-1", is_secret=True, enabled=False)
        ch.upsert_project_header(proj, "X-Good", "good-val", match_patterns=["*.example.com"])
        ch.upsert_project_header(proj, "X-Bad", "bad-val", match_patterns=["*.example.com"])
        db = SessionLocal()
        try:
            row = db.query(ProjectHeader).filter(ProjectHeader.project == proj, ProjectHeader.name == "X-Bad").first()
            row.value_enc = "ENC:not-a-valid-token"
            db.commit()
        finally:
            db.close()
        red = ch.redact_headers(proj, {"x-disabled-secret": "disabled-secret-1", "X-Good": "good-val"})
        self.assertEqual(red["x-disabled-secret"], "***")
        self.assertEqual(red["X-Good"], "good-val")
        matched = ch.match_headers_for_url(proj, "https://api.example.com/")
        self.assertIn("X-Good", matched)
        self.assertNotIn("X-Bad", matched)
        merged = ch.apply_custom_headers({}, proj, "https://api.example.com/")
        self.assertNotIn("X-Bad", merged)
        self.assertEqual(ch.redact_secret_values(proj, "leak disabled-secret-1 end"), "leak *** end")

    def test_normalizers_validate_and_patterns(self):
        self.assertEqual(ch.normalize_header_name(" X-Bug-Bounty "), "X-Bug-Bounty")
        for bad_name in ("", "Bad Header", "X-Bad\r\n", "X:Bad", "X-Bad\n"):
            with self.assertRaises(ValueError):
                ch.normalize_header_name(bad_name)
        self.assertEqual(ch.normalize_header_value("  hello world  "), "hello world")
        for bad_value in ("", "line\r\nbreak", "line\nbreak", "a" * 8193):
            with self.assertRaises(ValueError):
                ch.normalize_header_value(bad_value)
        self.assertEqual(ch.normalize_patterns("API.Example.com, *.example.com\napi.example.com"), ["api.example.com", "*.example.com"])
        self.assertEqual(ch.normalize_patterns([" Example.com ", "", ".Example.org"]), ["example.com", ".example.org"])
        self.assertEqual(ch.normalize_patterns(None), [])

    def test_matching_rules_priority_disabled_and_apply_override(self):
        proj = _unique("match")
        ch.upsert_project_header(proj, "X-All", "all-val", match_patterns=[], priority=10)
        ch.upsert_project_header(proj, "X-Wild", "wild-val", match_patterns=["*.example.com"], priority=60)
        ch.upsert_project_header(proj, "X-Root", "root-val", match_patterns=["example.com"], priority=50)
        ch.upsert_project_header(proj, "X-Dot", "dot-val", match_patterns=[".example.org"], priority=40)
        ch.upsert_project_header(proj, "X-Exact", "exact-val", match_patterns=["api.example.com"], priority=70)
        ch.upsert_project_header(proj, "X-Disabled", "disabled-val", match_patterns=[], priority=100, enabled=False)
        ch.upsert_project_header(proj, "X-Any", "any-val", match_patterns=["*"], priority=5)

        matched = ch.match_headers_for_url(proj, "https://api.example.com/v1/items")
        self.assertEqual(list(matched.keys()), ["X-Exact", "X-Wild", "X-All", "X-Any"])
        self.assertEqual(matched["X-Wild"], "wild-val")
        self.assertNotIn("X-Root", matched)
        self.assertNotIn("X-Dot", matched)
        self.assertNotIn("X-Disabled", matched)

        # "*.example.com" matches subdomains only, not the apex.
        matched_root = ch.match_headers_for_url(proj, "https://example.com/")
        self.assertEqual(list(matched_root.keys()), ["X-Root", "X-All", "X-Any"])
        matched_sub = ch.match_headers_for_url(proj, "api.example.com")
        self.assertEqual(list(matched_sub.keys()), ["X-Exact", "X-Wild", "X-All", "X-Any"])

        # ".example.org" matches base and subdomains.
        self.assertEqual(list(ch.match_headers_for_url(proj, "https://example.org/").keys()), ["X-Dot", "X-All", "X-Any"])
        self.assertEqual(list(ch.match_headers_for_url(proj, "https://api.example.org/").keys()), ["X-Dot", "X-All", "X-Any"])

        # Caller headers win case-insensitively; missing custom headers are added.
        merged = ch.apply_custom_headers(
            {"x-exact": "caller-exact", "Authorization": "Bearer caller"},
            proj,
            "https://api.example.com/x",
        )
        self.assertEqual(merged["x-exact"], "caller-exact")
        self.assertNotIn("X-Exact", merged)
        self.assertEqual(merged["Authorization"], "Bearer caller")
        self.assertEqual(merged["X-Wild"], "wild-val")
        self.assertEqual(merged["X-All"], "all-val")

        ch.upsert_project_header(proj, "Authorization", "Bearer custom", priority=1)
        merged2 = ch.apply_custom_headers({"authorization": "Bearer caller"}, proj, "https://api.example.com/x")
        self.assertEqual(merged2["authorization"], "Bearer caller")
        self.assertNotIn("Authorization", merged2)
        merged3 = ch.apply_custom_headers({}, proj, "https://api.example.com/x")
        self.assertEqual(merged3["Authorization"], "Bearer custom")

        # Upsert with value=None keeps existing encrypted value.
        ch.upsert_project_header(proj, "X-Wild", None, match_patterns=["*.example.com"], priority=60)
        self.assertEqual(ch.match_headers_for_url(proj, "https://api.example.com/")["X-Wild"], "wild-val")

        # list_project_headers sorts by priority desc, name asc and masks secrets.
        listed = ch.list_project_headers(proj)
        priorities = [h["priority"] for h in listed]
        self.assertEqual(priorities, sorted(priorities, reverse=True))
        ch.upsert_project_header(proj, "X-Secret", "top-secret", is_secret=True, priority=1)
        listed2 = ch.list_project_headers(proj)
        secret = next(h for h in listed2 if h["name"] == "X-Secret")
        self.assertEqual(secret["value_preview"], "***")
        self.assertNotIn("top-secret", json.dumps(listed2))

        # Redaction masks secret headers only.
        red = ch.redact_headers(proj, {"x-secret": "top-secret", "X-Wild": "wild-val"})
        self.assertEqual(red["x-secret"], "***")
        self.assertEqual(red["X-Wild"], "wild-val")


class CustomHeadersInjectionTests(unittest.TestCase):
    def tearDown(self):
        _cleanup_test_artifacts()

    def test_scoped_request_injects_custom_and_caller_wins(self):
        from backend import scoped_http

        proj = _unique("scoped")
        ch.upsert_project_header(proj, "X-Bounty", "bounty-val", match_patterns=["*.example.com"], priority=50)
        ch.upsert_project_header(proj, "X-Caller", "custom-val", match_patterns=["*.example.com"], priority=40)

        class FakeResp:
            status_code = 200
            text = "ok"
            headers = {}

        class FakeClient:
            def __init__(self):
                self.calls = []

            async def request(self, **kwargs):
                self.calls.append(kwargs)
                return FakeResp()

        fake = FakeClient()
        with patch("backend.scoped_http.assert_probe_allowed", new=AsyncMock(return_value=None)):
            resp = asyncio.run(scoped_http.scoped_request(
                proj, "GET", "https://api.example.com/x",
                headers={"x-caller": "mine", "X-Per-Request": "yes"},
                client=fake,
                require_observed=False,
            ))
        self.assertEqual(resp.status_code, 200)
        sent = fake.calls[0]["headers"]
        self.assertEqual(sent["X-Bounty"], "bounty-val")
        self.assertEqual(sent["x-caller"], "mine")
        self.assertEqual(sent["X-Per-Request"], "yes")
        self.assertNotIn("X-Caller", sent)

    def test_workflow_injects_custom_headers_per_step(self):
        from backend import workflow_engine

        proj = _unique("workflow")
        ch.upsert_project_header(proj, "X-Workflow", "wf-secret", is_secret=True, match_patterns=["*.example.com"])
        ch.upsert_project_header(proj, "X-Override", "custom-override", match_patterns=["*.example.com"])

        captured = []

        class FakeResp:
            status_code = 200
            headers = {"content-type": "application/json"}
            text = '{"ok": true}'

        class FakeClient:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

            async def request(self, **kwargs):
                captured.append(dict(kwargs.get("headers") or {}))
                return FakeResp()

        steps = [
            {"name": "step1", "url": "https://api.example.com/a", "method": "GET", "headers": {"X-Override": "step-override"}},
            {"name": "step2", "url": "https://api.example.com/b", "method": "POST", "headers": {}},
        ]
        with patch.object(workflow_engine.httpx, "AsyncClient", side_effect=lambda *a, **k: FakeClient()), \
                patch.object(workflow_engine, "async_check_scope", new=AsyncMock(return_value=(True, ""))), \
                patch("backend.forward_proxy._dispatch_log", new=AsyncMock(return_value=None)):
            result = asyncio.run(workflow_engine.run_workflow_sequence(steps, project=proj))
        self.assertEqual(result["status"], "COMPLETED")
        self.assertEqual(len(captured), 2)
        for headers in captured:
            self.assertEqual(headers["X-Workflow"], "wf-secret")
        self.assertEqual(captured[0]["X-Override"], "step-override")
        self.assertEqual(captured[1]["X-Override"], "custom-override")

    def test_traffic_router_injects_custom_session_auth_wins_and_log_redacted(self):
        from backend import cognitive_hexagon

        proj = _unique("traffic")
        ch.upsert_project_header(proj, "Authorization", "Bearer custom-token", match_patterns=[], is_secret=True, priority=1)
        ch.upsert_project_header(proj, "X-Bounty", "bounty-val", match_patterns=[], is_secret=True, priority=50)

        captured = []

        class FakeResp:
            status_code = 200
            text = "ok"
            headers = {"content-type": "text/plain"}

        class FakeClient:
            def __init__(self, *args, **kwargs):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

            async def request(self, **kwargs):
                captured.append(dict(kwargs.get("headers") or {}))
                return FakeResp()

        with patch.object(cognitive_hexagon.httpx, "AsyncClient", side_effect=lambda *a, **k: FakeClient()), \
                patch.object(cognitive_hexagon, "async_check_scope", new=AsyncMock(return_value=(True, ""))), \
                patch("backend.route_reality_filter.is_endpoint_observed_in_graph", return_value=(False, "not observed")):
            res = asyncio.run(cognitive_hexagon.traffic_intent_router(
                url="https://api.example.com/test",
                action="send",
                method="GET",
                headers={"X-Caller": "1"},
                project=proj,
                allow_unobserved=True,
            ))
        self.assertEqual(res["status"], "success")
        self.assertEqual(captured[0]["Authorization"], "Bearer custom-token")
        self.assertEqual(captured[0]["X-Bounty"], "bounty-val")
        self.assertEqual(captured[0]["X-Caller"], "1")

        db = SessionLocal()
        try:
            log = db.query(HttpLog).filter(HttpLog.project == proj).order_by(HttpLog.id.desc()).first()
            self.assertIsNotNone(log)
            logged = json.loads(log.request_headers)
            self.assertEqual(logged["Authorization"], "***")
            self.assertEqual(logged["X-Bounty"], "***")
            self.assertEqual(logged["X-Caller"], "1")
            self.assertNotIn("custom-token", log.request_headers)
            self.assertNotIn("bounty-val", log.request_headers)

            # Active session auth wins over custom Authorization header.
            sess = ActiveSession(project=proj, domain="api.example.com", identity_role="primary", is_active=True)
            sess.set_encrypted_state({"bearer_token": "session-token"})
            db.add(sess)
            db.commit()
        finally:
            db.close()

        with patch.object(cognitive_hexagon.httpx, "AsyncClient", side_effect=lambda *a, **k: FakeClient()), \
                patch.object(cognitive_hexagon, "async_check_scope", new=AsyncMock(return_value=(True, ""))), \
                patch("backend.route_reality_filter.is_endpoint_observed_in_graph", return_value=(False, "not observed")):
            res2 = asyncio.run(cognitive_hexagon.traffic_intent_router(
                url="https://api.example.com/test2",
                action="send",
                method="GET",
                headers={},
                project=proj,
                allow_unobserved=True,
            ))
        self.assertEqual(res2["status"], "success")
        self.assertEqual(captured[1]["Authorization"], "Bearer session-token")
        self.assertEqual(captured[1]["X-Bounty"], "bounty-val")

    def test_repeater_injects_custom_and_redacts_log(self):
        client = TestClient(app_module.app)
        proj = _unique("repeater")
        r = client.post("/api/projects", json={"name": proj, "description": "repeater test", "lab_permissive": True})
        self.assertEqual(r.status_code, 200, r.text)

        secret_val = "super-secret-repeater"
        ch.upsert_project_header(proj, "X-Secret-Repeater", secret_val, is_secret=True, priority=60)
        ch.upsert_project_header(proj, "X-Plain", "plain-val", priority=50)
        ch.upsert_project_header(proj, "X-Override", "custom-override", priority=40)

        captured = []

        class FakeResp:
            status_code = 201
            headers = {"content-type": "text/plain"}
            text = "created"
            content = b"created"

        class FakeClient:
            async def request(self, **kwargs):
                captured.append(kwargs)
                return FakeResp()

        with patch.object(app_module, "_get_repeater_client", new=AsyncMock(return_value=FakeClient())):
            r = client.post("/api/repeater/send", json={
                "project": proj,
                "method": "POST",
                "url": "https://api.example.com/items",
                "headers": {"x-override": "caller-plain"},
                "body": "hello",
            })
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(len(captured), 1)
        sent = captured[0]["headers"]
        self.assertEqual(sent["X-Secret-Repeater"], secret_val)
        self.assertEqual(sent["X-Plain"], "plain-val")
        self.assertEqual(sent["x-override"], "caller-plain")
        self.assertNotIn("X-Override", sent)

        body_text = r.text
        self.assertNotIn(secret_val, body_text)
        data = r.json()
        self.assertEqual(data["request_headers"]["X-Secret-Repeater"], "***")
        self.assertEqual(data["request_headers"]["X-Plain"], "plain-val")

        db = SessionLocal()
        try:
            db.expire_all()
            log = db.query(HttpLog).filter(HttpLog.project == proj).order_by(HttpLog.id.desc()).first()
            self.assertIsNotNone(log)
            self.assertNotIn(secret_val, log.request_headers)
            stored = json.loads(log.request_headers)
            self.assertEqual(stored["X-Secret-Repeater"], "***")
            self.assertEqual(stored["X-Plain"], "plain-val")
            self.assertEqual(stored["x-override"], "caller-plain")
        finally:
            db.close()

        # Replaying a redacted log header ("***") rehydrates the secret from ProjectHeader.
        captured.clear()
        with patch.object(app_module, "_get_repeater_client", new=AsyncMock(return_value=FakeClient())):
            r2 = client.post("/api/repeater/send", json={
                "project": proj,
                "method": "GET",
                "url": "https://api.example.com/items",
                "headers": {"X-Secret-Repeater": "***", "X-Unknown": "***"},
            })
        self.assertEqual(r2.status_code, 200, r2.text)
        sent2 = captured[0]["headers"]
        self.assertEqual(sent2["X-Secret-Repeater"], secret_val)
        self.assertEqual(sent2["X-Plain"], "plain-val")
        self.assertNotIn("X-Unknown", sent2)
        self.assertNotIn("***", [str(v) for v in sent2.values()])


class CustomHeadersRedactionTests(unittest.TestCase):
    def tearDown(self):
        _cleanup_test_artifacts()

    def test_forward_proxy_dispatch_log_redacts_secret_header(self):
        from backend import forward_proxy

        proj = _unique("fwd")
        secret_val = "fwd-secret-123"
        ch.upsert_project_header(proj, "X-Fwd-Secret", secret_val, is_secret=True)
        ch.upsert_project_header(proj, "X-Fwd-Plain", "visible-plain")

        payload = {
            "project": proj,
            "agent_id": "primary_agent",
            "source": "FORWARD_PROXY",
            "method": "GET",
            "url": "https://api.example.com/x",
            "host": "api.example.com",
            "path": "/x",
            "status_code": 200,
            "duration_ms": 5,
            "request_headers": {
                "X-Fwd-Secret": secret_val,
                "X-Fwd-Plain": "visible-plain",
                "User-Agent": "Mozilla/5.0",
            },
            "request_body": "",
            "response_headers": {"content-type": "text/plain"},
            "response_body": "ok",
            "reasoning": "test",
        }
        with patch.dict(os.environ, {"PROXSYNTH_BACKEND_URL": "http://127.0.0.1:1"}):
            asyncio.run(forward_proxy._dispatch_log(payload))
        db = SessionLocal()
        try:
            log = db.query(HttpLog).filter(HttpLog.project == proj).order_by(HttpLog.id.desc()).first()
            self.assertIsNotNone(log)
            self.assertNotIn(secret_val, log.request_headers)
            stored = json.loads(log.request_headers)
            self.assertEqual(stored["X-Fwd-Secret"], "***")
            self.assertEqual(stored["X-Fwd-Plain"], "visible-plain")
        finally:
            db.close()

    def test_record_and_broadcast_log_redacts_and_report_excludes_secret(self):
        proj = _unique("log")
        secret_val = "log-secret-789"
        ch.upsert_project_header(proj, "X-Log-Secret", secret_val, is_secret=True)
        ch.upsert_project_header(proj, "X-Log-Plain", "visible-log-plain")

        db = SessionLocal()
        try:
            db.add(Project(name=proj, description="redaction test", lab_permissive=True))
            db.commit()
            log_payload = {
                "project": proj,
                "agent_id": "primary_agent",
                "source": "HTTP_CLIENT",
                "method": "GET",
                "url": "https://api.example.com/log",
                "host": "api.example.com",
                "path": "/log",
                "status_code": 200,
                "duration_ms": 3,
                "request_headers": {
                    "X-Log-Secret": secret_val,
                    "X-Log-Plain": "visible-log-plain",
                },
                "request_body": "",
                "response_headers": {"content-type": "text/plain"},
                "response_body": f"ok echo {secret_val}",
            }
            entry = asyncio.run(app_module.record_and_broadcast_log(log_payload, db))
            self.assertNotIn(secret_val, entry.request_headers)
            stored = json.loads(entry.request_headers)
            self.assertEqual(stored["X-Log-Secret"], "***")
            self.assertEqual(stored["X-Log-Plain"], "visible-log-plain")
            as_dict = entry.to_dict(include_body=True)
            self.assertEqual(as_dict["request_headers"]["X-Log-Secret"], "***")
            self.assertNotIn(secret_val, json.dumps(as_dict))

            db.expire_all()
            fresh = db.query(HttpLog).filter(HttpLog.id == entry.id).first()
            self.assertNotIn(secret_val, fresh.request_headers)
            self.assertNotIn(secret_val, fresh.response_body)
            self.assertIn("***", fresh.response_body)

            from backend.report_generator import generate_markdown_report
            md = generate_markdown_report(proj, db)
            self.assertNotIn(secret_val, md)
        finally:
            db.close()

    def test_browser_helper_returns_extra_headers(self):
        from backend import browser_handler

        proj = _unique("browser")
        ch.upsert_project_header(proj, "X-Browser", "browser-val", match_patterns=["*.example.com"])
        headers = browser_handler.browser_extra_headers(proj, "https://api.example.com/app")
        self.assertEqual(headers, {"X-Browser": "browser-val"})
        self.assertEqual(browser_handler.browser_extra_headers(proj, "https://other.test/app"), {})


class CustomHeadersRedirectReplayTests(unittest.TestCase):
    def tearDown(self):
        _cleanup_test_artifacts()

    def test_sentinel_rehydration_and_drop(self):
        proj = _unique("sentinel")
        ch.upsert_project_header(proj, "X-Secret", "real-secret-value", is_secret=True, match_patterns=["*.example.com"])
        ch.upsert_project_header(proj, "X-Other", "other-secret-value", is_secret=True, match_patterns=["*.other.com"])
        merged = ch.apply_custom_headers(
            {"x-secret": "***", "Authorization": "***", "X-Plain": "***", "Accept": "*/*"},
            proj,
            "https://api.example.com/x",
        )
        self.assertEqual(merged["x-secret"], "real-secret-value")
        self.assertEqual(merged["Accept"], "*/*")
        self.assertNotIn("Authorization", merged)
        self.assertNotIn("X-Plain", merged)
        self.assertNotIn("X-Other", merged)
        self.assertNotIn("***", [str(v) for v in merged.values()])

        # Host-restricted secret is NOT rehydrated for a non-matching host.
        other = ch.apply_custom_headers({"X-Secret": "***", "X-Other": "***"}, proj, "https://api.other.com/x")
        self.assertNotIn("X-Secret", other)
        self.assertEqual(other["X-Other"], "other-secret-value")

    def test_safe_redirects_same_origin_cross_origin_methods_and_scope(self):
        proj = _unique("redirect")
        ch.upsert_project_header(proj, "X-Scope-Secret", "scope-secret-value", is_secret=True, match_patterns=["*.example.com"])
        ch.upsert_project_header(proj, "X-Other-Secret", "other-secret-value", is_secret=True, match_patterns=["*.other.com"])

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

        checks = []

        async def checker(project, target_url, db):
            checks.append((project, target_url))
            return True, ""

        client = ScriptedClient([
            FakeResp(302, {"location": "/same"}),
            FakeResp(302, {"location": "https://api.other.com/next"}),
            FakeResp(200),
        ])
        resp = asyncio.run(ch.request_with_safe_redirects(
            client, "POST", "https://api.example.com/start",
            headers={"Authorization": "Bearer caller", "Cookie": "sid=1", "X-Scope-Secret": "***", "X-Caller": "1"},
            content=b"body",
            project=proj,
            scope_checker=checker,
        ))
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(len(client.calls), 3)
        first, second, third = client.calls
        self.assertEqual(first["method"], "POST")
        self.assertEqual(first["content"], b"body")
        self.assertEqual(first["headers"]["X-Scope-Secret"], "scope-secret-value")
        self.assertEqual(first["headers"]["Authorization"], "Bearer caller")
        # 302 turns POST into GET on same-origin redirect; caller auth/custom preserved.
        self.assertEqual(second["method"], "GET")
        self.assertIsNone(second.get("content"))
        self.assertEqual(second["headers"]["Authorization"], "Bearer caller")
        self.assertEqual(second["headers"]["X-Scope-Secret"], "scope-secret-value")
        # Cross-origin redirect drops sensitive/old-host headers and applies new-host matched headers.
        self.assertEqual(third["method"], "GET")
        self.assertNotIn("Authorization", third["headers"])
        self.assertNotIn("Cookie", third["headers"])
        self.assertNotIn("X-Scope-Secret", third["headers"])
        self.assertEqual(third["headers"]["X-Other-Secret"], "other-secret-value")
        self.assertEqual(third["headers"]["X-Caller"], "1")
        for call in client.calls:
            self.assertFalse(call.get("follow_redirects", False))
            self.assertNotIn("***", [str(v) for v in call["headers"].values()])
        self.assertEqual(checks, [(proj, "https://api.example.com/same"), (proj, "https://api.other.com/next")])

        # 307 preserves method + body.
        client307 = ScriptedClient([FakeResp(307, {"location": "/retry"}), FakeResp(200)])
        asyncio.run(ch.request_with_safe_redirects(
            client307, "POST", "https://api.example.com/start",
            headers={"Authorization": "Bearer caller"}, content=b"body",
            project=proj, scope_checker=checker,
        ))
        self.assertEqual(client307.calls[1]["method"], "POST")
        self.assertEqual(client307.calls[1]["content"], b"body")

        # Third-party redirect receives no sensitive or project custom headers.
        client3 = ScriptedClient([FakeResp(302, {"location": "https://third.party/x"}), FakeResp(200)])
        asyncio.run(ch.request_with_safe_redirects(
            client3, "GET", "https://api.example.com/start",
            headers={"Authorization": "Bearer caller", "X-Scope-Secret": "***", "X-Caller": "1"},
            project=proj, scope_checker=checker,
        ))
        third_hdrs = client3.calls[1]["headers"]
        for forbidden in ("Authorization", "X-Scope-Secret", "X-Other-Secret"):
            self.assertNotIn(forbidden, third_hdrs)

        # Out-of-scope redirect is blocked before any second request.
        async def block_checker(project, target_url, db):
            return False, "denied redirect domain"

        blocked_client = ScriptedClient([FakeResp(302, {"location": "https://evil.example/x"})])
        with self.assertRaises(ch.ScopeBlockedRedirectError):
            asyncio.run(ch.request_with_safe_redirects(
                blocked_client, "GET", "https://api.example.com/start",
                project=proj, scope_checker=block_checker,
            ))
        self.assertEqual(len(blocked_client.calls), 1)

    def test_bola_replay_and_autonomous_probe_rehydrate_and_never_send_sentinel(self):
        from backend import autonomous_engine, bola_matrix

        proj = _unique("replay")
        ch.upsert_project_header(proj, "Authorization", "Bearer real-secret-token", is_secret=True, match_patterns=["*.example.com"])
        ch.upsert_project_header(proj, "X-Bounty", "bounty-real-value", is_secret=True, match_patterns=["*.example.com"])

        def make_cm(captured):
            class FakeResp:
                status_code = 200
                text = "ok"
                headers = {}

            class FakeClientCM:
                async def __aenter__(self):
                    return self

                async def __aexit__(self, *args):
                    return False

                async def request(self, *args, **kwargs):
                    captured.append(dict(kwargs))
                    return FakeResp()

            return FakeClientCM

        captured = []
        with patch.object(bola_matrix.httpx, "AsyncClient", side_effect=lambda *a, **k: make_cm(captured)()):
            asyncio.run(bola_matrix._replay_once(
                "GET",
                "https://api.example.com/orders/1",
                {"Authorization": "***", "X-Bounty": "***", "X-Caller": "1"},
                "",
                project=proj,
            ))
        hdrs = captured[0]["headers"]
        # Identity replay (_replay_once) must drop sentinels and never inject project custom auth.
        self.assertNotIn("Authorization", hdrs)
        self.assertNotIn("X-Bounty", hdrs)
        self.assertEqual(hdrs["X-Caller"], "1")
        self.assertNotIn("***", [str(v) for v in hdrs.values()])

        captured2 = []
        with patch.object(autonomous_engine, "assert_probe_allowed", new=AsyncMock(return_value=None)), \
                patch.object(autonomous_engine.httpx, "AsyncClient", side_effect=lambda *a, **k: make_cm(captured2)()):
            asyncio.run(autonomous_engine._probe_cors(
                "https://api.example.com/page",
                "GET",
                {"Authorization": "***", "X-Bounty": "***", "X-Caller": "1"},
                project=proj,
            ))
        probe_hdrs = captured2[0]["headers"]
        self.assertEqual(probe_hdrs["Authorization"], "Bearer real-secret-token")
        self.assertEqual(probe_hdrs["X-Bounty"], "bounty-real-value")
        self.assertEqual(probe_hdrs["X-Caller"], "1")
        self.assertEqual(probe_hdrs["Origin"], "https://evil.example")
        self.assertNotIn("***", [str(v) for v in probe_hdrs.values()])

    def test_rehydrate_only_and_sanitize_modes(self):
        proj = _unique("modes")
        ch.upsert_project_header(proj, "Authorization", "Bearer mode-secret", is_secret=True, match_patterns=["*.example.com"])
        ch.upsert_project_header(proj, "X-Missing", "should-not-add", match_patterns=["*.example.com"])

        reh = ch.rehydrate_headers(
            {"Authorization": "***", "X-Other": "***", "X-Keep": "1"},
            proj,
            "https://api.example.com/x",
        )
        self.assertEqual(reh["Authorization"], "Bearer mode-secret")
        self.assertEqual(reh["X-Keep"], "1")
        self.assertNotIn("X-Other", reh)
        self.assertNotIn("X-Missing", reh)
        self.assertNotIn("***", [str(v) for v in reh.values()])

        sanitized = ch.sanitize_headers(
            {"Authorization": "***", "X-Keep": "1"},
            proj,
            "https://api.example.com/x",
            rehydrate=False,
        )
        self.assertNotIn("Authorization", sanitized)
        self.assertEqual(sanitized["X-Keep"], "1")
        self.assertNotIn("X-Missing", sanitized)

        applied = ch.apply_custom_headers({"X-Keep": "1"}, proj, "https://api.example.com/x")
        self.assertEqual(applied["Authorization"], "Bearer mode-secret")
        self.assertEqual(applied["X-Missing"], "should-not-add")
        self.assertEqual(applied["X-Keep"], "1")

    def test_bola_identity_replays_and_primary_phase2_header_handling(self):
        from backend import bola_matrix

        proj = _unique("bolaid")
        ch.upsert_project_header(proj, "Authorization", "Bearer bola-owner", is_secret=True, match_patterns=["*.example.com"])
        ch.upsert_project_header(proj, "Cookie", "bola=owner", is_secret=True, match_patterns=["*.example.com"])
        ch.upsert_project_header(proj, "X-Owner-Secret", "owner-secret-value", is_secret=True, match_patterns=["*.example.com"])
        ch.upsert_project_header(proj, "X-App", "app-val", match_patterns=["*.example.com"])

        orig_body = json.dumps({
            "id": 5567, "owner": "alice", "email": "alice@example.com",
            "payload": "x" * 120,
        })
        db = SessionLocal()
        try:
            log = HttpLog(
                project=proj,
                method="GET",
                url="https://api.example.com/orders/5567",
                host="api.example.com",
                path="/orders/5567",
                status_code=200,
                request_headers=json.dumps({
                    "Authorization": "***",
                    "Cookie": "***",
                    "X-Owner-Secret": "***",
                    "X-Caller": "1",
                }),
                request_body="",
                response_headers="{}",
                response_body=orig_body,
                flag_status="CLEAN",
            )
            db.add(log)
            db.commit()
            db.refresh(log)
            log_id = log.id
        finally:
            db.close()

        calls = []

        class FakeResp:
            status_code = 200
            text = orig_body
            headers = {}

        class FakeClientCM:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

            async def request(self, *args, **kwargs):
                calls.append(dict(kwargs))
                return FakeResp()

        with patch.object(bola_matrix.httpx, "AsyncClient", side_effect=lambda *a, **k: FakeClientCM()):
            asyncio.run(bola_matrix.audit_bac_flow(log_id=log_id, project=proj, enumerate_idor=False))
        self.assertGreaterEqual(len(calls), 1)
        for call in calls:
            hdrs = call["headers"]
            low = {str(k).lower() for k in hdrs}
            self.assertNotIn("authorization", low)
            self.assertNotIn("cookie", low)
            self.assertNotIn("x-owner-secret", low)
            self.assertNotIn("x-app", low)
            self.assertNotIn("***", [str(v) for v in hdrs.values()])
        self.assertEqual(calls[0]["headers"].get("X-Caller"), "1")

        # execute_bola_shadow_replay: unauthenticated role drops project auth; primary
        # neighbor replay (Phase 2) rehydrates/applies project custom headers.
        calls.clear()
        with patch.object(bola_matrix.httpx, "AsyncClient", side_effect=lambda *a, **k: FakeClientCM()):
            asyncio.run(bola_matrix.execute_bola_shadow_replay(
                log_id=log_id,
                project=proj,
                url="https://api.example.com/orders/5567",
                method="GET",
                req_headers={
                    "Authorization": "***",
                    "Cookie": "***",
                    "X-Owner-Secret": "***",
                    "X-Caller": "1",
                },
                req_body="",
                orig_status=200,
                orig_body=orig_body,
                ws_broadcast_callback=None,
            ))
        self.assertGreaterEqual(len(calls), 2)
        role_headers = calls[0]["headers"]
        for forbidden in ("Authorization", "Cookie", "X-Owner-Secret", "X-App"):
            self.assertNotIn(forbidden, role_headers)
        self.assertNotIn("***", [str(v) for v in role_headers.values()])
        primary_calls = [
            c["headers"] for c in calls[1:]
            if str(c["headers"].get("Authorization", "")).startswith("Bearer bola-owner")
        ]
        self.assertTrue(primary_calls, f"expected primary replay with rehydrated auth, got {calls}")
        h_primary = primary_calls[0]
        self.assertEqual(h_primary["Authorization"], "Bearer bola-owner")
        self.assertEqual(h_primary["Cookie"], "bola=owner")
        self.assertEqual(h_primary["X-Owner-Secret"], "owner-secret-value")
        self.assertEqual(h_primary["X-App"], "app-val")
        for call in calls:
            self.assertNotIn("***", [str(v) for v in call["headers"].values()])

    def test_access_control_orchestrator_alt_identity_headers_safe(self):
        from backend.access_control_orchestrator import AccessControlOrchestrator, EndpointTarget

        proj = _unique("acbac")
        ch.upsert_project_header(proj, "Authorization", "Bearer ac-owner", is_secret=True, match_patterns=["*.example.com"])
        ch.upsert_project_header(proj, "Cookie", "ac=owner", is_secret=True, match_patterns=["*.example.com"])
        ch.upsert_project_header(proj, "X-Owner-Secret", "ac-owner-secret", is_secret=True, match_patterns=["*.example.com"])
        ch.upsert_project_header(proj, "X-Primary", "primary-custom", match_patterns=["*.example.com"])

        orch = AccessControlOrchestrator(project=proj)
        target = EndpointTarget(
            url="https://api.example.com/api/profile",
            method="GET",
            path="/api/profile",
            headers={
                "X-Caller": "1",
                "Authorization": "***",
                "Cookie": "***",
                "X-Owner-Secret": "***",
            },
            body="",
            sensitivity="STANDARD",
            object_id=None,
            mutating=False,
        )
        captured = []

        class FakeResp:
            status_code = 200
            text = "ok"
            headers = {}

        class FakeClient:
            async def request(self, **kwargs):
                captured.append(dict(kwargs))
                return FakeResp()

        asyncio.run(orch.execute_target_replay(
            target=target,
            session_a={},
            session_b={"bearer_token": "secondary-token"},
            test_unauth=True,
            client=FakeClient(),
        ))
        self.assertEqual(len(captured), 3)
        h_a, h_b, h_u = [c["headers"] for c in captured]
        # Primary baseline may apply/rehydrate project custom headers.
        self.assertEqual(h_a.get("Authorization"), "Bearer ac-owner")
        self.assertEqual(h_a.get("Cookie"), "ac=owner")
        self.assertEqual(h_a.get("X-Primary"), "primary-custom")
        self.assertEqual(h_a.get("X-Caller"), "1")
        # Secondary identity keeps its own auth only; no project custom auth/custom headers.
        self.assertEqual(h_b.get("Authorization"), "Bearer secondary-token")
        for forbidden in ("Cookie", "X-Primary", "X-Owner-Secret"):
            self.assertNotIn(forbidden, h_b)
        # Unauthenticated identity receives no project custom Authorization/Cookie/headers.
        for forbidden in ("Authorization", "Cookie", "X-Primary", "X-Owner-Secret"):
            self.assertNotIn(forbidden, h_u)
        self.assertEqual(h_u.get("X-Caller"), "1")
        for call in captured:
            self.assertNotIn("***", [str(v) for v in call["headers"].values()])

    def test_log_derived_engines_never_send_literal_redaction_sentinel(self):
        from backend import logic_fuzzer, mass_assignment_engine, upload_auditor, exploit_chainer

        proj = _unique("engines")
        ch.upsert_project_header(proj, "Authorization", "Bearer engine-owner", is_secret=True, match_patterns=["*.example.com"])
        ch.upsert_project_header(proj, "Cookie", "sid=engine-cookie", is_secret=True, match_patterns=["*.example.com"])

        db = SessionLocal()
        try:
            log_logic = HttpLog(
                project=proj, method="GET", url="https://api.example.com/order?amount=10",
                host="api.example.com", path="/order", status_code=200,
                request_headers=json.dumps({"Authorization": "***", "X-Caller": "1"}),
                request_body="", response_headers="{}", response_body="ok", flag_status="CLEAN",
            )
            log_mass = HttpLog(
                project=proj, method="POST", url="https://api.example.com/users",
                host="api.example.com", path="/users", status_code=200,
                request_headers=json.dumps({"Authorization": "***", "X-Caller": "1"}),
                request_body='{"name":"bob"}', response_headers="{}", response_body='{"ok":true}',
                flag_status="CLEAN",
            )
            log_upload = HttpLog(
                project=proj, method="POST", url="https://api.example.com/upload",
                host="api.example.com", path="/upload", status_code=200,
                request_headers=json.dumps({"Authorization": "***", "Cookie": "***", "X-CSRF-Token": "***"}),
                request_body="", response_headers="{}", response_body="ok", flag_status="CLEAN",
            )
            db.add_all([log_logic, log_mass, log_upload])
            db.commit()
            db.refresh(log_logic)
            db.refresh(log_mass)
            db.refresh(log_upload)
            logic_id, mass_id, upload_id = log_logic.id, log_mass.id, log_upload.id
        finally:
            db.close()

        def make_cm(captured, resp_status=200, resp_text="ok"):
            class FakeResp:
                status_code = resp_status
                text = resp_text
                headers = {}

            class FakeClientCM:
                async def __aenter__(self):
                    return self

                async def __aexit__(self, *args):
                    return False

                async def request(self, *args, **kwargs):
                    captured.append(dict(kwargs))
                    return FakeResp()

            return FakeClientCM

        logic_calls = []
        with patch.object(logic_fuzzer.httpx, "AsyncClient", side_effect=lambda *a, **k: make_cm(logic_calls, 200, "must be positive")()):
            asyncio.run(logic_fuzzer.audit_numeric_business_logic(logic_id, target_param="amount", project=proj))
        self.assertGreaterEqual(len(logic_calls), 1)
        for call in logic_calls:
            self.assertEqual(call["headers"]["Authorization"], "Bearer engine-owner")
            self.assertEqual(call["headers"]["X-Caller"], "1")
            self.assertNotIn("***", [str(v) for v in call["headers"].values()])

        mass_calls = []
        with patch.object(mass_assignment_engine.httpx, "AsyncClient", side_effect=lambda *a, **k: make_cm(mass_calls, 200, '{"ok":true}')()):
            asyncio.run(mass_assignment_engine.audit_mass_assignment(mass_id, project=proj))
        self.assertGreaterEqual(len(mass_calls), 2)
        for call in mass_calls:
            self.assertEqual(call["headers"]["Authorization"], "Bearer engine-owner")
            self.assertEqual(call["headers"]["X-Caller"], "1")
            self.assertNotIn("***", [str(v) for v in call["headers"].values()])

        upload_calls = []

        class UploadResp:
            status_code = 400
            text = "invalid extension"
            headers = {}

        class UploadClient:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

            async def post(self, url, headers=None, files=None):
                upload_calls.append({"url": url, "headers": dict(headers or {})})
                return UploadResp()

        with patch.object(upload_auditor.httpx, "AsyncClient", side_effect=lambda *a, **k: UploadClient()):
            asyncio.run(upload_auditor.audit_file_upload_engine(str(upload_id), project=proj))
        self.assertGreaterEqual(len(upload_calls), 1)
        for call in upload_calls:
            hdrs = call["headers"]
            self.assertEqual(hdrs["Authorization"], "Bearer engine-owner")
            self.assertEqual(hdrs["Cookie"], "sid=engine-cookie")
            self.assertNotIn("X-CSRF-Token", hdrs)
            self.assertNotIn("***", [str(v) for v in hdrs.values()])

        # exploit_chainer header preparation/replay helpers
        rec = {
            "method": "GET",
            "url": "https://api.example.com/item?id=5",
            "headers": {"Authorization": "***", "Cookie": "***", "X-Caller": "1"},
            "body": "",
            "parameter": "id",
        }
        _, _, inj_headers, _ = exploit_chainer._inject_value_into_recorded(rec, "6", proj)
        self.assertEqual(inj_headers["Authorization"], "Bearer engine-owner")
        self.assertEqual(inj_headers["Cookie"], "sid=engine-cookie")
        self.assertEqual(inj_headers["X-Caller"], "1")
        self.assertNotIn("***", [str(v) for v in inj_headers.values()])
        _, _, sub_headers, _ = exploit_chainer._substitute_identifier(rec, "5", "6", proj)
        self.assertEqual(sub_headers["Authorization"], "Bearer engine-owner")
        self.assertNotIn("***", [str(v) for v in sub_headers.values()])
        plain_headers = exploit_chainer._replay_headers({"Authorization": "***", "X-Caller": "1"})
        self.assertNotIn("Authorization", plain_headers)
        self.assertEqual(plain_headers["X-Caller"], "1")
        ctx_headers = exploit_chainer._context_headers({"headers": {"Authorization": "***", "X-Caller": "1"}})
        self.assertNotIn("Authorization", ctx_headers)
        self.assertEqual(ctx_headers["X-Caller"], "1")
        self.assertNotIn("***", [str(v) for v in ctx_headers.values()])

    def test_browser_route_headers_filter_by_host_and_caller_wins(self):
        from types import SimpleNamespace
        from backend import browser_handler

        proj = _unique("browserroute")
        ch.upsert_project_header(proj, "X-Browser-Secret", "browser-secret-value", is_secret=True, match_patterns=["*.example.com"])
        ch.upsert_project_header(proj, "X-Browser-Plain", "plain-browser", match_patterns=["*.example.com"])

        merged = browser_handler.browser_route_headers(
            proj, "https://api.example.com/page", {"x-browser-secret": "caller-secret"}
        )
        self.assertEqual(merged["x-browser-secret"], "caller-secret")
        self.assertNotIn("X-Browser-Secret", merged)
        self.assertEqual(merged["X-Browser-Plain"], "plain-browser")
        third = browser_handler.browser_route_headers(proj, "https://third.party/page", {})
        self.assertNotIn("X-Browser-Secret", third)
        self.assertNotIn("X-Browser-Plain", third)

        captured = []

        class FakeRoute:
            def __init__(self, url, headers):
                self.request = SimpleNamespace(url=url, headers=headers)

            async def continue_(self, **kwargs):
                captured.append(kwargs)

        class FakeContext:
            async def route(self, pattern, handler):
                self.pattern = pattern
                self.handler = handler

        ctx = FakeContext()
        asyncio.run(browser_handler.install_custom_header_route(ctx, proj))
        self.assertEqual(ctx.pattern, "**/*")
        async def run_handlers():
            await ctx.handler(FakeRoute("https://api.example.com/page", {"header-caller": "1"}))
            await ctx.handler(FakeRoute("https://third.party/page", {"header-caller": "1"}))

        asyncio.run(run_handlers())
        h1 = captured[0]["headers"]
        self.assertEqual(h1["X-Browser-Secret"], "browser-secret-value")
        self.assertEqual(h1["X-Browser-Plain"], "plain-browser")
        self.assertEqual(h1["header-caller"], "1")
        h2 = captured[1]["headers"]
        self.assertNotIn("X-Browser-Secret", h2)
        self.assertNotIn("X-Browser-Plain", h2)
        self.assertEqual(h2["header-caller"], "1")

    def test_gateway_persist_redacts_headers_and_response_body(self):
        import mcp_core.gateway as gateway

        proj = _unique("gateway")
        secret_val = "gateway-secret-123"
        ch.upsert_project_header(proj, "X-Gw-Secret", secret_val, is_secret=True)
        payload = {
            "project": proj,
            "agent_id": "primary_agent",
            "source": "HTTP_CLIENT",
            "method": "GET",
            "url": "https://api.example.com/gw",
            "host": "api.example.com",
            "path": "/gw",
            "status_code": 200,
            "duration_ms": 2,
            "request_headers": {"X-Gw-Secret": secret_val, "X-Plain": "keep"},
            "request_body": "",
            "response_headers": {"content-type": "text/plain"},
            "response_body": f"echo {secret_val} keep",
        }
        with patch.object(gateway, "_get_dashboard_client", new=AsyncMock(side_effect=RuntimeError("offline"))):
            asyncio.run(gateway._persist_and_stream_log(payload, "CLEAN", []))
        db = SessionLocal()
        try:
            log = db.query(HttpLog).filter(HttpLog.project == proj).order_by(HttpLog.id.desc()).first()
            self.assertIsNotNone(log)
            self.assertNotIn(secret_val, log.request_headers)
            stored = json.loads(log.request_headers)
            self.assertEqual(stored["X-Gw-Secret"], "***")
            self.assertEqual(stored["X-Plain"], "keep")
            self.assertNotIn(secret_val, log.response_body)
            self.assertIn("***", log.response_body)
        finally:
            db.close()

    def test_fuzzer_injects_custom_headers_and_redacts_logs(self):
        from backend import fuzzer

        proj = _unique("fuzz")
        secret_val = "fuzz-secret-123"
        ch.upsert_project_header(proj, "X-Fuzz-Secret", secret_val, is_secret=True, match_patterns=["*.example.com"])
        ch.upsert_project_header(proj, "X-Fuzz-Plain", "plain-fuzz", match_patterns=["*.example.com"])
        captured = []

        class FakeResp:
            status_code = 200
            headers = {"content-type": "text/plain"}
            text = f"ok {secret_val}"
            content = f"ok {secret_val}".encode("utf-8")

        class FakeClient:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

            async def request(self, **kwargs):
                captured.append(dict(kwargs))
                return FakeResp()

        with patch.object(fuzzer.httpx, "AsyncClient", side_effect=lambda *a, **k: FakeClient()), \
                patch.dict(os.environ, {"PROXSYNTH_BACKEND_URL": "http://127.0.0.1:1"}):
            res = asyncio.run(fuzzer.run_fuzz_attack(
                base_url="https://api.example.com/search",
                method="GET",
                headers={"X-Caller": "1"},
                payloads=[secret_val],
                concurrency=1,
                delay_ms=0,
                jitter_ms=0,
                project=proj,
                auto_evade_waf=False,
            ))
        self.assertGreaterEqual(len(captured), 2)
        sent = captured[0]["headers"]
        self.assertEqual(sent["X-Fuzz-Secret"], secret_val)
        self.assertEqual(sent["X-Fuzz-Plain"], "plain-fuzz")
        self.assertEqual(sent["X-Caller"], "1")
        db = SessionLocal()
        try:
            log = db.query(HttpLog).filter(HttpLog.project == proj).order_by(HttpLog.id.desc()).first()
            self.assertIsNotNone(log)
            self.assertNotIn(secret_val, log.request_headers)
            self.assertNotIn(secret_val, log.response_body)
            stored = json.loads(log.request_headers)
            self.assertEqual(stored["X-Fuzz-Secret"], "***")
            self.assertEqual(stored["X-Fuzz-Plain"], "plain-fuzz")
            self.assertIn("***", log.response_body)
        finally:
            db.close()

    def test_forward_proxy_ws_upgrade_injects_custom_headers_missing_only(self):
        from backend import forward_proxy

        proj = _unique("ws")
        ch.upsert_project_header(proj, "X-Ws-Secret", "ws-secret-value", is_secret=True, match_patterns=["*.example.com"])
        ch.upsert_project_header(proj, "X-Ws-Plain", "custom-ws-plain", match_patterns=["*.example.com"])

        class FakeWriter:
            def __init__(self):
                self.buf = bytearray()
                self.closed = False

            def write(self, data):
                self.buf.extend(data)

            async def drain(self):
                pass

            def close(self):
                self.closed = True

        class FakeReader:
            def __init__(self, lines):
                self.lines = list(lines)

            async def readline(self):
                return self.lines.pop(0) if self.lines else b""

        up_reader = FakeReader([
            b"HTTP/1.1 400 Bad Request\r\n",
            b"Content-Length: 0\r\n",
            b"\r\n",
        ])
        up_writer = FakeWriter()
        client_reader = FakeReader([])
        client_writer = FakeWriter()
        dispatch_mock = AsyncMock(return_value=None)
        with patch.object(forward_proxy.asyncio, "open_connection", new=AsyncMock(return_value=(up_reader, up_writer))), \
                patch.object(forward_proxy, "_dispatch_log", new=dispatch_mock):
            result = asyncio.run(forward_proxy._handle_ws_upgrade_plain(
                client_reader, client_writer, "api.example.com", 80, "/ws",
                {"Host": "api.example.com", "X-Caller": "1", "X-Ws-Plain": "caller-ws-plain"},
                "ws://api.example.com/ws", proj, "primary_agent",
            ))
        self.assertTrue(result)
        wire = up_writer.buf.decode("utf-8", errors="replace")
        self.assertIn("X-Ws-Secret: ws-secret-value\r\n", wire)
        self.assertIn("X-Ws-Plain: caller-ws-plain\r\n", wire)
        self.assertNotIn("custom-ws-plain", wire)
        self.assertIn("X-Caller: 1\r\n", wire)
        dispatch_mock.assert_awaited_once()


class CustomHeadersUiStaticTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = INDEX_HTML.read_text(encoding="utf-8")
        cls.js = BOUNTY_JS.read_text(encoding="utf-8")

    def test_ui_module_exists_and_has_markers(self):
        self.assertTrue(BOUNTY_JS.exists())
        for marker in (
            "Bug Bounty Custom Headers",
            "/headers",
            "scopeBountyMount",
            "bountyHeadersSection",
            "bountyProgramSection",
            "proxsynthBountyUi",
            "apiFetch",
            "proxsynthApi",
            "proxsynth-project-changed",
            "MutationObserver",
            "state.editingHeader",
            "Cancel Edit",
            "Update Header",
            "Leave blank to keep existing value",
            "method: editing ? \"PUT\" : \"POST\"",
        ):
            self.assertIn(marker, self.js, f"bounty_ui.js missing {marker}")
        self.assertNotIn("innerHTML", self.js, "bounty_ui.js must never use unsafe HTML sinks")
        self.assertNotIn("innerHTML", self.html, "index.html must never use unsafe HTML sinks")

    def test_index_includes_mount_and_script_within_size_budget(self):
        self.assertIn('<div id="scopeBountyMount"></div>', self.html)
        self.assertIn("/static/js/bounty_ui.js", self.html)
        self.assertRegex(
            self.html,
            r'<script\s+[^>]*src=["\']/static/js/bounty_ui\.js(?:\?[^"\']*)?["\'][^>]*>\s*</script>',
        )
        for marker in ("Bug Bounty Custom Headers", "/headers", "customHeaders"):
            self.assertIn(marker, self.html)
        self.assertLess(len(self.html.encode("utf-8")), 720_000, "index.html exceeded 720,000 byte budget")
        self.assertEqual(self.html.count("<template"), self.html.count("</template>"))


if __name__ == "__main__":
    unittest.main()
