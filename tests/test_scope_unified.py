"""Regression tests for unified strict EngagementScope enforcement (Task A).

Covers:
- unified engagement scope in check_scope/async_check_scope even when legacy guardrails are off
- denied_domains precedence, wildcard/domain normalization and suffix matching
- URL-derived port checks (http/https/host:port)
- strict fail-closed empty allowlists + loopback exemption + legacy permissive parity
- scoped_http probe guard and scope_recon ingestion filtering
- API persistence of denied_domains, scope tester reason, and schema migration
- static Scope-tab UI wiring
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import sqlite3
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import create_engine

import backend.app as app_module
from backend import database as dbmod
from backend import scope_policy
from backend.database import (
    EngagementAuditLog,
    EngagementScope,
    Finding,
    GraphEdge,
    HttpLog,
    Project,
    SessionLocal,
    TargetAsset,
    TargetEndpoint,
    TargetService,
)
from backend.intercept_manager import async_check_scope, check_scope

ROOT = Path(__file__).resolve().parents[1]
FRONTEND = ROOT / "frontend"
PREFIX = "scun-"


def _unique(label: str) -> str:
    return f"{PREFIX}{label}-{uuid.uuid4().hex[:8]}".lower()


def _cleanup_scun() -> None:
    db = SessionLocal()
    try:
        like = PREFIX + "%"
        db.query(GraphEdge).filter(GraphEdge.project.like(like)).delete(synchronize_session=False)
        asset_ids = [r[0] for r in db.query(TargetAsset.id).filter(TargetAsset.project.like(like)).all()]
        if asset_ids:
            db.query(TargetEndpoint).filter(TargetEndpoint.asset_id.in_(asset_ids)).delete(synchronize_session=False)
            db.query(TargetService).filter(TargetService.asset_id.in_(asset_ids)).delete(synchronize_session=False)
        db.query(TargetAsset).filter(TargetAsset.project.like(like)).delete(synchronize_session=False)
        for model in (Finding, HttpLog, EngagementAuditLog):
            db.query(model).filter(model.project.like(like)).delete(synchronize_session=False)
        db.query(EngagementScope).filter(EngagementScope.project.like(like)).delete(synchronize_session=False)
        db.query(Project).filter(Project.name.like(like)).delete(synchronize_session=False)
        db.commit()
    except Exception:
        db.rollback()
    finally:
        db.close()


def _make_project(name: str, *, strict: bool = False, scope_enabled: bool = False,
                  allowed_hosts: str = '["*"]', blocked_patterns: str = "[]") -> None:
    db = SessionLocal()
    try:
        db.add(Project(
            name=name,
            description="scope unified test",
            scope_enabled=scope_enabled,
            allowed_hosts=allowed_hosts,
            blocked_patterns=blocked_patterns,
            allow_internal_networks=True,
            strict_mode=strict,
            lab_permissive=not strict,
        ))
        db.commit()
    finally:
        db.close()


class ScopeUnifiedPolicyTests(unittest.TestCase):
    def setUp(self):
        _cleanup_scun()
        self.db = SessionLocal()

    def tearDown(self):
        self.db.close()
        _cleanup_scun()

    def test_strict_scope_blocks_via_sync_and_async_even_legacy_scope_off(self):
        name = _unique("legacyoff")
        _make_project(name, strict=True, scope_enabled=False, allowed_hosts='["*"]')
        scope_policy.upsert_scope(name, strict_mode=True, allowed_domains=["example.com"])

        row = self.db.query(Project).filter(Project.name == name).first()
        self.assertFalse(bool(row.scope_enabled))

        self.assertTrue(scope_policy.check(name, "https://api.example.com/x", "web")["allowed"])
        ok, reason = check_scope(name, "https://api.example.com/x", self.db)
        self.assertTrue(ok, reason)
        ok, reason = asyncio.run(async_check_scope(name, "https://api.example.com/x", self.db))
        self.assertTrue(ok, reason)

        denied = scope_policy.check(name, "https://evil.test/x", "web")
        self.assertFalse(denied["allowed"])
        self.assertIn("OUT_OF_SCOPE", denied["reason"])
        ok, reason = check_scope(name, "https://evil.test/x", self.db)
        self.assertFalse(ok)
        self.assertIn("OUT_OF_SCOPE", reason or "")
        ok, reason = asyncio.run(async_check_scope(name, "https://evil.test/x", self.db))
        self.assertFalse(ok)
        self.assertIn("OUT_OF_SCOPE", reason or "")

    def test_wildcards_normalization_and_denied_domains_override(self):
        name = _unique("wild")
        _make_project(name, strict=False)
        scope_policy.upsert_scope(name, allowed_domains=[
            "*.Example.COM", "https://foo.test/path", ".bar.test", "*.baz.test:8443", "qux.test:443/x",
        ])
        stored = scope_policy.load_scope(name)["allowed_domains"]
        self.assertEqual(stored, ["example.com", "foo.test", "bar.test", "baz.test", "qux.test"])

        # Legacy/un-normalized rows are normalized on load as well.
        raw_name = _unique("rawdomains")
        _make_project(raw_name, strict=False)
        db = SessionLocal()
        try:
            db.add(EngagementScope(
                project=raw_name,
                allowed_domains=json.dumps(["*.Example.COM", "https://foo.test:8443/x"]),
                denied_domains=json.dumps([".Blocked.TEST"]),
            ))
            db.commit()
        finally:
            db.close()
        loaded = scope_policy.load_scope(raw_name)
        self.assertEqual(loaded["allowed_domains"], ["example.com", "foo.test"])
        self.assertEqual(loaded["denied_domains"], ["blocked.test"])
        self.assertTrue(scope_policy.check(raw_name, "https://api.example.com/", "web")["allowed"])
        self.assertFalse(scope_policy.check(raw_name, "https://x.blocked.test/", "web")["allowed"])

        for url in (
            "https://example.com/", "https://api.example.com/", "https://a.b.example.com/",
            "https://foo.test/", "https://sub.foo.test/", "https://bar.test/",
            "https://sub.bar.test/", "https://x.baz.test/", "https://qux.test/",
        ):
            self.assertTrue(scope_policy.check(name, url, "web")["allowed"], url)
        for url in ("https://badexample.com/", "https://notexample.com/", "https://evil.test/"):
            res = scope_policy.check(name, url, "web")
            self.assertFalse(res["allowed"], url)
            self.assertEqual(res["reason"], "OUT_OF_SCOPE: domain_not_allowlisted")

        # denied_domains always wins (including over an allowed base domain)
        scope_policy.upsert_scope(name, allowed_domains=["example.com"],
                                  denied_domains=["*.Secret.Example.com", "blocked.test"])
        self.assertTrue(scope_policy.check(name, "https://api.example.com/", "web")["allowed"])
        for url in ("https://secret.example.com/", "https://x.secret.example.com/",
                    "https://blocked.test/", "https://deep.blocked.test/"):
            res = scope_policy.check(name, url, "web")
            self.assertFalse(res["allowed"], url)
            self.assertEqual(res["reason"], "OUT_OF_SCOPE: denied_domain")

        # wildcard allow-all in allowed_domains
        scope_policy.upsert_scope(name, allowed_domains=["*"], denied_domains=["blocked.test"])
        self.assertTrue(scope_policy.check(name, "https://anything.test/", "web")["allowed"])
        self.assertTrue(scope_policy.check(name, "https://10.0.0.5/", "web")["allowed"])
        self.assertFalse(scope_policy.check(name, "https://blocked.test/", "web")["allowed"])

        # wildcard deny-all in denied_domains wins even in strict mode with empty allowlists
        strict_name = _unique("denyall")
        _make_project(strict_name, strict=True)
        scope_policy.upsert_scope(strict_name, strict_mode=True, denied_domains=["*"])
        res = scope_policy.check(strict_name, "https://example.com/", "web")
        self.assertFalse(res["allowed"])
        self.assertEqual(res["reason"], "OUT_OF_SCOPE: denied_domain")

    def test_trailing_dot_fqdn_normalization(self):
        name = _unique("fqdn")
        _make_project(name, strict=False)
        scope_policy.upsert_scope(name, allowed_domains=["example.com"], denied_domains=["blocked.test"])

        self.assertTrue(scope_policy.check(name, "https://api.example.com./", "web")["allowed"])
        self.assertTrue(scope_policy.check(name, "https://example.com./", "web")["allowed"])
        self.assertTrue(scope_policy.check(name, "api.example.com.:443", "web")["allowed"])
        self.assertTrue(scope_policy.check(name, "x", "ad", domain="api.example.com.")["allowed"])
        for url in ("https://blocked.test./", "https://sub.blocked.test.:8443/", "blocked.test.:443"):
            res = scope_policy.check(name, url, "web")
            self.assertFalse(res["allowed"], url)
            self.assertEqual(res["reason"], "OUT_OF_SCOPE: denied_domain", url)
        res = scope_policy.check(name, "x", "ad", domain="blocked.test.")
        self.assertEqual(res["reason"], "OUT_OF_SCOPE: denied_domain")

        # Wildcard allow-all must not bypass trailing-dot denied domains.
        scope_policy.upsert_scope(name, allowed_domains=["*"], denied_domains=["blocked.test"])
        self.assertFalse(scope_policy.check(name, "https://blocked.test./", "web")["allowed"])
        self.assertTrue(scope_policy.check(name, "https://api.allowed.test./", "web")["allowed"])

        # Deny-only permissive project blocks trailing-dot host too.
        scope_policy.upsert_scope(name, allowed_domains=[], denied_domains=["blocked.test"])
        self.assertFalse(scope_policy.check(name, "https://blocked.test./", "web")["allowed"])
        self.assertTrue(scope_policy.check(name, "https://anything.test./", "web")["allowed"])

    def test_invalid_explicit_port_fails_closed(self):
        name = _unique("badport")
        _make_project(name, strict=False)
        scope_policy.upsert_scope(name, allowed_domains=["app.example.com"], allowed_ports=[443])

        for url in (
            "https://app.example.com:99999/",
            "https://app.example.com:abc/",
            "https://app.example.com:/",
            "app.example.com:99999",
            "app.example.com:0",
        ):
            res = scope_policy.check(name, url, "web")
            self.assertFalse(res["allowed"], url)
            self.assertEqual(res["reason"], "OUT_OF_SCOPE: invalid_port", url)
        res = scope_policy.check(name, "https://app.example.com/", "web", port=99999)
        self.assertFalse(res["allowed"])
        self.assertEqual(res["reason"], "OUT_OF_SCOPE: invalid_port")

        # denied_domains still win over an invalid port
        scope_policy.upsert_scope(name, allowed_domains=["*"], denied_domains=["blocked.test"])
        res = scope_policy.check(name, "https://blocked.test:99999/", "web")
        self.assertEqual(res["reason"], "OUT_OF_SCOPE: denied_domain")

        # Valid target continues to work.
        scope_policy.upsert_scope(name, allowed_domains=["app.example.com"], allowed_ports=[443])
        self.assertTrue(scope_policy.check(name, "https://app.example.com/", "web")["allowed"])

    def test_url_derived_ports_enforced(self):
        name = _unique("ports")
        _make_project(name, strict=False)
        scope_policy.upsert_scope(name, allowed_domains=["app.example.com"], allowed_ports=[443])

        self.assertTrue(scope_policy.check(name, "https://app.example.com/path", "web")["allowed"])
        self.assertTrue(scope_policy.check(name, "https://app.example.com:443/path", "web")["allowed"])
        self.assertTrue(scope_policy.check(name, "https://app.example.com/path", "web", port=443)["allowed"])
        self.assertTrue(scope_policy.check(name, "http://app.example.com:443/path", "web")["allowed"])
        # bare hostname stays None (no port check)
        self.assertTrue(scope_policy.check(name, "app.example.com", "web")["allowed"])

        for url in (
            "https://app.example.com:8443/path",
            "http://app.example.com/path",
            "app.example.com:8443",
        ):
            res = scope_policy.check(name, url, "web")
            self.assertFalse(res["allowed"], url)
            self.assertEqual(res["reason"], "OUT_OF_SCOPE: port_not_allowlisted")
        res = scope_policy.check(name, "https://app.example.com/path", "web", port=80)
        self.assertFalse(res["allowed"])
        self.assertEqual(res["reason"], "OUT_OF_SCOPE: port_not_allowlisted")

        # CIDR targets with a configured port allowlist fail closed when no port is supplied.
        cidr_name = _unique("cidrport")
        _make_project(cidr_name, strict=False)
        scope_policy.upsert_scope(cidr_name, allowed_cidrs=["10.10.0.0/24"], allowed_ports=[443])
        no_port = scope_policy.check(cidr_name, "10.10.0.0/24", "network_discover")
        self.assertFalse(no_port["allowed"])
        self.assertIn("port_not_allowlisted", no_port["reason"])
        self.assertTrue(scope_policy.check(cidr_name, "10.10.0.0/24", "network_discover", port=443)["allowed"])
        ok = scope_policy.check(cidr_name, "https://10.10.0.5/app", "web")
        self.assertTrue(ok["allowed"], ok)
        bad = scope_policy.check(cidr_name, "http://10.10.0.5/app", "web")
        self.assertIn("port_not_allowlisted", bad["reason"])

    def test_strict_empty_allowlist_loopback_and_legacy_permissive(self):
        strict_name = _unique("strictempty")
        _make_project(strict_name, strict=True)
        res = scope_policy.check(strict_name, "https://example.com/", "web")
        self.assertFalse(res["allowed"])
        self.assertIn("strict_mode_empty_allowlists", res["reason"])
        self.assertTrue(scope_policy.check(strict_name, "http://127.0.0.1:8080/", "web")["allowed"])
        self.assertTrue(scope_policy.check(strict_name, "http://localhost:8080/", "web")["allowed"])
        ok, reason = asyncio.run(async_check_scope(strict_name, "https://example.com/", self.db))
        self.assertFalse(ok)
        self.assertIn("strict_mode_empty_allowlists", reason or "")
        ok, reason = asyncio.run(async_check_scope(strict_name, "http://127.0.0.1:8080/", self.db))
        self.assertTrue(ok, reason)

        legacy = _unique("legacy")
        _make_project(legacy, strict=False, scope_enabled=False)
        self.assertTrue(scope_policy.check(legacy, "https://example.com/", "web")["allowed"])
        ok, reason = asyncio.run(async_check_scope(legacy, "https://example.com/", self.db))
        self.assertTrue(ok, reason)
        ok, reason = check_scope(legacy, "https://example.com/", self.db)
        self.assertTrue(ok, reason)
        # Legacy guardrails still apply when enabled.
        legacy_on = _unique("legacyon")
        _make_project(legacy_on, strict=False, scope_enabled=True, allowed_hosts='["example.com"]')
        ok, reason = asyncio.run(async_check_scope(legacy_on, "https://evil.test/x", self.db))
        self.assertFalse(ok)
        self.assertIn("Out of Scope", reason or "")

    def test_scoped_http_probe_guard_blocks_strict_out_of_scope(self):
        from backend.scoped_http import ensure_probe_allowed

        name = _unique("probe")
        _make_project(name, strict=False, scope_enabled=False)
        scope_policy.upsert_scope(name, strict_mode=True, allowed_domains=["allowed.test"])

        with patch("backend.route_reality_filter.is_endpoint_observed_in_graph", return_value=(True, None)):
            allowed, reason = asyncio.run(ensure_probe_allowed(name, "https://allowed.test/api"))
            self.assertTrue(allowed, reason)

            allowed, reason = asyncio.run(ensure_probe_allowed(name, "https://evil.test/steal"))
            self.assertFalse(allowed)
            self.assertIn("OUT_OF_SCOPE", reason or "")

            scope_policy.upsert_scope(name, denied_domains=["allowed.test"])
            allowed, reason = asyncio.run(ensure_probe_allowed(name, "https://allowed.test/api"))
            self.assertFalse(allowed)
            self.assertIn("denied_domain", reason or "")

    def test_scope_recon_filters_out_of_scope_subdomains(self):
        from backend import scope_recon

        name = _unique("recon")
        _make_project(name, strict=False)
        scope_policy.upsert_scope(name, allowed_domains=["example.test"], denied_domains=["secret.example.test"])

        resolved_hosts = []

        def fake_resolve(host):
            resolved_hosts.append(host)
            return {
                "is_alive": True, "primary_ip": "10.9.0.7", "cname": "",
                "a_records": ["10.9.0.7"], "aaaa_records": [], "cname_target": "",
            }

        with patch.object(scope_recon, "query_crtsh_subdomains",
                          return_value=["app.example.test", "evil.test", "secret.example.test"]), \
                patch.object(scope_recon, "resolve_domain_dns", side_effect=fake_resolve):
            res = scope_recon.auto_ingest_scope_targets(
                "example.test", project=name, auto_probe_takeover=False,
            )

        self.assertEqual(res["status"], "success")
        self.assertEqual(res["total_subdomains_discovered"], 3)
        self.assertEqual(res["alive_assets_count"], 1)
        self.assertEqual(res["skipped_out_of_scope_count"], 2)
        self.assertEqual(set(res["skipped_out_of_scope"]), {"evil.test", "secret.example.test"})
        self.assertEqual(resolved_hosts, ["app.example.test"])
        self.db.expire_all()
        hosts = {a.host for a in self.db.query(TargetAsset).filter(TargetAsset.project == name).all()}
        self.assertEqual(hosts, {"app.example.test"})

        # custom_subdomains are filtered too, and skipped hosts are never resolved
        resolved_hosts.clear()
        with patch.object(scope_recon, "resolve_domain_dns", side_effect=fake_resolve):
            res2 = scope_recon.auto_ingest_scope_targets(
                "example.test", project=name, auto_probe_takeover=False,
                custom_subdomains=["api.example.test", "outsider.test"],
            )
        self.assertEqual(res2["alive_assets_count"], 1)
        self.assertEqual(res2["skipped_out_of_scope"], ["outsider.test"])
        self.assertEqual(resolved_hosts, ["api.example.test"])
        self.db.expire_all()
        hosts = {a.host for a in self.db.query(TargetAsset).filter(TargetAsset.project == name).all()}
        self.assertEqual(hosts, {"app.example.test", "api.example.test"})


class ScopeUnifiedApiAndMigrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app_module.app)

    def setUp(self):
        _cleanup_scun()

    def tearDown(self):
        _cleanup_scun()

    def test_put_engagement_scope_denied_domains_persists_and_scope_tester_reports(self):
        name = _unique("api")
        r = self.client.post("/api/projects", json={"name": name, "lab_permissive": True})
        self.assertEqual(r.status_code, 200)
        r = self.client.put(f"/api/projects/{name}/engagement-scope", json={
            "allowed_domains": ["example.com"],
            "denied_domains": ["*.Blocked.TEST"],
            "strict_mode": True,
        })
        self.assertEqual(r.status_code, 200)
        scope = r.json()["scope"]
        self.assertEqual(scope["allowed_domains"], ["example.com"])
        self.assertEqual(scope["denied_domains"], ["blocked.test"])
        self.assertTrue(scope["strict_mode"])
        self.assertEqual(scope["default_policy"], "deny")

        g = self.client.get(f"/api/projects/{name}/engagement-scope")
        self.assertEqual(g.status_code, 200)
        gscope = g.json()["scope"]
        self.assertEqual(gscope["denied_domains"], ["blocked.test"])
        self.assertEqual(gscope["allowed_domains"], ["example.com"])

        db = SessionLocal()
        try:
            row = db.query(EngagementScope).filter(EngagementScope.project == name).first()
            self.assertIsNotNone(row)
            self.assertEqual(json.loads(row.denied_domains), ["blocked.test"])
            self.assertEqual(row.to_dict()["denied_domains"], ["blocked.test"])
            prow = db.query(Project).filter(Project.name == name).first()
            self.assertTrue(bool(prow.strict_mode))
        finally:
            db.close()

        self.assertFalse(scope_policy.check(name, "https://app.blocked.test/", "web")["allowed"])
        self.assertTrue(scope_policy.check(name, "https://example.com/", "web")["allowed"])

        tested = self.client.post("/api/scope/test", json={
            "url": "https://app.blocked.test/x", "project": name,
        })
        self.assertEqual(tested.status_code, 200)
        body = tested.json()
        self.assertFalse(body["in_scope"])
        self.assertIn("denied_domain", body["reason"] or "")
        tested_ok = self.client.post("/api/scope/test", json={
            "url": "https://example.com/x", "project": name,
        })
        self.assertEqual(tested_ok.status_code, 200)
        self.assertTrue(tested_ok.json()["in_scope"], tested_ok.json())

    def test_bundle_roundtrip_preserves_denied_domains_and_all_scope_fields(self):
        name = _unique("bundle")
        r = self.client.post("/api/projects", json={"name": name, "lab_permissive": True})
        self.assertEqual(r.status_code, 200)
        payload = {
            "allowed_domains": ["example.com"],
            "denied_domains": ["*.Blocked.TEST", "secret.example.com"],
            "allowed_cidrs": ["10.10.0.0/24"],
            "denied_cidrs": ["10.10.0.99/32"],
            "allowed_ports": [443, 8443],
            "allowed_sid_prefixes": ["S-1-5-21-"],
            "allowed_packages": ["com.allowed.app"],
            "allowed_package_cert_hashes": ["abc"],
            "allowed_firmware_hashes": ["deadbeef"],
            "allowed_ot_endpoints": ["10.20.0.5:502"],
            "ot_write_policy": "allowlist",
            "ot_register_ranges": [{"function": "holding_register", "start": 0, "end": 10}],
            "device_serials": ["emulator-5554"],
            "strict_mode": True,
        }
        r = self.client.put(f"/api/projects/{name}/engagement-scope", json=payload)
        self.assertEqual(r.status_code, 200)

        r = self.client.get(f"/api/projects/{name}/bundle/export?include_http_logs=false")
        self.assertEqual(r.status_code, 200)
        bundle = r.json()
        exported = bundle["engagement_scope"]
        self.assertEqual(exported["denied_domains"], ["blocked.test", "secret.example.com"])
        self.assertEqual(exported["allowed_domains"], ["example.com"])

        new_name = _unique("imported")
        r = self.client.post("/api/projects/bundle/import", json={"bundle": bundle, "project": new_name})
        self.assertEqual(r.status_code, 200, r.text)
        scope = self.client.get(f"/api/projects/{new_name}/engagement-scope").json()["scope"]
        expected = {
            "allowed_domains": ["example.com"],
            "denied_domains": ["blocked.test", "secret.example.com"],
            "allowed_cidrs": ["10.10.0.0/24"],
            "denied_cidrs": ["10.10.0.99/32"],
            "allowed_ports": [443, 8443],
            "allowed_sid_prefixes": ["S-1-5-21-"],
            "allowed_packages": ["com.allowed.app"],
            "allowed_package_cert_hashes": ["abc"],
            "allowed_firmware_hashes": ["deadbeef"],
            "allowed_ot_endpoints": ["10.20.0.5:502"],
            "ot_write_policy": "allowlist",
            "ot_register_ranges": [{"function": "holding_register", "start": 0, "end": 10}],
            "device_serials": ["emulator-5554"],
            "strict_mode": True,
            "default_policy": "deny",
        }
        for key, value in expected.items():
            self.assertEqual(scope[key], value, f"bundle roundtrip mismatch for {key}")

        res = scope_policy.check(new_name, "https://app.blocked.test/", "web")
        self.assertFalse(res["allowed"])
        self.assertEqual(res["reason"], "OUT_OF_SCOPE: denied_domain")
        self.assertTrue(scope_policy.check(new_name, "https://example.com/", "web")["allowed"])

    def test_denied_domains_migration_adds_missing_column(self):
        # Live database must expose denied_domains after init_db migrations.
        con = sqlite3.connect(dbmod.DB_PATH)
        try:
            live_cols = [r[1] for r in con.execute("PRAGMA table_info(engagement_scopes)").fetchall()]
        finally:
            con.close()
        self.assertIn("denied_domains", live_cols)

        # Simulate an existing DB created before the column existed, then run _run_migrations.
        tmpdir = tempfile.mkdtemp(prefix="proxsynth_scun_")
        try:
            db_path = os.path.join(tmpdir, "migrate.db")
            eng = create_engine("sqlite:///" + db_path.replace("\\", "/"))
            dbmod.Base.metadata.create_all(bind=eng)
            eng.dispose()
            con = sqlite3.connect(db_path)
            try:
                con.execute("DROP TABLE engagement_scopes")
                con.execute(
                    "CREATE TABLE engagement_scopes ("
                    "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                    "project VARCHAR(100) NOT NULL UNIQUE, "
                    "allowed_cidrs TEXT DEFAULT '[]')"
                )
                con.commit()
                before = [r[1] for r in con.execute("PRAGMA table_info(engagement_scopes)").fetchall()]
                self.assertNotIn("denied_domains", before)
            finally:
                con.close()
            with patch.object(dbmod, "DB_PATH", db_path):
                dbmod._run_migrations()
            con = sqlite3.connect(db_path)
            try:
                after = [r[1] for r in con.execute("PRAGMA table_info(engagement_scopes)").fetchall()]
            finally:
                con.close()
            self.assertIn("denied_domains", after)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)


class ScopeUnifiedUIStaticTests(unittest.TestCase):
    def test_scope_tab_strict_engagement_scope_ui_wired(self):
        html = (FRONTEND / "index.html").read_text(encoding="utf-8")
        scope_js = (FRONTEND / "js" / "views" / "scope.js").read_text(encoding="utf-8")

        for marker in (
            "engagementScopeForm.strict_mode",
            "ot_register_ranges",
            "engagementScopeForm",
            "/engagement-scope",
            "denied_domains",
            "allowed_domains",
            "allowed_cidrs",
            "denied_cidrs",
            "allowed_ports",
            "allowed_ot_endpoints",
            "ot_write_policy",
            "fetchEngagementScope",
            "saveEngagementScopeConfig",
        ):
            self.assertIn(marker, html, f"index.html missing {marker}")
        # Wiring: strict scope fetch/save is called from the legacy scope handlers.
        self.assertIn("await this.fetchEngagementScope(p);", html)
        self.assertIn("await this.saveEngagementScopeConfig(p);", html)
        # No new unsafe HTML sinks, compact index size, balanced templates.
        self.assertNotIn("innerHTML", html)
        self.assertEqual(html.count("<template"), html.count("</template>"))
        self.assertLess(len(html.encode("utf-8")), 720_000)
        # Existing scope.js helper exports preserved.
        for symbol in ("proxsynthScope", "loadEngagementScope", "saveEngagementScope", "renderBanner"):
            self.assertIn(symbol, scope_js)


if __name__ == "__main__":
    unittest.main()
