"""Regression tests for the MOBILE domain pack (static, dynamic, oracles)."""

import asyncio
import hashlib
import json
import os
import shutil
import tempfile
import unittest
import uuid
import zipfile
from pathlib import Path

from backend.database import (
    SessionLocal,
    init_db,
    MobileApp,
    MobileComponent,
    MobilePermission,
    MobileSession,
    DomainCoverageCell,
    EvidenceRecord,
    Finding,
)
from backend.evidence_store import verify_evidence
from backend.domain_coverage import ensure_cells
from backend.oracles.registry import verify_finding
from backend.scope_policy import upsert_scope
from backend.tool_provisioner import reset_cache
from backend import mobile_static
from backend.mobile_static import (
    parse_manifest_xml,
    apk_axml_fallback,
    analyze_apk,
    build_plan,
    execute_role,
    scan_secret_files,
)
from backend.mobile_dynamic import run_dynamic
import backend.oracles.mobile_oracle  # noqa: F401  (registers MOBILE oracles)

MANIFEST_XML = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.app"
    android:versionName="1.2.3"
    android:versionCode="12">
    <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="33" />
    <uses-permission android:name="android.permission.INTERNET" />
    <application
        android:label="Example App"
        android:allowBackup="true"
        android:usesCleartextTraffic="true"
        android:debuggable="true"
        android:networkSecurityConfig="@xml/network_security_config">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.VIEW" />
                <category android:name="android.intent.category.DEFAULT" />
                <category android:name="android.intent.category.BROWSABLE" />
                <data android:scheme="myapp" android:host="open" android:pathPrefix="/item" />
            </intent-filter>
        </activity>
        <service android:name=".InternalService" android:exported="false" />
        <receiver android:name=".ExportedReceiver" android:exported="true" />
        <provider
            android:name=".DataProvider"
            android:exported="true"
            android:permission="com.example.app.PROVIDER"
            android:authorities="com.example.app.provider" />
    </application>
</manifest>
"""

NETWORK_SECURITY_XML = """<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="true" />
</network-security-config>
"""

STRINGS_XML = """<?xml version="1.0" encoding="utf-8"?>
<resources>
    <string name="password">password=SuperSecret123</string>
</resources>
"""

RAW_GOOGLE_KEY = "AIzaSyA1234567890abcdefghijklmnopqrstuvw"
RAW_PASSWORD = "SuperSecret123"


def _make_apk(directory: Path) -> Path:
    apk_path = directory / "example.apk"
    with zipfile.ZipFile(apk_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", MANIFEST_XML)
        zf.writestr("assets/config.json", f'{{"api_key": "{RAW_GOOGLE_KEY}"}}')
        zf.writestr("res/values/strings.xml", STRINGS_XML)
        zf.writestr("res/xml/network_security_config.xml", NETWORK_SECURITY_XML)
    return apk_path


class TestMobileDomain(unittest.TestCase):
    def setUp(self):
        os.environ["PROXSYNTH_TOOL_PROVIDER"] = "mock"
        os.environ["PROXSYNTH_LIVE"] = "0"
        reset_cache()
        init_db()
        self.project = f"test_mobile_{uuid.uuid4().hex[:10]}"
        self.campaign = "camp_mobile_test"
        self.db = SessionLocal()
        self._cleanup()
        self.tmpdir = Path(tempfile.mkdtemp(prefix="proxsynth_mobile_"))
        self.apk_path = _make_apk(self.tmpdir)

    def tearDown(self):
        self._cleanup()
        self.db.close()
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _cleanup(self):
        proj = self.project
        ev_ids = [
            r.evidence_id
            for r in self.db.query(EvidenceRecord).filter(EvidenceRecord.project == proj).all()
        ]
        if ev_ids:
            self.db.query(Finding).filter(Finding.evidence_id.in_(ev_ids)).delete(
                synchronize_session=False
            )
        self.db.query(EvidenceRecord).filter(EvidenceRecord.project == proj).delete(
            synchronize_session=False
        )
        self.db.query(MobileSession).filter(MobileSession.project == proj).delete(
            synchronize_session=False
        )
        self.db.query(MobileComponent).filter(MobileComponent.project == proj).delete(
            synchronize_session=False
        )
        self.db.query(MobilePermission).filter(MobilePermission.project == proj).delete(
            synchronize_session=False
        )
        self.db.query(MobileApp).filter(MobileApp.project == proj).delete(
            synchronize_session=False
        )
        self.db.query(DomainCoverageCell).filter(DomainCoverageCell.project == proj).delete(
            synchronize_session=False
        )
        self.db.commit()

    def _findings(self):
        ev_ids = [
            r.evidence_id
            for r in self.db.query(EvidenceRecord).filter(EvidenceRecord.project == self.project).all()
        ]
        if not ev_ids:
            return []
        return self.db.query(Finding).filter(Finding.evidence_id.in_(ev_ids)).all()

    # ------------------------------------------------------------------ tests
    def test_manifest_parse_and_apk_fallback(self):
        parsed = parse_manifest_xml(MANIFEST_XML)
        self.assertEqual(parsed["package"], "com.example.app")
        self.assertEqual(parsed["version_name"], "1.2.3")
        self.assertEqual(parsed["min_sdk"], "24")
        self.assertEqual(parsed["target_sdk"], "33")
        self.assertTrue(parsed["debuggable"])
        self.assertTrue(parsed["allow_backup"])
        self.assertTrue(parsed["uses_cleartext"])
        self.assertIn("android.permission.INTERNET", parsed["uses_permissions"])
        self.assertEqual(parsed["network_security_config"], "@xml/network_security_config")

        comps = {c["name"]: c for c in parsed["components"]}
        self.assertEqual(len(comps), 4)
        main = comps[".MainActivity"]
        self.assertTrue(main["exported"])
        self.assertEqual(main["intent_filters"][0]["actions"], ["android.intent.action.VIEW"])
        self.assertEqual(main["deep_links"], ["myapp://open/item"])
        self.assertFalse(comps[".InternalService"]["exported"])
        self.assertTrue(comps[".ExportedReceiver"]["exported"])
        self.assertEqual(comps[".ExportedReceiver"]["permission"], "")
        self.assertEqual(comps[".DataProvider"]["permission"], "com.example.app.PROVIDER")

        fallback = apk_axml_fallback(str(self.apk_path))
        self.assertEqual(fallback["package"], "com.example.app")
        self.assertEqual(fallback["version_name"], "1.2.3")
        self.assertIn("myapp://open/item", fallback["deep_links"])
        self.assertEqual(len(fallback["components"]), 4)

    def test_analyze_apk_persists_entities_findings_and_cells(self):
        res = analyze_apk(str(self.apk_path), self.project, self.campaign)
        self.db.expire_all()
        self.assertEqual(res["status"], "ok", res)
        self.assertEqual(res["package"], "com.example.app")
        expected_sha = hashlib.sha256(self.apk_path.read_bytes()).hexdigest()
        self.assertEqual(res["sha256"], expected_sha)

        app = (
            self.db.query(MobileApp)
            .filter(MobileApp.project == self.project, MobileApp.package == "com.example.app")
            .first()
        )
        self.assertIsNotNone(app)
        self.assertEqual(app.sha256, expected_sha)
        self.assertTrue(app.debuggable)
        self.assertTrue(app.allow_backup)
        self.assertTrue(app.uses_cleartext)
        self.assertEqual(app.version, "1.2.3")
        self.assertEqual(app.min_sdk, "24")
        self.assertEqual(app.target_sdk, "33")

        comps = self.db.query(MobileComponent).filter(MobileComponent.app_id == app.id).all()
        self.assertEqual(len(comps), 4)
        perms = self.db.query(MobilePermission).filter(MobilePermission.app_id == app.id).all()
        self.assertIn("android.permission.INTERNET", [p.name for p in perms])

        findings = self._findings()
        cats = {f.category for f in findings}
        required = {
            "EXPORTED_COMPONENT", "DEEP_LINK", "ALLOW_BACKUP",
            "CLEARTEXT_TRAFFIC", "NETWORK_SECURITY_CONFIG", "HARDCODED_SECRET",
            "ROOT_TAMPER_DETECTION",
        }
        self.assertTrue(required.issubset(cats), f"missing={required - cats}")
        self.assertTrue(all(f.platform == "MOBILE" for f in findings))
        self.assertTrue(all(f.control_ref for f in findings))

        for f in findings:
            ev_check = verify_evidence(f.evidence_id)
            self.assertTrue(ev_check["valid"], f"invalid evidence for {f.category}: {ev_check}")
            verdict = verify_finding(finding_id=f.id)
            self.assertEqual(verdict["verdict"], "VERIFIED",
                             f"{f.category}: {verdict}")
            self.db.expire_all()
            refreshed = self.db.query(Finding).filter(Finding.id == f.id).first()
            self.assertIn(refreshed.verification_status,
                          ("VERIFIED_BY_ORACLE", "VERIFIED"))

        # Raw secrets must never be stored in findings or evidence records
        secret_findings = [f for f in findings if f.category == "HARDCODED_SECRET"]
        self.assertGreaterEqual(len(secret_findings), 2)
        for sf in secret_findings:
            blob = f"{sf.title}\n{sf.evidence}\n{sf.description}"
            self.assertNotIn(RAW_GOOGLE_KEY, blob)
            self.assertNotIn(RAW_PASSWORD, blob)
            self.assertIn("...", blob)
            ev_rec = (
                self.db.query(EvidenceRecord)
                .filter(EvidenceRecord.evidence_id == sf.evidence_id)
                .first()
            )
            self.assertNotIn(RAW_GOOGLE_KEY, ev_rec.summary_json or "")
            self.assertNotIn(RAW_PASSWORD, ev_rec.summary_json or "")
            self.assertNotIn(RAW_GOOGLE_KEY, ev_rec.raw_excerpt or "")
            self.assertNotIn(RAW_PASSWORD, ev_rec.raw_excerpt or "")
            if ev_rec.path and os.path.isfile(ev_rec.path):
                stored = Path(ev_rec.path).read_text(encoding="utf-8", errors="replace")
                self.assertNotIn(RAW_GOOGLE_KEY, stored)
                self.assertNotIn(RAW_PASSWORD, stored)

        # Direct helper also redacts
        hits = scan_secret_files({"a.txt": "password=TopSecretValue99"})
        self.assertTrue(hits)
        self.assertNotIn("TopSecretValue99", json.dumps(hits))

        # Cells: all 13 seeded, finding categories VULNERABLE
        cells = (
            self.db.query(DomainCoverageCell)
            .filter(
                DomainCoverageCell.project == self.project,
                DomainCoverageCell.domain == "MOBILE",
                DomainCoverageCell.target_id == "com.example.app",
            )
            .all()
        )
        self.assertEqual(len(cells), 13)
        cell_map = {c.category: c for c in cells}
        for cat in required:
            self.assertEqual(cell_map[cat].status, "VULNERABLE", cat)
            self.assertTrue(cell_map[cat].evidence_id)
        self.assertEqual(cell_map["PENDING_INTENT"].status, "UNTESTED")
        self.assertIn(cell_map["EXPORTED_COMPONENT"].std_control, ("MASVS-PLATFORM-1 / MSTG-PLATFORM-1",))

    def test_analyze_fixture_crypto_and_webview(self):
        fixture = {
            "package": "com.example.fixture",
            "manifest": parse_manifest_xml(MANIFEST_XML.replace("com.example.app", "com.example.fixture")),
            "files": {
                "assets/app.js": (
                    "Cipher.getInstance('AES/ECB/PKCS5Padding');"
                    "webView.addJavascriptInterface(bridge, 'Android');"
                    "webView.setJavaScriptEnabled(true);"
                ),
                "lib/arm64-v8a/libnative.so#strings": "MD5 SHA-1 DES ECB",
            },
        }
        res = analyze_apk("", self.project, self.campaign, fixture=fixture)
        self.assertEqual(res["status"], "ok", res)
        cats = {f["category"] for f in res["findings"]}
        self.assertIn("CRYPTO_MISUSE", cats)
        self.assertIn("WEBVIEW_CONFIG", cats)
        for f in res["findings"]:
            if f["category"] in ("CRYPTO_MISUSE", "WEBVIEW_CONFIG"):
                self.assertEqual(
                    verify_finding(finding_id=f["id"])["verdict"], "VERIFIED", f["category"]
                )

    def test_build_plan_seeds_cells_and_roles(self):
        specs = build_plan(self.project, self.campaign, str(self.apk_path))
        roles = [s["role"] for s in specs]
        self.assertEqual(
            roles,
            [
                "mobile:static_manifest",
                "mobile:secret_scan",
                "mobile:crypto_audit",
                "mobile:webview",
                "mobile:dynamic_component",
                "mobile:network_capture",
            ],
        )
        self.assertEqual(len({s["dedupe_key"] for s in specs}), len(specs))
        for s in specs:
            self.assertEqual(s["inputs"]["package"], "com.example.app")

        cells = (
            self.db.query(DomainCoverageCell)
            .filter(
                DomainCoverageCell.project == self.project,
                DomainCoverageCell.domain == "MOBILE",
                DomainCoverageCell.target_id == "com.example.app",
            )
            .all()
        )
        self.assertEqual(len(cells), 13)

        # Live package target (no path on disk) still creates a dummy app + cells
        specs_live = build_plan(self.project, self.campaign, "mobile://com.example.live")
        self.assertTrue(any(s["role"] == "mobile:dynamic_component" for s in specs_live))
        dummy = (
            self.db.query(MobileApp)
            .filter(MobileApp.project == self.project, MobileApp.package == "com.example.live")
            .first()
        )
        self.assertIsNotNone(dummy)
        ensure_cells(self.project, self.campaign, "MOBILE", "com.example.live", target_kind="app")

    def test_scope_policy_blocks_non_allowlisted_package(self):
        scope_project = f"test_mobile_scope_{uuid.uuid4().hex[:8]}"
        try:
            upsert_scope(scope_project, allowed_packages=["com.allowed.app"])
            res = analyze_apk(str(self.apk_path), scope_project, self.campaign)
            self.assertEqual(res["status"], "OUT_OF_SCOPE")
            self.assertIn("OUT_OF_SCOPE", res["reason"])
            self.db.expire_all()
            stored = (
                self.db.query(MobileApp)
                .filter(MobileApp.project == scope_project)
                .all()
            )
            self.assertEqual(stored, [])
        finally:
            self.db.query(MobileApp).filter(MobileApp.project == scope_project).delete(
                synchronize_session=False
            )
            self.db.query(DomainCoverageCell).filter(
                DomainCoverageCell.project == scope_project
            ).delete(synchronize_session=False)
            from backend.database import EngagementScope
            self.db.query(EngagementScope).filter(
                EngagementScope.project == scope_project
            ).delete(synchronize_session=False)
            self.db.commit()

    def test_dynamic_fixture_deeplink_and_device_allowlist(self):
        upsert_scope(self.project, device_serials=["emulator-5554"])
        fixture = {
            "devices": ["emulator-5554"],
            "am_start_output": (
                "Starting: Intent { act=android.intent.action.VIEW dat=myapp://open/item }\n"
                "Status: ok"
            ),
            "logcat": "I/Net: GET http://api.example.com/data 200",
            "content_query": "Row: 0 _id=1 token=abc",
            "frida_output": "Java.perform hooked exported activity .MainActivity",
            "intent_redirect": True,
            "screenshot_path": "",
        }
        res = run_dynamic(
            self.project, "com.example.app",
            deeplink="myapp://open/item", serial="emulator-5554",
            campaign_id=self.campaign, fixture=fixture,
        )
        self.assertEqual(res["status"], "ok", res)
        self.assertTrue(res["evidence_id"])
        cats = {f["category"] for f in res["findings"]}
        for cat in ("DEEPLINK_EXPLOIT", "EXPORTED_COMPONENT", "INSECURE_STORAGE",
                    "INTENT_REDIRECT", "CLEARTEXT_TRAFFIC"):
            self.assertIn(cat, cats)

        self.assertTrue(verify_evidence(res["evidence_id"])["valid"])
        for f in res["findings"]:
            self.assertTrue(verify_evidence(f["evidence_id"])["valid"])
            self.assertEqual(verify_finding(finding_id=f["id"])["verdict"], "VERIFIED",
                             f"{f['category']}: {f}")
        self.db.expire_all()
        sessions = (
            self.db.query(MobileSession)
            .filter(MobileSession.project == self.project,
                    MobileSession.device_serial == "emulator-5554")
            .all()
        )
        self.assertEqual(len(sessions), 1)
        # cells updated to VULNERABLE
        cell = (
            self.db.query(DomainCoverageCell)
            .filter(
                DomainCoverageCell.project == self.project,
                DomainCoverageCell.domain == "MOBILE",
                DomainCoverageCell.target_id == "com.example.app",
                DomainCoverageCell.category == "DEEPLINK_EXPLOIT",
            )
            .first()
        )
        self.assertIsNotNone(cell)
        self.assertEqual(cell.status, "VULNERABLE")

        # Non-allowlisted serial is rejected (explicit serial + fixture device)
        bad = run_dynamic(
            self.project, "com.example.app",
            serial="emulator-9999",
            fixture={"devices": ["emulator-9999"], "am_start_output": "Status: ok"},
        )
        self.assertEqual(bad["status"], "OUT_OF_SCOPE")
        bad2 = run_dynamic(
            self.project, "com.example.app",
            fixture={"devices": ["emulator-9999"], "am_start_output": "Status: ok"},
        )
        self.assertEqual(bad2["status"], "OUT_OF_SCOPE")

        # Offline without fixture never touches device/network
        off = run_dynamic(self.project, "com.example.app", serial="emulator-5554")
        self.assertEqual(off["status"], "SKIPPED_OFFLINE")

    def test_execute_role_static_manifest_offline(self):
        out = asyncio.run(
            execute_role(
                "mobile:static_manifest",
                {"app_path": str(self.apk_path)},
                self.project,
                self.campaign,
            )
        )
        self.assertEqual(out["status"], "ok", out)
        self.assertEqual(out["package"], "com.example.app")
        self.assertEqual(out["role"], "mobile:static_manifest")
        bool_findings = {f["category"] for f in out["findings"]}
        self.assertIn("EXPORTED_COMPONENT", bool_findings)
        self.assertIn("HARDCODED_SECRET", bool_findings)


if __name__ == "__main__":
    unittest.main()
