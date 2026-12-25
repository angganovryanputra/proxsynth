"""Tests for bug bounty program scope importer, duplicate detection, reports, API and UI."""

from __future__ import annotations

import asyncio
import json
import re
import sqlite3
import unittest
import urllib.parse
import uuid
from pathlib import Path

from fastapi.testclient import TestClient

import backend.app as app_module
from backend import bounty_program as bp
from backend import database as dbmod
from backend import scope_policy
from backend.database import (
    BountyProgram,
    EngagementAuditLog,
    EngagementScope,
    EvidenceRecord,
    Finding,
    HttpLog,
    Project,
    SessionLocal,
    TargetAsset,
    TargetEndpoint,
    TargetService,
)
from backend.intercept_manager import async_check_scope, check_scope, invalidate_scope_cache

ROOT = Path(__file__).resolve().parents[1]
FRONTEND = ROOT / "frontend"
INDEX_HTML = FRONTEND / "index.html"
BOUNTY_JS = FRONTEND / "js" / "bounty_ui.js"
SCOPE_JS = FRONTEND / "js" / "views" / "scope.js"

_PREFIX = "bnt-"


def _unique(label: str = "t") -> str:
    return f"{_PREFIX}{label}-{uuid.uuid4().hex[:8]}".lower()


def _cleanup() -> None:
    db = SessionLocal()
    try:
        like = _PREFIX + "%"
        log_ids = [r[0] for r in db.query(HttpLog.id).filter(HttpLog.project.like(like)).all()]
        if log_ids:
            db.query(Finding).filter(Finding.log_id.in_(log_ids)).delete(synchronize_session=False)
        db.query(Finding).filter(Finding.project.like(like)).delete(synchronize_session=False)
        ev_ids = [r[0] for r in db.query(EvidenceRecord.evidence_id).filter(EvidenceRecord.project.like(like)).all()]
        if ev_ids:
            db.query(Finding).filter(Finding.evidence_id.in_(ev_ids)).delete(synchronize_session=False)
        for model, col in (
            (BountyProgram, BountyProgram.project),
            (EngagementAuditLog, EngagementAuditLog.project),
            (EngagementScope, EngagementScope.project),
            (EvidenceRecord, EvidenceRecord.project),
            (HttpLog, HttpLog.project),
        ):
            db.query(model).filter(col.like(like)).delete(synchronize_session=False)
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
    invalidate_scope_cache()


def _make_project(name: str, *, strict: bool = False, allow_internal: bool = True) -> None:
    db = SessionLocal()
    try:
        db.add(Project(
            name=name,
            description="bounty program test",
            scope_enabled=False,
            allowed_hosts=json.dumps(["*"]),
            blocked_patterns=json.dumps([]),
            allow_internal_networks=allow_internal,
            verify_ssl=False,
            strict_mode=strict,
            lab_permissive=not strict,
        ))
        db.commit()
    finally:
        db.close()


def _add_log(project: str, url: str, path: str = "", method: str = "GET") -> int:
    parsed = urllib.parse.urlparse(url)
    db = SessionLocal()
    try:
        log = HttpLog(
            project=project,
            method=method,
            url=url,
            host=parsed.hostname or "",
            path=path or parsed.path or "/",
            status_code=200,
            request_headers="{}",
            response_headers="{}",
            response_body="",
            request_body="",
        )
        db.add(log)
        db.commit()
        db.refresh(log)
        return log.id
    finally:
        db.close()


def _add_finding(
    project: str,
    title: str,
    category: str,
    *,
    severity: str = "HIGH",
    url: str | None = None,
    path: str = "",
    evidence: str = "",
    evidence_id: str | None = None,
    description: str = "",
    remediation: str = "",
    verification_status: str = "VERIFIED_BY_ORACLE",
    control_ref: str = "",
    mitre: str = "",
    with_log: bool = True,
    set_project_col: bool = True,
) -> int:
    log_id = None
    if url is not None and with_log:
        log_id = _add_log(project, url, path=path)
    db = SessionLocal()
    try:
        finding = Finding(
            log_id=log_id,
            evidence_id=evidence_id,
            project=project if set_project_col else "",
            title=title,
            severity=severity.upper(),
            category=category,
            evidence=evidence,
            description=description,
            remediation=remediation,
            verification_status=verification_status,
            oracle_name="ORACLE" if verification_status == "VERIFIED_BY_ORACLE" else "MANUAL_OPERATOR",
            control_ref=control_ref,
            mitre_attack_id=mitre,
        )
        db.add(finding)
        db.commit()
        db.refresh(finding)
        return finding.id
    finally:
        db.close()


class BountyProgramParsingTests(unittest.TestCase):
    def test_parse_hackerone_csv_eligible_wildcards_cidr_ports_packages(self):
        csv_text = "\n".join([
            "asset_identifier,asset_type,eligible_for_submission,title,identifier",
            "https://app.example.com/api/handler,URL,true,Acme App,1",
            "*.example.com,WILDCARD,true,Acme Wildcard,2",
            "10.20.0.0/24,CIDR,true,Internal Range,3",
            "10.20.0.5,IP_ADDRESS,true,Bastion,4",
            "https://portal.example.com:8443/admin,URL,true,Admin Portal,5",
            "com.example.mobile,ANDROID,true,Android App,6",
            f"sha256:{'a' * 64},FIRMWARE,true,Firmware Build,7",
            "*.out.example.com,WILDCARD,false,Legacy Wildcard,8",
            "https://legacy.example.com/old,URL,ineligible,Legacy App,9",
        ])
        parsed = bp.parse_program_scope(csv_text, filename="hackerone-acme-scope.csv")
        self.assertEqual(parsed["platform"], "hackerone")
        self.assertEqual(parsed["program_name"], "acme")
        self.assertEqual(len(parsed["in_scope"]), 7)
        self.assertEqual(len(parsed["out_of_scope"]), 2)
        norm = parsed["normalized"]
        self.assertIn("app.example.com", norm["domains"])
        self.assertIn("portal.example.com", norm["domains"])
        self.assertEqual(norm["wildcards"], ["*.example.com"])
        self.assertEqual(norm["cidrs"], ["10.20.0.0/24"])
        self.assertEqual(norm["ips"], ["10.20.0.5"])
        self.assertEqual(norm["ports"], [8443])
        self.assertEqual(norm["packages"], ["com.example.mobile"])
        self.assertEqual(norm["firmware_hashes"], ["a" * 64])
        self.assertEqual(len(norm["urls"]), 2)
        self.assertIn("https://portal.example.com:8443/admin", norm["urls"])
        out = parsed["out_normalized"]
        self.assertEqual(out["wildcards"], ["*.out.example.com"])
        self.assertIn("https://legacy.example.com/old", out["urls"])
        self.assertEqual(parsed["unsupported"], [])

        # Program name falls back to the CSV title column when filename has no program name.
        tiny = "asset_identifier,asset_type,eligible_for_submission,title\napi.example.com,URL,true,Acme Program\n"
        parsed2 = bp.parse_program_scope(tiny, filename="hackerone-scope.csv")
        self.assertEqual(parsed2["program_name"], "Acme Program")

    def test_parse_bugcrowd_json(self):
        data = {
            "program": {"name": "Acme Bounty", "url": "https://bugcrowd.com/acme"},
            "targets": [
                {"name": "*.acme.test", "category": "website", "inScope": True},
                {"name": "https://api.acme.test/v2", "category": "api", "inScope": True},
                {"name": "com.acme.app", "category": "android", "inScope": True},
                {"name": "old.acme.test", "category": "website", "inScope": False},
                {"name": "198.51.100.0/24", "category": "network", "inScope": True},
            ],
        }
        parsed = bp.parse_program_scope(data, filename="bugcrowd-acme.json")
        self.assertEqual(parsed["platform"], "bugcrowd")
        self.assertEqual(parsed["program_name"], "Acme Bounty")
        self.assertEqual(parsed["program_url"], "https://bugcrowd.com/acme")
        norm = parsed["normalized"]
        self.assertEqual(norm["wildcards"], ["*.acme.test"])
        self.assertIn("api.acme.test", norm["domains"])
        self.assertEqual(norm["packages"], ["com.acme.app"])
        self.assertEqual(norm["cidrs"], ["198.51.100.0/24"])
        self.assertIn("https://api.acme.test/v2", norm["urls"])
        self.assertEqual(parsed["out_normalized"]["domains"], ["old.acme.test"])

    def test_parse_yeswehack_json(self):
        data = {
            "program": {"name": "YWH Program", "url": "https://yeswehack.com/programs/ywh"},
            "scopes": [
                {"asset": "web.ywh.test", "type": "web-application", "in_scope": True},
                {"asset": "billing.ywh.test", "type": "web-application", "in_scope": False},
                {"asset": "10.30.0.0/16", "type": "ip-range", "in_scope": True},
                {"asset": "https://play.google.com/store/apps/details?id=com.ywh.game",
                 "type": "mobile", "in_scope": True},
            ],
            "out_of_scope": [{"asset": "blog.ywh.test", "type": "web-application"}],
        }
        parsed = bp.parse_program_scope(data, platform="yeswehack")
        self.assertEqual(parsed["platform"], "yeswehack")
        self.assertEqual(parsed["program_name"], "YWH Program")
        self.assertEqual(parsed["program_url"], "https://yeswehack.com/programs/ywh")
        norm = parsed["normalized"]
        self.assertIn("web.ywh.test", norm["domains"])
        self.assertEqual(norm["cidrs"], ["10.30.0.0/16"])
        self.assertEqual(norm["packages"], ["com.ywh.game"])
        out = parsed["out_normalized"]
        self.assertIn("billing.ywh.test", out["domains"])
        self.assertIn("blog.ywh.test", out["domains"])

    def test_parse_generic_text_sections_and_prefixes(self):
        text = "\n".join([
            "# comment",
            "[in_scope]",
            "example.test",
            "*.wild.example.test",
            "!excluded.example.test",
            "- https://www.example.test/legacy",
            "[out_of_scope]",
            "secret.example.test",
            "https://app.example.test/admin",
        ])
        parsed = bp.parse_program_scope(text)
        self.assertEqual(parsed["platform"], "generic")
        norm = parsed["normalized"]
        self.assertEqual(norm["domains"], ["example.test"])
        self.assertEqual(norm["wildcards"], ["*.wild.example.test"])
        out = parsed["out_normalized"]
        self.assertIn("excluded.example.test", out["domains"])
        self.assertIn("secret.example.test", out["domains"])
        self.assertIn("https://www.example.test/legacy", out["urls"])
        self.assertIn("https://app.example.test/admin", out["urls"])
        self.assertNotIn("https://app.example.test/admin", out["domains"])

    def test_parse_generic_dict_flags_and_platform_detection(self):
        data = {
            "program_name": "Generic Prog",
            "program_url": "https://example.com/prog",
            "in_scope": [
                {"target": "api.generic.test", "type": "domain"},
                "https://www.generic.test/path",
                {"asset": "legacy.generic.test", "eligible": False},
                {"asset": "com.generic.app", "type": "android"},
                {"asset": "10.9.9.0/24", "type": "cidr"},
            ],
            "out_of_scope": ["billing.generic.test", {"asset": "old.generic.test", "in_scope": False}],
        }
        parsed = bp.parse_program_scope(data)
        self.assertEqual(parsed["platform"], "generic")
        self.assertEqual(parsed["program_name"], "Generic Prog")
        self.assertEqual(parsed["program_url"], "https://example.com/prog")
        self.assertEqual(len(parsed["in_scope"]), 4)
        self.assertEqual(len(parsed["out_of_scope"]), 3)
        norm = parsed["normalized"]
        self.assertEqual(norm["domains"], ["api.generic.test", "www.generic.test"])
        self.assertEqual(norm["packages"], ["com.generic.app"])
        self.assertEqual(norm["cidrs"], ["10.9.9.0/24"])
        out = parsed["out_normalized"]
        self.assertEqual(out["domains"], ["legacy.generic.test", "billing.generic.test", "old.generic.test"])

        self.assertEqual(bp.normalize_platform("auto", "", "asset_identifier,asset_type\nx,URL"), "hackerone")
        self.assertEqual(bp.normalize_platform("auto", "bugcrowd-x.json"), "bugcrowd")
        self.assertEqual(bp.normalize_platform("auto", "yeswehack-x.json"), "yeswehack")
        self.assertEqual(bp.normalize_platform("hackerone", "bugcrowd-x.json"), "hackerone")
        self.assertEqual(bp.normalize_platform("auto", "random.txt", "plain lines"), "generic")
        self.assertEqual(bp.normalize_platform("auto", "", {"attributes": {}, "targets": []}), "hackerone")
        self.assertEqual(bp.normalize_platform("auto", "", {"inScope": []}), "bugcrowd")
        self.assertEqual(bp.normalize_platform("auto", "", {"scopes": []}), "yeswehack")
        self.assertEqual(bp.normalize_platform("auto", "", {"scope": [{"asset": "a.test", "in_scope": True}]}), "yeswehack")

    def test_classify_scope_entry_variants(self):
        wildcard = bp.classify_scope_entry("*.Example.COM")
        self.assertEqual(wildcard["kind"], "domain")
        self.assertEqual(wildcard["value"], "example.com")
        self.assertTrue(wildcard["wildcard"])

        dotted = bp.classify_scope_entry(".example.com")
        self.assertEqual(dotted["kind"], "domain")
        self.assertEqual(dotted["value"], "example.com")
        self.assertTrue(dotted["wildcard"])

        url = bp.classify_scope_entry("https://api.example.com:8443/admin/x")
        self.assertEqual(url["kind"], "url")
        self.assertEqual(url["domain"], "api.example.com")
        self.assertEqual(url["port"], 8443)
        self.assertEqual(url["path"], "/admin/x")
        self.assertTrue(url["non_root_path"])
        self.assertEqual(url["netloc"], "api.example.com:8443")

        root_url = bp.classify_scope_entry("https://example.com:443/")
        self.assertEqual(root_url["kind"], "url")
        self.assertIsNone(root_url["port"])
        self.assertFalse(root_url["non_root_path"])

        cidr = bp.classify_scope_entry("10.0.0.0/24")
        self.assertEqual(cidr["kind"], "cidr")
        self.assertEqual(cidr["value"], "10.0.0.0/24")

        single_ip = bp.classify_scope_entry("10.0.0.10")
        self.assertEqual(single_ip["kind"], "cidr")
        self.assertEqual(single_ip["value"], "10.0.0.10/32")

        host_port = bp.classify_scope_entry("app.example.com:8080")
        self.assertEqual(host_port["kind"], "domain")
        self.assertEqual(host_port["port"], 8080)

        play = bp.classify_scope_entry("https://play.google.com/store/apps/details?id=com.example.game")
        self.assertEqual(play["kind"], "package")
        self.assertEqual(play["value"], "com.example.game")

        android = bp.classify_scope_entry({"asset": "com.example.app", "type": "android"})
        self.assertEqual(android["kind"], "package")
        self.assertEqual(android["value"], "com.example.app")

        ios = bp.classify_scope_entry({"asset": "https://apps.apple.com/us/app/foo/id123456789", "type": "ios"})
        self.assertEqual(ios["kind"], "package")
        self.assertEqual(ios["value"], "id123456789")

        fw = bp.classify_scope_entry({"asset_identifier": f"sha256:{'c' * 64}", "asset_type": "FIRMWARE"})
        self.assertEqual(fw["kind"], "firmware_hash")
        self.assertEqual(fw["value"], "c" * 64)

        fw_bad = bp.classify_scope_entry({"asset": "router-firmware-v2", "type": "firmware"})
        self.assertEqual(fw_bad["kind"], "unsupported")

        src = bp.classify_scope_entry({"asset": "internal.corp", "type": "source_code"})
        self.assertEqual(src["kind"], "unsupported")

        bad = bp.classify_scope_entry("not a host")
        self.assertEqual(bad["kind"], "unsupported")
        empty = bp.classify_scope_entry("")
        self.assertEqual(empty["kind"], "unsupported")

    def test_csv_bom_blank_lines_and_comments(self):
        h1_csv = (
            "\ufeff\n\n"
            "asset_identifier,asset_type,eligible_for_submission,title\n"
            "\n"
            "# comment between header and rows\n"
            "\n"
            "api.example.com,URL,true,App\n"
            "10.9.0.0/24,CIDR,false,Out Range\n"
        )
        parsed = bp.parse_program_scope(h1_csv, filename="hackerone-bom.csv")
        self.assertEqual(parsed["platform"], "hackerone")
        self.assertEqual(parsed["normalized"]["domains"], ["api.example.com"])
        self.assertEqual(parsed["out_normalized"]["cidrs"], ["10.9.0.0/24"])
        self.assertEqual(len(parsed["in_scope"]), 1)
        self.assertEqual(len(parsed["out_of_scope"]), 1)
        self.assertEqual(parsed["unsupported"], [])

        # BOM directly attached to the first header cell.
        csv_bom_header = (
            "\ufeffasset_identifier,asset_type,eligible_for_submission,title\n"
            "api.example.org,URL,true,App\n"
        )
        p2 = bp.parse_program_scope(csv_bom_header, filename="hackerone-bom2.csv")
        self.assertEqual(p2["normalized"]["domains"], ["api.example.org"])
        self.assertEqual(p2["unsupported"], [])

        # Generic CSV with BOM + blank lines + comment.
        generic_csv = (
            "\ufeff\n\n"
            "scope,asset,type,eligible\n"
            "\n# comment\n\n"
            "in,api.generic.test,domain,true\n"
            "out,old.generic.test,domain,false\n"
        )
        p3 = bp.parse_program_scope(generic_csv)
        self.assertEqual(p3["platform"], "generic")
        self.assertEqual(p3["normalized"]["domains"], ["api.generic.test"])
        self.assertEqual(p3["out_normalized"]["domains"], ["old.generic.test"])
        self.assertEqual(p3["unsupported"], [])

    def test_asset_types_app_ids_and_other(self):
        cases = [
            ({"asset_identifier": "com.example.game", "asset_type": "GOOGLE_PLAY_APP_ID"}, "com.example.game"),
            ({"asset_identifier": "id123456789", "asset_type": "APPLE_STORE_APP_ID"}, "id123456789"),
            ({"asset_identifier": "com.example.other", "asset_type": "app"}, "com.example.other"),
            ({"asset_identifier": "com.example.pkg", "asset_type": "package"}, "com.example.pkg"),
            ({"asset_identifier": "com.example.gp", "asset_type": "google_play"}, "com.example.gp"),
            ({"asset_identifier": "com.example.as", "asset_type": "apple_store"}, "com.example.as"),
            ({"asset_identifier": "com.example.a", "asset_type": "android"}, "com.example.a"),
            ({"asset_identifier": "com.example.i", "asset_type": "ios"}, "com.example.i"),
        ]
        for entry, expected in cases:
            classified = bp.classify_scope_entry(entry)
            self.assertEqual(classified["kind"], "package", entry)
            self.assertEqual(classified["value"], expected, entry)

        other = bp.classify_scope_entry({"asset_identifier": "other-asset", "asset_type": "OTHER"})
        self.assertEqual(other["kind"], "unsupported")
        self.assertIn("other", other["reason"])

        csv_text = "\n".join([
            "asset_identifier,asset_type,eligible_for_submission,title",
            "com.example.game,GOOGLE_PLAY_APP_ID,true,Game",
            "id123456789,APPLE_STORE_APP_ID,true,Apple",
            "other-asset,OTHER,true,Other",
        ])
        parsed = bp.parse_program_scope(csv_text, platform="hackerone")
        self.assertEqual(parsed["normalized"]["packages"], ["com.example.game", "id123456789"])
        self.assertEqual(parsed["normalized"]["domains"], [])
        self.assertEqual(len(parsed["unsupported"]), 1)
        self.assertEqual(parsed["unsupported"][0]["value"], "other-asset")
        self.assertEqual(parsed["unsupported"][0]["reason"], "unsupported_asset_type:other")

    def test_yeswehack_scope_key_list_and_dict(self):
        cases = [
            ({"scope": [{"asset": "list.ywh.test", "type": "web-application"}]}, "list.ywh.test"),
            ({"scope": {"asset": "dict.ywh.test", "type": "web-application", "in_scope": True}}, "dict.ywh.test"),
            ({"scope": {"web": {
                "in_scope": [{"asset": "nested.ywh.test", "type": "web-application"}],
                "out_of_scope": [{"asset": "out.ywh.test", "type": "web-application"}],
            }}}, "nested.ywh.test"),
        ]
        for data, expected in cases:
            parsed = bp.parse_program_scope(data, platform="auto")
            self.assertEqual(parsed["platform"], "yeswehack", data)
            self.assertIn(expected, parsed["normalized"]["domains"], data)
            self.assertFalse(any(u.get("reason") == "empty_value" for u in parsed["unsupported"]), parsed["unsupported"])
        self.assertEqual(parsed["out_normalized"]["domains"], ["out.ywh.test"])

    def test_nested_scope_flag_inversion_and_metadata_as_asset(self):
        # Probe 1: in_scope false / out_of_scope true / eligible false must go out-of-scope.
        p1 = bp.parse_program_scope({
            "scopes": [{"scope": "out.example.com", "type": "web", "in_scope": False}],
        })
        self.assertEqual(p1["normalized"]["domains"], [])
        self.assertEqual(p1["out_normalized"]["domains"], ["out.example.com"])
        self.assertEqual(len(p1["in_scope"]), 0)
        self.assertEqual(len(p1["out_of_scope"]), 1)

        p1b = bp.parse_program_scope({
            "scopes": [{"scope": "out2.example.com", "type": "web", "out_of_scope": True}],
        }, platform="yeswehack")
        self.assertEqual(p1b["normalized"]["domains"], [])
        self.assertEqual(p1b["out_normalized"]["domains"], ["out2.example.com"])

        p1c = bp.parse_program_scope({
            "scopes": [{"scope": "inelig.example.com", "type": "web", "eligible_for_submission": False}],
        })
        self.assertEqual(p1c["normalized"]["domains"], [])
        self.assertEqual(p1c["out_normalized"]["domains"], ["inelig.example.com"])

        # Probe 2: scope_type metadata must never become an asset/domain.
        for data, label in (
            ({"scope": "x.example.com", "scope_type": "web"}, "flat"),
            ({"scopes": [{"scope": "x.example.com", "scope_type": "web"}]}, "scopes-list"),
            ({"scope": {"scope": "x.example.com", "scope_type": "web"}}, "nested-scope"),
        ):
            parsed = bp.parse_program_scope(data, platform="auto")
            self.assertEqual(parsed["normalized"]["domains"], ["x.example.com"], label)
            self.assertNotIn("web", parsed["normalized"]["domains"], label)
            self.assertNotIn("web.example.com", parsed["normalized"]["domains"], label)
            self.assertFalse(any(u.get("value") == "web" for u in parsed["unsupported"]), label)

        # Probe 3: multiline strings inside out_of_scope containers stay out-of-scope.
        p3 = bp.parse_program_scope({
            "scope": {
                "in_scope": "a.test\nb.test",
                "out_of_scope": "c.test\nd.test",
            },
        }, platform="yeswehack")
        self.assertEqual(p3["normalized"]["domains"], ["a.test", "b.test"])
        self.assertEqual(p3["out_normalized"]["domains"], ["c.test", "d.test"])
        self.assertEqual(p3["unsupported"], [])

        # Generic top-level multiline strings also honor in/out mode.
        pg = bp.parse_program_scope({
            "in_scope": "a.generic.test\nb.generic.test",
            "out_of_scope": "c.generic.test\nd.generic.test",
        })
        self.assertEqual(pg["normalized"]["domains"], ["a.generic.test", "b.generic.test"])
        self.assertEqual(pg["out_normalized"]["domains"], ["c.generic.test", "d.generic.test"])

        # Bugcrowd targets + nested out-of-scope multiline string.
        pb = bp.parse_program_scope({
            "targets": [
                {"name": "in.bc.test", "category": "website", "inScope": True},
                {"name": "out.bc.test", "category": "website", "inScope": False},
            ],
            "scope": {"out_of_scope": "x.bc.test\ny.bc.test"},
        }, platform="bugcrowd")
        self.assertIn("in.bc.test", pb["normalized"]["domains"])
        self.assertEqual(pb["out_normalized"]["domains"], ["out.bc.test", "x.bc.test", "y.bc.test"])

        # Boolean flags on a container without an asset key are honored before recursion.
        pf = bp.parse_program_scope({
            "scopes": [{"in_scope": False, "targets": ["flagged-out.test"]}],
        })
        self.assertEqual(pf["normalized"]["domains"], [])
        self.assertIn("flagged-out.test", pf["out_normalized"]["domains"])

    def test_generic_text_unknown_brackets_fall_back(self):
        text = "[IN SCOPE]\nexample.test\n[weird]\nsecond.test\nexample.org\n"
        parsed = bp.parse_program_scope(text)
        self.assertEqual(parsed["platform"], "generic")
        self.assertEqual(parsed["normalized"]["domains"], ["example.test", "second.test", "example.org"])
        self.assertIn("[IN SCOPE]", parsed["in_scope"])
        self.assertIn("[weird]", parsed["in_scope"])
        self.assertFalse(any(u.get("value") in ("[IN SCOPE]", "[weird]") and u.get("reason") == "empty_value" for u in parsed["unsupported"]))

    def test_invalid_cidr_not_allowed_host(self):
        bad = bp.classify_scope_entry("1.2.3.4/33")
        self.assertEqual(bad["kind"], "unsupported")
        self.assertEqual(bad["reason"], "invalid_cidr")
        bad_typed = bp.classify_scope_entry({"asset": "1.2.3.4/33", "type": "CIDR"})
        self.assertEqual(bad_typed["kind"], "unsupported")
        parsed = bp.parse_program_scope({"in_scope": ["1.2.3.4/33"]})
        self.assertEqual(parsed["normalized"]["domains"], [])
        self.assertEqual(parsed["normalized"]["ips"], [])
        self.assertEqual(parsed["normalized"]["cidrs"], [])
        self.assertEqual(parsed["normalized"]["urls"], [])
        self.assertEqual(len(parsed["unsupported"]), 1)
        self.assertEqual(parsed["unsupported"][0]["reason"], "invalid_cidr")
        # Regular URL/path values are unaffected.
        good = bp.classify_scope_entry("https://example.com/path")
        self.assertEqual(good["kind"], "url")
        self.assertEqual(good["path"], "/path")

    def test_parse_invalid_inputs_raise(self):
        with self.assertRaises(ValueError):
            bp.parse_program_scope("")
        with self.assertRaises(ValueError):
            bp.parse_program_scope("   ")
        with self.assertRaises(ValueError):
            bp.parse_program_scope(12345)
        with self.assertRaises(ValueError):
            bp.parse_program_scope(None)
        # Malformed JSON starting with "{" falls back to the text parser (no JSON error).
        fallback = bp.parse_program_scope('{"in_scope": [')
        self.assertEqual(fallback["normalized"]["domains"], [])
        self.assertTrue(fallback["unsupported"])


class BountyProgramImportTests(unittest.TestCase):
    def setUp(self):
        _cleanup()

    def tearDown(self):
        _cleanup()

    def _program_payload(self):
        return {
            "program_name": "Acme Program",
            "program_url": "https://hackerone.com/acme",
            "in_scope": [
                "*.example.com",
                "api.example.com",
                "10.20.0.0/24",
                "10.20.0.5",
                {"asset": "com.example.mobile", "type": "android"},
                {"asset": f"sha256:{'b' * 64}", "type": "firmware"},
            ],
            "out_of_scope": [
                "*.secret.example.com",
                "10.20.0.99",
                "https://api.example.com/private/export",
                {"asset": "com.out.example", "type": "android"},
                {"asset": "some source repo", "type": "source_code"},
            ],
        }

    def test_import_strict_scope_applies_engagement_scope_and_project_fields(self):
        proj = _unique("strict")
        _make_project(proj)
        result = bp.import_program_scope(
            proj, self._program_payload(), platform="auto", filename="program-acme.json",
            strict_mode=True,
        )
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["project"], proj)
        self.assertEqual(result["platform"], "generic")
        self.assertEqual(result["program_name"], "Acme Program")
        self.assertEqual(result["program_url"], "https://hackerone.com/acme")
        applied = result["applied"]
        self.assertEqual(set(applied["allowed_domains"]), {"api.example.com", "example.com"})
        self.assertIn("10.20.0.0/24", applied["allowed_cidrs"])
        self.assertIn("10.20.0.5/32", applied["allowed_cidrs"])
        self.assertEqual(applied["allowed_ports"], [])
        self.assertEqual(applied["allowed_packages"], ["com.example.mobile"])
        self.assertEqual(applied["allowed_firmware_hashes"], ["b" * 64])
        self.assertEqual(applied["denied_domains"], ["secret.example.com"])
        self.assertEqual(applied["denied_cidrs"], ["10.20.0.99/32"])
        self.assertEqual(len(applied["blocked_patterns_added"]), 1)
        self.assertIn("api\\.example\\.com/private/export", applied["blocked_patterns_added"][0])

        counts = result["counts"]
        self.assertEqual(counts["in_scope"], 6)
        self.assertEqual(counts["out_of_scope"], 5)
        self.assertEqual(counts["domains"], 1)
        self.assertEqual(counts["wildcards"], 1)
        self.assertEqual(counts["cidrs"], 1)
        self.assertEqual(counts["ips"], 1)
        self.assertEqual(counts["packages"], 1)
        self.assertEqual(counts["firmware_hashes"], 1)
        self.assertEqual(counts["unsupported"], 1)
        self.assertEqual(counts["blocked_patterns_added"], 1)
        self.assertEqual(len(result["unsupported"]), 1)
        self.assertEqual(result["unsupported"][0]["reason"], "unsupported_asset_type:source_code")
        self.assertEqual(result["unsupported"][0]["source"], "out_of_scope")

        program = result["program"]
        self.assertEqual(program["platform"], "generic")
        self.assertEqual(program["program_name"], "Acme Program")
        self.assertEqual(program["program_url"], "https://hackerone.com/acme")
        self.assertEqual(len(program["in_scope"]), 6)
        self.assertEqual(len(program["out_of_scope"]), 5)
        self.assertIn("normalized", program["metadata"])
        self.assertIn("out_normalized", program["metadata"])
        self.assertIn("unsupported", program["metadata"])
        self.assertEqual(program["metadata"]["counts"]["in_scope"], 6)
        self.assertEqual(program["metadata"]["source_filename"], "program-acme.json")

        db = SessionLocal()
        try:
            prow = db.query(Project).filter(Project.name == proj).first()
            self.assertIsNotNone(prow)
            self.assertTrue(bool(prow.scope_enabled))
            self.assertTrue(bool(prow.strict_mode))
            self.assertFalse(bool(prow.lab_permissive))
            self.assertEqual(json.loads(prow.allowed_hosts), ["*"])
            self.assertTrue(bool(prow.allow_internal_networks))
            self.assertFalse(bool(prow.verify_ssl))
            blocked = json.loads(prow.blocked_patterns)
            self.assertEqual(len(blocked), 1)
            self.assertIn("api\\.example\\.com/private/export", blocked[0])
            self.assertTrue(blocked[0].endswith("(?=$|[/?#])"))
            scope_row = db.query(EngagementScope).filter(EngagementScope.project == proj).first()
            self.assertIsNotNone(scope_row)
            self.assertTrue(bool(scope_row.strict_mode))
            self.assertEqual(scope_row.default_policy, "deny")
            self.assertEqual(json.loads(scope_row.denied_domains), ["secret.example.com"])
            audit_rows = db.query(EngagementAuditLog).filter(EngagementAuditLog.project == proj).all()
            self.assertEqual(len(audit_rows), 1)
            self.assertEqual(audit_rows[0].action, "PROGRAM_SCOPE_IMPORTED")
            details = json.loads(audit_rows[0].details_json)
            self.assertEqual(details["platform"], "generic")
            self.assertEqual(details["program_name"], "Acme Program")
            self.assertEqual(details["counts"]["in_scope"], 6)
            self.assertNotIn("in_scope_json", audit_rows[0].details_json)
            # No duplicate program rows.
            self.assertEqual(db.query(BountyProgram).filter(BountyProgram.project == proj).count(), 1)
        finally:
            db.close()

        db = SessionLocal()
        try:
            self.assertTrue(scope_policy.check(proj, "https://api.example.com/x", "web")["allowed"])
            self.assertTrue(scope_policy.check(proj, "https://sub.example.com/x", "web")["allowed"])
            denied = scope_policy.check(proj, "https://a.secret.example.com/x", "web")
            self.assertFalse(denied["allowed"])
            self.assertEqual(denied["reason"], "OUT_OF_SCOPE: denied_domain")
            evil = scope_policy.check(proj, "https://evil.test/x", "web")
            self.assertFalse(evil["allowed"])
            self.assertIn("domain_not_allowlisted", evil["reason"])
            self.assertTrue(scope_policy.check(proj, "https://10.20.0.50/x", "web")["allowed"])
            bad_ip = scope_policy.check(proj, "https://10.20.0.99/x", "web")
            self.assertFalse(bad_ip["allowed"])
            self.assertEqual(bad_ip["reason"], "OUT_OF_SCOPE: denied_cidr")
            outside_cidr = scope_policy.check(proj, "https://10.20.1.5/x", "web")
            self.assertFalse(outside_cidr["allowed"])
            self.assertIn("cidr_not_allowlisted", outside_cidr["reason"])
            self.assertTrue(scope_policy.check(proj, "", "package", package="com.example.mobile")["allowed"])
            self.assertFalse(scope_policy.check(proj, "", "package", package="com.other.app")["allowed"])
            self.assertTrue(scope_policy.check(proj, "", "firmware", firmware_hash="b" * 64)["allowed"])
            self.assertFalse(scope_policy.check(proj, "", "firmware", firmware_hash="c" * 64)["allowed"])

            ok, reason = asyncio.run(async_check_scope(proj, "https://api.example.com/private/export", db))
            self.assertFalse(ok)
            self.assertIn("Blocked by guardrail", reason or "")
            ok, reason = asyncio.run(async_check_scope(proj, "https://api.example.com/public", db))
            self.assertTrue(ok, reason)
            ok, reason = asyncio.run(async_check_scope(proj, "https://sub.example.com/x", db))
            self.assertTrue(ok, reason)
            ok, reason = asyncio.run(async_check_scope(proj, "https://evil.test/x", db))
            self.assertFalse(ok)
            self.assertIn("OUT_OF_SCOPE", reason or "")
            ok, reason = check_scope(proj, "https://api.example.com/private/export", db)
            self.assertFalse(ok)
            self.assertIn("Blocked by guardrail", reason or "")
        finally:
            db.close()

    def test_import_port_restriction(self):
        proj = _unique("ports")
        _make_project(proj)
        result = bp.import_program_scope(
            proj,
            {"in_scope": ["portal.example.com:8443", "https://status.example.com:9443/health"]},
            strict_mode=True,
        )
        self.assertEqual(result["applied"]["allowed_ports"], [8443, 9443])
        self.assertTrue(scope_policy.check(proj, "https://portal.example.com:8443/x", "web")["allowed"])
        bad = scope_policy.check(proj, "https://portal.example.com/x", "web")
        self.assertFalse(bad["allowed"])
        self.assertEqual(bad["reason"], "OUT_OF_SCOPE: port_not_allowlisted")
        self.assertTrue(scope_policy.check(proj, "https://status.example.com:9443/health", "web")["allowed"])
        bad2 = scope_policy.check(proj, "https://status.example.com/x", "web")
        self.assertFalse(bad2["allowed"])
        self.assertIn("port_not_allowlisted", bad2["reason"])

    def test_import_permissive_mode_keeps_denylist_only(self):
        proj = _unique("perm")
        _make_project(proj, strict=True)
        result = bp.import_program_scope(
            proj,
            {"out_of_scope": ["blocked.test"]},
            strict_mode=False,
        )
        self.assertEqual(result["status"], "success")
        db = SessionLocal()
        try:
            prow = db.query(Project).filter(Project.name == proj).first()
            self.assertTrue(bool(prow.scope_enabled))
            self.assertFalse(bool(prow.strict_mode))
            self.assertTrue(bool(prow.lab_permissive))
            scope_row = db.query(EngagementScope).filter(EngagementScope.project == proj).first()
            self.assertFalse(bool(scope_row.strict_mode))
            self.assertEqual(scope_row.default_policy, "allow")
        finally:
            db.close()
        denied = scope_policy.check(proj, "https://blocked.test/x", "web")
        self.assertFalse(denied["allowed"])
        self.assertEqual(denied["reason"], "OUT_OF_SCOPE: denied_domain")
        self.assertTrue(scope_policy.check(proj, "https://anything.test/x", "web")["allowed"])

    def test_merge_idempotent_replace_and_project_isolation(self):
        proj = _unique("merge")
        other = _unique("other")
        _make_project(proj)
        _make_project(other)

        r1 = bp.import_program_scope(
            proj,
            {"program_name": "First", "in_scope": ["one.test", "10.0.0.0/24"],
             "out_of_scope": ["https://one.test/admin"]},
        )
        self.assertEqual(r1["applied"]["allowed_domains"], ["one.test"])
        self.assertEqual(r1["applied"]["allowed_cidrs"], ["10.0.0.0/24"])
        self.assertEqual(len(r1["applied"]["blocked_patterns_added"]), 1)
        self.assertEqual(r1["program_name"], "First")

        # Non-merge replaces allow/deny lists but preserves existing blocked patterns.
        r2 = bp.import_program_scope(
            proj,
            {"program_name": "Second", "in_scope": ["two.test"], "out_of_scope": ["deny.two.test"]},
        )
        self.assertEqual(r2["applied"]["allowed_domains"], ["two.test"])
        self.assertEqual(r2["applied"]["allowed_cidrs"], [])
        self.assertEqual(r2["applied"]["denied_domains"], ["deny.two.test"])
        self.assertEqual(r2["applied"]["blocked_patterns_added"], [])
        self.assertEqual(r2["program_name"], "Second")
        db = SessionLocal()
        try:
            prow = db.query(Project).filter(Project.name == proj).first()
            blocked = json.loads(prow.blocked_patterns)
            # Program-added path pattern from r1 is removed on non-merge re-import.
            self.assertEqual(blocked, [])
            self.assertEqual(db.query(BountyProgram).filter(BountyProgram.project == proj).count(), 1)
        finally:
            db.close()
        self.assertFalse(scope_policy.check(proj, "https://one.test/x", "web")["allowed"])
        self.assertTrue(scope_policy.check(proj, "https://two.test/x", "web")["allowed"])
        self.assertFalse(scope_policy.check(proj, "https://deny.two.test/x", "web")["allowed"])

        # Merge unions lists with existing scope.
        merge_payload = {
            "program_name": "Merged",
            "in_scope": ["three.test", "one.test"],
            "out_of_scope": ["deny.three.test", "deny.two.test"],
        }
        r3 = bp.import_program_scope(proj, merge_payload, merge=True)
        self.assertEqual(set(r3["applied"]["allowed_domains"]), {"two.test", "three.test", "one.test"})
        self.assertEqual(set(r3["applied"]["denied_domains"]), {"deny.two.test", "deny.three.test"})
        self.assertEqual(r3["program_name"], "Merged")

        # Repeating the same merge is idempotent: no duplicates, same row.
        r4 = bp.import_program_scope(proj, merge_payload, merge=True)
        self.assertEqual(r3["applied"]["allowed_domains"], r4["applied"]["allowed_domains"])
        self.assertEqual(r3["applied"]["denied_domains"], r4["applied"]["denied_domains"])
        db = SessionLocal()
        try:
            prow = db.query(Project).filter(Project.name == proj).first()
            self.assertEqual(json.loads(prow.blocked_patterns), [])
            self.assertEqual(db.query(BountyProgram).filter(BountyProgram.project == proj).count(), 1)
            audit_count = db.query(EngagementAuditLog).filter(
                EngagementAuditLog.project == proj,
                EngagementAuditLog.action == "PROGRAM_SCOPE_IMPORTED",
            ).count()
            self.assertEqual(audit_count, 4)
        finally:
            db.close()
        for host in ("two.test", "three.test", "one.test"):
            self.assertTrue(scope_policy.check(proj, f"https://{host}/x", "web")["allowed"], host)
        self.assertFalse(scope_policy.check(proj, "https://deny.three.test/x", "web")["allowed"])

        # Project isolation: untouched project stays permissive and has no program.
        self.assertIsNone(bp.get_program(other))
        self.assertTrue(scope_policy.check(other, "https://anything.test/x", "web")["allowed"])
        bp.import_program_scope(other, {"in_scope": ["isolated.test"]})
        self.assertFalse(scope_policy.check(other, "https://two.test/x", "web")["allowed"])
        self.assertTrue(scope_policy.check(proj, "https://two.test/x", "web")["allowed"])
        self.assertTrue(scope_policy.check(other, "https://isolated.test/x", "web")["allowed"])
        self.assertEqual(bp.get_program(other)["program_name"], other)
        self.assertEqual(bp.get_program(proj)["program_name"], "Merged")

    def test_out_of_scope_path_regex_boundary_and_case(self):
        proj = _unique("pathbound")
        _make_project(proj)
        result = bp.import_program_scope(
            proj,
            {"in_scope": ["api.example.com"], "out_of_scope": ["https://API.Example.com/admin/"]},
            strict_mode=True,
        )
        patterns = result["applied"]["blocked_patterns_added"]
        self.assertGreaterEqual(len(patterns), 1)
        for pat in patterns:
            self.assertTrue(pat.endswith(r"(?=$|[/?#])"), pat)
        for url in (
            "https://api.example.com/admin",
            "https://api.example.com/admin/",
            "https://api.example.com/admin/x",
            "https://api.example.com/admin?x=1",
            "https://api.example.com/admin#frag",
            "https://API.EXAMPLE.COM/admin",
        ):
            self.assertTrue(any(re.search(p, url, re.I) for p in patterns), url)
        for url in (
            "https://api.example.com/administrator",
            "https://api.example.com/admin-panel",
        ):
            self.assertFalse(any(re.search(p, url, re.I) for p in patterns), url)

        db = SessionLocal()
        try:
            for blocked_url in ("https://api.example.com/admin/", "https://api.example.com/admin"):
                ok, reason = asyncio.run(async_check_scope(proj, blocked_url, db))
                self.assertFalse(ok, blocked_url)
                self.assertIn("Blocked by guardrail", reason or "")
            for allowed_url in (
                "https://api.example.com/administrator",
                "https://api.example.com/admin-panel",
            ):
                ok, reason = asyncio.run(async_check_scope(proj, allowed_url, db))
                self.assertTrue(ok, f"{allowed_url}: {reason}")
        finally:
            db.close()

    def test_reimport_program_patterns_replace_and_merge_preserve_user_patterns(self):
        proj = _unique("patterns")
        _make_project(proj)
        db = SessionLocal()
        try:
            prow = db.query(Project).filter(Project.name == proj).first()
            prow.blocked_patterns = json.dumps(["user-custom"])
            db.commit()
        finally:
            db.close()

        r1 = bp.import_program_scope(
            proj,
            {"program_name": "A", "in_scope": ["api.example.com"],
             "out_of_scope": ["https://api.example.com/alpha/"]},
        )
        self.assertEqual(len(r1["applied"]["blocked_patterns_added"]), 1)
        meta1 = r1["program"]["metadata"]
        self.assertEqual(len(meta1["program_blocked_patterns"]), 1)
        alpha_pat = meta1["program_blocked_patterns"][0]
        db = SessionLocal()
        try:
            blocked1 = json.loads(db.query(Project).filter(Project.name == proj).first().blocked_patterns)
        finally:
            db.close()
        self.assertIn("user-custom", blocked1)
        self.assertIn(alpha_pat, blocked1)

        # Merge unions old and new program patterns and preserves user patterns.
        r2 = bp.import_program_scope(
            proj,
            {"program_name": "B", "in_scope": ["api.example.com"],
             "out_of_scope": ["https://api.example.com/beta/"]},
            merge=True,
        )
        meta2 = r2["program"]["metadata"]
        self.assertEqual(len(meta2["program_blocked_patterns"]), 2)
        self.assertEqual(len(r2["applied"]["blocked_patterns_added"]), 1)
        beta_pat = [p for p in meta2["program_blocked_patterns"] if p != alpha_pat][0]
        db = SessionLocal()
        try:
            blocked2 = json.loads(db.query(Project).filter(Project.name == proj).first().blocked_patterns)
        finally:
            db.close()
        self.assertIn("user-custom", blocked2)
        self.assertIn(alpha_pat, blocked2)
        self.assertIn(beta_pat, blocked2)

        # Non-merge replace removes prior program-added patterns, keeps user patterns.
        r3 = bp.import_program_scope(
            proj,
            {"program_name": "C", "in_scope": ["api.example.com"],
             "out_of_scope": ["https://api.example.com/gamma/"]},
        )
        meta3 = r3["program"]["metadata"]
        self.assertEqual(len(meta3["program_blocked_patterns"]), 1)
        gamma_pat = meta3["program_blocked_patterns"][0]
        self.assertNotIn(gamma_pat, (alpha_pat, beta_pat))
        self.assertEqual(set(meta3["blocked_patterns_removed"]), {alpha_pat, beta_pat})
        db = SessionLocal()
        try:
            blocked3 = json.loads(db.query(Project).filter(Project.name == proj).first().blocked_patterns)
        finally:
            db.close()
        self.assertEqual(blocked3, ["user-custom", gamma_pat])

        # Re-importing the same program non-merge is idempotent.
        r4 = bp.import_program_scope(
            proj,
            {"program_name": "C", "in_scope": ["api.example.com"],
             "out_of_scope": ["https://api.example.com/gamma/"]},
        )
        self.assertEqual(r4["applied"]["blocked_patterns_added"], [])
        db = SessionLocal()
        try:
            blocked4 = json.loads(db.query(Project).filter(Project.name == proj).first().blocked_patterns)
            ok_alpha, _ = asyncio.run(async_check_scope(proj, "https://api.example.com/alpha", db))
            ok_beta, _ = asyncio.run(async_check_scope(proj, "https://api.example.com/beta", db))
            ok_gamma, _ = asyncio.run(async_check_scope(proj, "https://api.example.com/gamma", db))
        finally:
            db.close()
        self.assertEqual(blocked4, ["user-custom", gamma_pat])
        self.assertTrue(ok_alpha)
        self.assertTrue(ok_beta)
        self.assertFalse(ok_gamma)

    def test_import_invalid_data_raises_value_error(self):
        proj = _unique("bad")
        _make_project(proj)
        for bad in (
            "",
            "   ",
            '{"in_scope": [',
            "hello world with spaces",
            {"in_scope": []},
            {"in_scope": ["   "], "out_of_scope": []},
            {"in_scope": ["1.2.3.4/33"]},
            "api.example.com\n" + ("a" * bp.MAX_PROGRAM_IMPORT_BYTES),
            12345,
            None,
        ):
            with self.assertRaises(ValueError):
                bp.import_program_scope(proj, bad)
        self.assertIsNone(bp.get_program(proj))


class BountyProgramDuplicateTests(unittest.TestCase):
    def setUp(self):
        _cleanup()

    def tearDown(self):
        _cleanup()

    def test_finding_signature_and_similarity(self):
        proj = _unique("sig")
        _make_project(proj)
        fid = _add_finding(
            proj,
            "SQL Injection in user id parameter",
            "sql_injection",
            url="https://app.example.com/api/users/123",
            evidence="Parameter id is vulnerable to boolean-based blind SQL injection payload 1 OR 1=1",
            description="User id concatenated into SQL query.",
        )
        db = SessionLocal()
        try:
            finding = db.query(Finding).filter(Finding.id == fid).first()
            sig = bp.finding_signature(finding, db=db)
        finally:
            db.close()
        self.assertEqual(sig["category"], "SQL_INJECTION")
        self.assertEqual(sig["title"], "sql injection in user id parameter")
        self.assertEqual(sig["endpoint_path"], "/api/users/{id}")
        self.assertEqual(sig["endpoint_host"], "app.example.com")
        self.assertIn("sql", sig["title_tokens"])
        self.assertNotIn("in", sig["title_tokens"])
        self.assertIn("injection", sig["title_tokens"])
        self.assertTrue(any("sql" in t for t in sig["evidence_tokens"]))

        score, reasons = bp.similarity(sig, sig)
        self.assertEqual(score, 1.0)
        for reason in ("same_category", "same_endpoint", "similar_title", "shared_evidence_tokens"):
            self.assertIn(reason, reasons)

        same_ev_score, same_ev_reasons = bp.similarity(
            {"evidence_id": "ev-1", "category": "XSS", "endpoint_path": "/a", "title": "a"},
            {"evidence_id": "ev-1", "category": "SQL_INJECTION", "endpoint_path": "/b", "title": "b"},
        )
        self.assertEqual(same_ev_score, 1.0)
        self.assertEqual(same_ev_reasons, ["same_evidence_id"])

        unrelated = {
            "evidence_id": "",
            "category": "XSS",
            "endpoint_path": "/profile",
            "title": "stored cross site scripting",
            "title_tokens": ["stored", "cross", "site", "scripting"],
            "evidence_tokens": ["profile", "bio"],
        }
        low, _ = bp.similarity(sig, unrelated)
        self.assertLess(low, 0.20)

    def test_similarity_requires_matching_host_for_endpoint_bonus(self):
        sig_a = {
            "evidence_id": "",
            "category": "SQL_INJECTION",
            "endpoint_path": "/api/users/{id}",
            "endpoint_host": "a.example.com",
            "title": "sql injection users",
            "title_tokens": ["sql", "injection", "users"],
            "evidence_tokens": ["payload", "boolean"],
        }
        same_score, same_reasons = bp.similarity(sig_a, dict(sig_a))
        self.assertIn("same_endpoint", same_reasons)
        other_host = dict(sig_a, endpoint_host="b.example.com")
        other_host_score, other_host_reasons = bp.similarity(sig_a, other_host)
        self.assertNotIn("same_endpoint", other_host_reasons)
        self.assertAlmostEqual(same_score - other_host_score, 0.30, places=4)
        variant = dict(
            sig_a, endpoint_host="b.example.com", title="sql injection admin",
            title_tokens=["sql", "injection", "admin"], evidence_tokens=["different"],
        )
        variant_score, variant_reasons = bp.similarity(sig_a, variant)
        self.assertNotIn("same_endpoint", variant_reasons)
        self.assertLess(variant_score, 0.62)

        proj = _unique("crosshost")
        _make_project(proj)
        f_a = _add_finding(
            proj, "SQL injection in login form", "SQL_INJECTION",
            url="https://a.example.com/api/login",
            evidence="boolean payload response",
        )
        f_b = _add_finding(
            proj, "SQL injection in admin endpoint", "SQL_INJECTION",
            url="https://b.example.com/api/login",
            evidence="admin query error",
        )
        db = SessionLocal()
        try:
            fa = db.query(Finding).filter(Finding.id == f_a).first()
            fb = db.query(Finding).filter(Finding.id == f_b).first()
            s_a = bp.finding_signature(fa, db=db)
            s_b = bp.finding_signature(fb, db=db)
        finally:
            db.close()
        self.assertEqual(s_a["endpoint_host"], "a.example.com")
        self.assertEqual(s_b["endpoint_host"], "b.example.com")
        self.assertEqual(s_a["endpoint_path"], s_b["endpoint_path"])
        score, reasons = bp.similarity(s_a, s_b)
        self.assertNotIn("same_endpoint", reasons)
        self.assertLess(score, 0.62)
        self.assertEqual(bp.find_duplicate_findings(proj, f_a, threshold=0.62), [])

    def test_evidence_only_same_evidence_id_and_unrelated(self):
        proj = _unique("evonly")
        _make_project(proj)
        shared_ev = "ev-" + uuid.uuid4().hex[:10]
        db = SessionLocal()
        try:
            db.add(EvidenceRecord(
                evidence_id=shared_ev, project=proj, kind="HTTP_EXCHANGE",
                target_ref="https://app.example.com/api/users/1",
                summary_json="{}", raw_excerpt="",
            ))
            db.commit()
        finally:
            db.close()
        evidence_only_id = _add_finding(
            proj,
            "SQL Injection in user id parameter",
            "SQL_INJECTION",
            evidence="Parameter id is vulnerable to SQL injection.",
            evidence_id=shared_ev,
            with_log=False,
            set_project_col=False,
        )
        logged_id = _add_finding(
            proj,
            "SQL Injection in user id parameter (boolean)",
            "SQL_INJECTION",
            url="https://app.example.com/api/users/2",
            evidence="Parameter id is vulnerable to SQL injection boolean test.",
        )
        unrelated_id = _add_finding(
            proj,
            "Stored XSS in profile bio",
            "XSS",
            url="https://app.example.com/profile",
            evidence="Bio field renders HTML.",
        )

        candidates = bp.find_duplicate_findings(proj, logged_id, threshold=0.62)
        ids = [c["finding_id"] for c in candidates]
        self.assertIn(evidence_only_id, ids)
        self.assertNotIn(unrelated_id, ids)
        self.assertNotIn(logged_id, ids)
        cand = next(c for c in candidates if c["finding_id"] == evidence_only_id)
        self.assertTrue(cand["duplicate"])
        self.assertGreaterEqual(cand["score"], 0.62)
        self.assertIn("same_endpoint", cand["reasons"])
        self.assertIn("same_category", cand["reasons"])

        # Same evidence_id always yields 1.0 duplicate even with unrelated content/threshold.
        same_ev_id = "ev-manual-" + uuid.uuid4().hex[:10]
        a_id = _add_finding(
            proj, "Unrelated alpha issue", "XSS", evidence="alpha",
            evidence_id=same_ev_id, with_log=False, set_project_col=True,
        )
        b_id = _add_finding(
            proj, "Totally different beta issue", "SSRF", evidence="beta",
            evidence_id=same_ev_id, with_log=False, set_project_col=True,
        )
        dup = bp.find_duplicate_findings(proj, a_id, threshold=0.99)
        match = next((c for c in dup if c["finding_id"] == b_id), None)
        self.assertIsNotNone(match)
        self.assertEqual(match["score"], 1.0)
        self.assertEqual(match["reasons"], ["same_evidence_id"])

        # Evidence-only finding without log still produces a valid signature.
        db = SessionLocal()
        try:
            f = db.query(Finding).filter(Finding.id == evidence_only_id).first()
            sig = bp.finding_signature(f, db=db)
            self.assertEqual(sig["endpoint_path"], "/api/users/{id}")
            self.assertEqual(sig["evidence_id"], shared_ev)
        finally:
            db.close()

    def test_analyze_project_duplicates_grouping_limits_and_isolation(self):
        proj = _unique("dup")
        other = _unique("dupother")
        _make_project(proj)
        _make_project(other)
        f1 = _add_finding(
            proj, "SQL Injection in user id parameter", "SQL_INJECTION",
            url="https://app.example.com/api/users/1",
            evidence="SQL injection boolean payload in id parameter",
        )
        f2 = _add_finding(
            proj, "SQL Injection in user id parameter (boolean)", "SQL_INJECTION",
            url="https://app.example.com/api/users/2",
            evidence="SQL injection boolean payload in id parameter",
        )
        f3 = _add_finding(
            proj, "Stored XSS in profile bio", "XSS",
            url="https://app.example.com/profile",
            evidence="Bio renders raw HTML script tag",
        )
        other_f = _add_finding(
            other, "SQL Injection in user id parameter", "SQL_INJECTION",
            url="https://app.example.com/api/users/1",
            evidence="SQL injection boolean payload in id parameter",
        )

        analysis = bp.analyze_project_duplicates(proj)
        self.assertEqual(analysis["status"], "success")
        self.assertEqual(analysis["project"], proj)
        self.assertEqual(analysis["total_findings"], 3)
        self.assertEqual(analysis["group_count"], 2)
        self.assertEqual(analysis["duplicates_found"], 1)
        sql_group = next(g for g in analysis["groups"] if g["canonical_id"] == f1)
        self.assertEqual(sql_group["duplicate_ids"], [f2])
        self.assertEqual(len(sql_group["scores"]), 1)
        self.assertGreaterEqual(sql_group["scores"][0], 0.62)
        self.assertIn(f3, [g["canonical_id"] for g in analysis["groups"]])
        self.assertNotIn(other_f, [g["canonical_id"] for g in analysis["groups"]])
        xss_group = next(g for g in analysis["groups"] if g["canonical_id"] == f3)
        self.assertEqual(xss_group["duplicate_ids"], [])

        candidates = bp.find_duplicate_findings(proj, f1)
        self.assertEqual([c["finding_id"] for c in candidates], [f2])
        self.assertEqual(bp.find_duplicate_findings(proj, f3), [])
        # Target finding outside the requested project yields no candidates.
        self.assertEqual(bp.find_duplicate_findings(proj, other_f), [])
        # Project isolation for analysis.
        other_analysis = bp.analyze_project_duplicates(other)
        self.assertEqual(other_analysis["total_findings"], 1)
        self.assertEqual(other_analysis["group_count"], 1)
        self.assertEqual(other_analysis["duplicates_found"], 0)

        # Threshold respected.
        high = bp.find_duplicate_findings(proj, f1, threshold=0.999)
        self.assertEqual(high, [])
        high_analysis = bp.analyze_project_duplicates(proj, threshold=0.999)
        self.assertEqual(high_analysis["group_count"], 3)
        self.assertEqual(high_analysis["duplicates_found"], 0)
        # Limit respected (non-positive limit returns no candidates).
        self.assertEqual(bp.find_duplicate_findings(proj, f1, limit=0), [])
        self.assertEqual(bp.find_duplicate_findings(proj, f1, limit=-1), [])


class BountyProgramReportTests(unittest.TestCase):
    def setUp(self):
        _cleanup()

    def tearDown(self):
        _cleanup()

    def _setup_report_project(self):
        proj = _unique("report")
        _make_project(proj)
        bp.import_program_scope(
            proj,
            {"program_name": "Report Program", "program_url": "https://hackerone.com/report-prog",
             "in_scope": ["api.example.com"]},
            platform="hackerone",
            filename="hackerone-report-prog.json",
        )
        f1 = _add_finding(
            proj,
            "SQL Injection in login",
            "SQL_INJECTION",
            severity="HIGH",
            url="https://api.example.com/api/login?x=1",
            evidence="Payload returned 500 error with SQL syntax",
            evidence_id="ev-report-1",
            description="Login endpoint concatenates user id into the SQL query.",
            remediation="Use parameterized queries.",
            control_ref="CWE-89",
            mitre="T1190",
            verification_status="VERIFIED_BY_ORACLE",
        )
        f2 = _add_finding(
            proj,
            "Missing security header",
            "MISCONFIG",
            severity="LOW",
            evidence="[MANUAL_OPERATOR] HSTS header missing",
            description="HSTS header is absent on the application.",
            remediation="Add Strict-Transport-Security header.",
            verification_status="MANUAL_OPERATOR",
            with_log=False,
        )
        return proj, f1, f2

    def test_markdown_report_sections_metadata_and_selection(self):
        proj, f1, f2 = self._setup_report_project()
        other = _unique("rother")
        _make_project(other)
        other_f = _add_finding(
            other, "Other project secret finding", "XSS", url="https://other.test/x",
        )
        report = bp.build_program_report(proj)
        self.assertEqual(report["status"], "success")
        self.assertEqual(report["project"], proj)
        self.assertEqual(report["format"], "markdown")
        self.assertEqual(report["platform"], "hackerone")
        self.assertEqual(report["program"]["program_name"], "Report Program")
        self.assertEqual(report["program"]["program_url"], "https://hackerone.com/report-prog")
        self.assertEqual(report["finding_count"], 2)
        self.assertEqual([f["id"] for f in report["findings"]], [f1, f2])
        md = report["markdown"]
        for marker in (
            "# Report Program Vulnerability Report",
            f"Program: Report Program | Platform: hackerone | Project: {proj}",
            "Submission platform: HackerOne",
            "Program URL: https://hackerone.com/report-prog",
            "## Finding 1: SQL Injection in login",
            "- Severity: HIGH | Category: SQL_INJECTION | Verification: VERIFIED_BY_ORACLE | Evidence: ev-report-1",
            "- Affected asset: https://api.example.com/api/login?x=1",
            "### Summary",
            "### Steps & Evidence",
            "### Impact",
            "### Remediation",
            "### References",
            "Login endpoint concatenates user id into the SQL query.",
            "Payload returned 500 error with SQL syntax",
            "Use parameterized queries.",
            "Control: CWE-89",
            "MITRE ATT&CK: T1190",
            "Evidence reference: ev-report-1",
            "## Finding 2: Missing security header",
            "- Severity: LOW | Category: MISCONFIG | Verification: MANUAL_OPERATOR | Evidence: N/A",
            "Add Strict-Transport-Security header.",
        ):
            self.assertIn(marker, md, f"markdown missing: {marker}")
        self.assertNotIn("Other project secret finding", md)

        # Selected finding_ids (preserves requested selection, ignores foreign ids).
        selected = bp.build_program_report(proj, finding_ids=[f2])
        self.assertEqual(selected["finding_count"], 1)
        self.assertEqual(selected["findings"][0]["id"], f2)
        self.assertIn("## Finding 1: Missing security header", selected["markdown"])
        self.assertNotIn("SQL Injection in login", selected["markdown"])
        foreign = bp.build_program_report(proj, finding_ids=[other_f])
        self.assertEqual(foreign["finding_count"], 0)
        self.assertIn("No findings recorded", foreign["markdown"])

        # JSON format compact fields.
        as_json = bp.build_program_report(proj, fmt="json")
        self.assertEqual(as_json["format"], "json")
        self.assertEqual(as_json["finding_count"], 2)
        compact = as_json["findings"][0]
        for key in (
            "id", "title", "severity", "category", "verification_status", "evidence_id",
            "affected_asset", "description", "remediation", "evidence", "control_ref",
            "mitre_attack_id", "evidence_url",
        ):
            self.assertIn(key, compact)
        self.assertEqual(compact["evidence_url"], "/api/evidence/ev-report-1")
        self.assertIn("markdown", as_json)

        # Duplicate notes included when similar findings exist.
        f3 = _add_finding(
            proj,
            "SQL Injection in login form",
            "SQL_INJECTION",
            severity="HIGH",
            url="https://api.example.com/api/login",
            evidence="Payload returned 500 error with SQL syntax",
            description="Duplicate report.",
            remediation="Use parameterized queries.",
        )
        dup_report = bp.build_program_report(proj)
        self.assertEqual(dup_report["finding_count"], 3)
        self.assertTrue(dup_report["duplicates"])
        self.assertGreaterEqual(dup_report["duplicate_groups_count"], 1)
        self.assertIn("Duplicate note:", dup_report["markdown"])
        self.assertIn(f"#{f1}", dup_report["markdown"])
        self.assertIn(f3, [f["id"] for f in dup_report["findings"]])

    def test_markdown_sanitizer_prevents_injection(self):
        proj = _unique("mdsan")
        _make_project(proj)
        bp.import_program_scope(
            proj,
            {
                "program_name": "Acme\n## Injected Program",
                "program_url": "https://hackerone.com/acme\n## Injected URL",
                "in_scope": ["api.example.com"],
            },
            platform="hackerone",
        )
        _add_finding(
            proj,
            "SQLi | `tick` |\n## Fake Heading",
            "SQL_INJECTION",
            severity="HIGH",
            url="https://api.example.com/api?x=1\n## Asset Heading",
            evidence="evidence `code` | pipe\n### Injected Evidence\n- injected bullet",
            description="description\n## Injected Summary\n```evil```",
            remediation="fix it\n## Injected Remediation",
            control_ref="CWE-89\n## Ref Heading",
            mitre="T1190\n### MITRE",
            verification_status="VERIFIED_BY_ORACLE",
        )
        report = bp.build_program_report(proj)
        md = report["markdown"]
        lines = md.splitlines()
        forbidden_heading_prefixes = (
            "## Injected", "### Injected", "## Fake", "## Asset", "## Ref",
            "### MITRE", "## Injected Summary", "## Injected Remediation",
            "## Injected URL", "## Injected Program",
        )
        for line in lines:
            for prefix in forbidden_heading_prefixes:
                self.assertFalse(line.startswith(prefix), f"injected markdown line: {line!r}")
        self.assertFalse(any(line.startswith("- injected bullet") for line in lines))
        h2 = [line for line in lines if line.startswith("## ")]
        h3 = [line for line in lines if line.startswith("### ")]
        self.assertEqual(len(h2), 1)
        self.assertTrue(h2[0].startswith("## Finding 1: "))
        self.assertEqual(set(h3), {
            "### Summary", "### Steps & Evidence", "### Impact", "### Remediation", "### References",
        })
        self.assertTrue(lines[0].startswith("# Acme ## Injected Program Vulnerability Report"))
        self.assertIn("Program URL: https://hackerone.com/acme ## Injected URL", md)
        self.assertIn("SQLi \\| \\`tick\\` \\| ## Fake Heading", md)
        self.assertIn("\\| pipe", md)
        self.assertIn("\\`code\\`", md)
        self.assertIn("CWE-89 ## Ref Heading", md)
        self.assertNotIn("\n## Fake Heading", md)
        self.assertNotIn("\n### Injected Evidence", md)
        self.assertNotIn("\n- injected bullet", md)

    def test_generic_report_without_program_and_platform_templates(self):
        proj = _unique("generic-report")
        _make_project(proj)
        _add_finding(
            proj, "Manual finding without program", "MANUAL", severity="MEDIUM",
            evidence="[MANUAL_OPERATOR] observed issue", description="Observed manually.",
            remediation="Review the setting.", verification_status="MANUAL_OPERATOR", with_log=False,
        )
        report = bp.build_program_report(proj)
        self.assertEqual(report["platform"], "generic")
        self.assertEqual(report["program"]["program_name"], proj)
        self.assertEqual(report["program"]["program_url"], "")
        self.assertIn(f"# {proj} Vulnerability Report", report["markdown"])
        self.assertIn(f"Program: {proj} | Platform: generic | Project: {proj}", report["markdown"])
        self.assertIn("## Finding 1: Manual finding without program", report["markdown"])

        for plat in ("bugcrowd", "yeswehack", "generic"):
            p = _unique("tmpl-" + plat)
            _make_project(p)
            bp.import_program_scope(
                p,
                {"program_name": f"Prog {plat}", "in_scope": ["api.example.com"]},
                platform=plat,
            )
            rep = bp.build_program_report(p)
            self.assertEqual(rep["platform"], plat)
            self.assertEqual(rep["finding_count"], 0)
            self.assertIn(f"# Prog {plat} Vulnerability Report", rep["markdown"])
            self.assertIn(f"Program: Prog {plat} | Platform: {plat} | Project: {p}", rep["markdown"])
            self.assertIn("No findings recorded", rep["markdown"])


class BountyProgramApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app_module.app)

    def setUp(self):
        _cleanup()

    def tearDown(self):
        _cleanup()

    def test_program_api_import_get_negative_and_migration_index(self):
        proj = _unique("api")
        r = self.client.post("/api/projects", json={"name": proj, "description": "program api", "lab_permissive": True})
        self.assertEqual(r.status_code, 200, r.text)

        r = self.client.get(f"/api/projects/{proj}/program")
        self.assertEqual(r.status_code, 200, r.text)
        body = r.json()
        self.assertEqual(body["status"], "success")
        self.assertEqual(body["project"], proj)
        self.assertIsNone(body["program"])

        payload = {
            "data": {
                "program_name": "API Program",
                "program_url": "https://bugcrowd.com/api-prog",
                "in_scope": [
                    "api.example.com", "*.example.com",
                    {"asset": "com.api.app", "type": "android"},
                    "10.50.0.0/24",
                ],
                "out_of_scope": [
                    "secret.example.com",
                    "https://api.example.com/internal",
                    {"asset": "some source repo", "type": "source_code"},
                ],
            },
            "platform": "bugcrowd",
            "filename": "bugcrowd-api.json",
            "merge": False,
            "strict_mode": True,
        }
        r = self.client.post(f"/api/projects/{proj}/program/import", json=payload)
        self.assertEqual(r.status_code, 200, r.text)
        result = r.json()
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["platform"], "bugcrowd")
        self.assertEqual(result["program_name"], "API Program")
        self.assertEqual(result["program_url"], "https://bugcrowd.com/api-prog")
        self.assertIn("example.com", result["applied"]["allowed_domains"])
        self.assertEqual(result["applied"]["allowed_packages"], ["com.api.app"])
        self.assertEqual(result["applied"]["denied_domains"], ["secret.example.com"])
        self.assertEqual(len(result["applied"]["blocked_patterns_added"]), 1)
        self.assertEqual(result["counts"]["unsupported"], 1)
        self.assertEqual(result["counts"]["blocked_patterns_added"], 1)
        self.assertEqual(result["program"]["platform"], "bugcrowd")
        self.assertEqual(result["program"]["program_name"], "API Program")
        self.assertIsInstance(result["program"]["in_scope"], list)
        self.assertIsInstance(result["program"]["metadata"], dict)

        r = self.client.get(f"/api/projects/{proj}/program")
        self.assertEqual(r.status_code, 200, r.text)
        program = r.json()["program"]
        self.assertIsNotNone(program)
        self.assertEqual(program["platform"], "bugcrowd")
        self.assertEqual(program["program_name"], "API Program")
        self.assertEqual(program["counts"]["in_scope"], 4)
        self.assertEqual(program["counts"]["out_of_scope"], 3)
        self.assertIn("counts", program["metadata"])
        self.assertEqual(program["metadata"]["source_filename"], "bugcrowd-api.json")

        # Negative import bodies -> 400.
        for bad_body in (
            {"data": ""},
            {"data": "   "},
            {"data": '{"in_scope": ['},
            {"data": "hello world with spaces"},
            {"data": {"in_scope": []}},
            {},
        ):
            r = self.client.post(f"/api/projects/{proj}/program/import", json=bad_body)
            self.assertEqual(r.status_code, 400, f"expected 400 for {bad_body!r}: {r.status_code} {r.text}")

        # Oversized import payload rejected with 400 and does not alter the program.
        large_data = "api.example.com\n" + ("a" * (bp.MAX_PROGRAM_IMPORT_BYTES + 10))
        r = self.client.post(f"/api/projects/{proj}/program/import", json={"data": large_data})
        self.assertEqual(r.status_code, 400, r.text)
        self.assertIn("exceeds", str(r.json().get("detail", "")).lower())

        # Ensure failed imports did not wipe the successful program row.
        r = self.client.get(f"/api/projects/{proj}/program")
        self.assertEqual(r.json()["program"]["program_name"], "API Program")

        # Migration index exists for bounty_programs(project).
        con = sqlite3.connect(dbmod.DB_PATH)
        try:
            indexes = [row[1] for row in con.execute("PRAGMA index_list(bounty_programs)").fetchall()]
        finally:
            con.close()
        self.assertIn("ix_bounty_programs_project", indexes)

    def test_report_and_duplicates_api(self):
        proj = _unique("api-report")
        r = self.client.post("/api/projects", json={"name": proj, "description": "report api", "lab_permissive": True})
        self.assertEqual(r.status_code, 200, r.text)
        r = self.client.post(f"/api/projects/{proj}/program/import", json={
            "data": {
                "program_name": "API Program",
                "program_url": "https://bugcrowd.com/api-prog",
                "in_scope": ["api.example.com", "*.example.com"],
            },
            "platform": "bugcrowd",
            "strict_mode": True,
        })
        self.assertEqual(r.status_code, 200, r.text)

        ev_id = "ev-api-" + uuid.uuid4().hex[:8]
        f1 = _add_finding(
            proj, "SQL Injection in login", "SQL_INJECTION", severity="HIGH",
            url="https://api.example.com/api/login",
            evidence="Payload ' OR 1=1 -- returned 500", evidence_id=ev_id,
            description="Login endpoint is injectable.", remediation="Use parameterized queries.",
            control_ref="CWE-89", mitre="T1190", verification_status="VERIFIED_BY_ORACLE",
        )
        f2 = _add_finding(
            proj, "SQL Injection in login form", "SQL_INJECTION", severity="HIGH",
            url="https://api.example.com/api/login",
            evidence="Payload ' OR 1=1 -- returned 500",
            description="Duplicate login finding.", remediation="Use parameterized queries.",
            verification_status="VERIFIED_BY_ORACLE",
        )

        # Markdown report endpoint.
        r = self.client.get(f"/api/projects/{proj}/program/report?format=markdown")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(r.headers.get("content-type", "").startswith("text/markdown"))
        md = r.text
        for marker in (
            "# API Program Vulnerability Report",
            f"Program: API Program | Platform: bugcrowd | Project: {proj}",
            "## Finding 1: SQL Injection in login",
            "Severity: HIGH",
            f"Evidence: {ev_id}",
            "### Summary",
            "### Steps & Evidence",
            "### Impact",
            "### Remediation",
            "### References",
            "Use parameterized queries.",
            "CWE-89",
            "T1190",
        ):
            self.assertIn(marker, md, f"report API markdown missing: {marker}")

        # Text report endpoint.
        r = self.client.get(f"/api/projects/{proj}/program/report?format=text")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(r.headers.get("content-type", "").startswith("text/plain"))
        self.assertIn("SQL Injection in login", r.text)

        # JSON report endpoint.
        r = self.client.get(f"/api/projects/{proj}/program/report?format=json")
        self.assertEqual(r.status_code, 200, r.text)
        report = r.json()
        self.assertEqual(report["status"], "success")
        self.assertEqual(report["format"], "json")
        self.assertEqual(report["platform"], "bugcrowd")
        self.assertEqual(report["program"]["program_name"], "API Program")
        self.assertEqual(report["finding_count"], 2)
        self.assertIsInstance(report["findings"], list)
        self.assertEqual({f["id"] for f in report["findings"]}, {f1, f2})
        self.assertIsInstance(report["duplicates"], list)
        self.assertGreaterEqual(report["duplicate_groups_count"], 1)

        # Selected finding_ids.
        r = self.client.get(f"/api/projects/{proj}/program/report?format=json&finding_ids={f2}")
        self.assertEqual(r.status_code, 200, r.text)
        sel = r.json()
        self.assertEqual(sel["finding_count"], 1)
        self.assertEqual(sel["findings"][0]["id"], f2)
        r = self.client.get(f"/api/projects/{proj}/program/report?format=markdown&finding_ids={f2}")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertIn("## Finding 1: SQL Injection in login form", r.text)
        self.assertNotIn("## Finding 1: SQL Injection in login\n", r.text)

        # Invalid finding_ids -> 400; empty project report allowed (200).
        r = self.client.get(f"/api/projects/{proj}/program/report?finding_ids=notanint")
        self.assertEqual(r.status_code, 400)
        empty_proj = _unique("api-empty")
        self.client.post("/api/projects", json={"name": empty_proj, "lab_permissive": True})
        r = self.client.get(f"/api/projects/{empty_proj}/program/report?format=markdown")
        self.assertEqual(r.status_code, 200)
        self.assertIn("No findings recorded", r.text)

        # Duplicates endpoint for a single finding.
        r = self.client.get(f"/api/findings/{f1}/duplicates?project={proj}&threshold=0.62")
        self.assertEqual(r.status_code, 200, r.text)
        dup_body = r.json()
        self.assertEqual(dup_body["status"], "success")
        self.assertEqual(dup_body["finding_id"], f1)
        self.assertEqual(dup_body["threshold"], 0.62)
        dup_ids = [d["finding_id"] for d in dup_body["duplicates"]]
        self.assertIn(f2, dup_ids)
        self.assertNotIn(f1, dup_ids)
        match = next(d for d in dup_body["duplicates"] if d["finding_id"] == f2)
        self.assertTrue(match["duplicate"])
        self.assertGreaterEqual(match["score"], 0.62)
        self.assertIn("title", match)
        self.assertIn("severity", match)
        self.assertIn("category", match)
        self.assertIn("reasons", match)

        # Without project param derives finding project.
        r = self.client.get(f"/api/findings/{f1}/duplicates")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["project"], proj)

        # Project mismatch and missing finding -> 404.
        r = self.client.get(f"/api/findings/{f1}/duplicates?project={empty_proj}")
        self.assertEqual(r.status_code, 404)
        r = self.client.get("/api/findings/99999999/duplicates")
        self.assertEqual(r.status_code, 404)

        # Project duplicate analysis via JSON body and via query param.
        r = self.client.post(f"/api/projects/{proj}/program/duplicates", json={"threshold": 0.62})
        self.assertEqual(r.status_code, 200, r.text)
        analysis = r.json()
        self.assertEqual(analysis["status"], "success")
        self.assertEqual(analysis["project"], proj)
        self.assertEqual(analysis["total_findings"], 2)
        self.assertEqual(analysis["duplicates_found"], 1)
        self.assertEqual(analysis["group_count"], 1)
        group = analysis["groups"][0]
        self.assertEqual(group["canonical_id"], f1)
        self.assertEqual(group["duplicate_ids"], [f2])
        self.assertGreaterEqual(group["scores"][0], 0.62)

        r = self.client.post(f"/api/projects/{proj}/program/duplicates?threshold=0.999")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["duplicates_found"], 0)

        r = self.client.post(f"/api/projects/{proj}/program/duplicates", json={"threshold": 5})
        self.assertEqual(r.status_code, 400)
        r = self.client.post(f"/api/projects/{proj}/program/duplicates", json={"threshold": "not-a-number"})
        self.assertEqual(r.status_code, 400)

        # Threshold validation: 0 < threshold <= 1, finite, reject bool/NaN/out-of-range.
        for bad_threshold in ("0", "-0.1", "1.0001", "nan", "inf", "-inf", "true", "abc", ""):
            r = self.client.get(f"/api/findings/{f1}/duplicates?threshold={bad_threshold}")
            self.assertEqual(r.status_code, 400, f"GET threshold={bad_threshold!r}: {r.text}")
        r = self.client.get(f"/api/findings/{f1}/duplicates?threshold=1")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["threshold"], 1.0)

        for bad_body in (
            {"threshold": 0}, {"threshold": -0.5}, {"threshold": 1.1},
            {"threshold": True}, {"threshold": False}, {"threshold": "nan"},
            {"threshold": "inf"}, {"threshold": "abc"},
        ):
            r = self.client.post(f"/api/projects/{proj}/program/duplicates", json=bad_body)
            self.assertEqual(r.status_code, 400, f"POST body {bad_body!r}: {r.text}")
        for bad_query in ("0", "-1", "1.5", "nan", "true", "abc"):
            r = self.client.post(f"/api/projects/{proj}/program/duplicates?threshold={bad_query}")
            self.assertEqual(r.status_code, 400, f"POST query threshold={bad_query!r}: {r.text}")
        r = self.client.post(f"/api/projects/{proj}/program/duplicates?threshold=1")
        self.assertEqual(r.status_code, 200, r.text)

    def test_finding_duplicates_project_check_beyond_500_row_cap(self):
        proj = _unique("cap")
        other = _unique("capother")
        _make_project(proj)
        _make_project(other)
        db = SessionLocal()
        try:
            logs = [
                HttpLog(
                    project=proj,
                    method="GET",
                    url=f"https://api.example.com/p{i}x",
                    host="api.example.com",
                    path=f"/p{i}x",
                    status_code=200,
                    request_headers="{}",
                    response_headers="{}",
                )
                for i in range(505)
            ]
            db.add_all(logs)
            db.flush()
            db.add_all([
                Finding(
                    log_id=log.id,
                    project="",
                    title=f"Bulk finding {i}",
                    severity="LOW",
                    category="INFO",
                    evidence="",
                    description="",
                    remediation="",
                    verification_status="UNVERIFIED",
                    oracle_name="NONE",
                )
                for i, log in enumerate(logs)
            ])
            db.commit()
            old_log_id = logs[0].id
            old_finding = db.query(Finding).filter(Finding.log_id == old_log_id).first()
            old_id = old_finding.id
        finally:
            db.close()

        # Old finding is excluded from project_findings' 500-row cap, but belongs to project via log.
        r = self.client.get(f"/api/findings/{old_id}/duplicates?project={proj}&threshold=0.99")
        self.assertEqual(r.status_code, 200, r.text)
        body = r.json()
        self.assertEqual(body["status"], "success")
        self.assertEqual(body["finding_id"], old_id)
        self.assertEqual(body["project"], proj)
        # Project mismatch still returns 404.
        r = self.client.get(f"/api/findings/{old_id}/duplicates?project={other}")
        self.assertEqual(r.status_code, 404)

        # Selected-ID report also resolves findings beyond the 500-row project_findings cap.
        r = self.client.get(f"/api/projects/{proj}/program/report?format=json&finding_ids={old_id}")
        self.assertEqual(r.status_code, 200, r.text)
        selected_report = r.json()
        self.assertEqual(selected_report["finding_count"], 1)
        self.assertEqual(selected_report["findings"][0]["id"], old_id)


class BountyProgramUiStaticTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = INDEX_HTML.read_text(encoding="utf-8")
        cls.js = BOUNTY_JS.read_text(encoding="utf-8")
        cls.scope_js = SCOPE_JS.read_text(encoding="utf-8")

    def test_bounty_ui_program_scope_markers_and_safe_dom(self):
        for marker in (
            "Bug Bounty Custom Headers",
            "Bug Bounty Program Scope",
            "bountyHeadersSection",
            "bountyProgramSection",
            "programImportForm",
            "importBountyProgram",
            "analyzeProgramDuplicates",
            "programReportUrl",
            "programPlatformSelect",
            "programScopeData",
            "programMergeCheckbox",
            "Export Program Report (Markdown)",
            "Analyze Duplicates",
            "No program imported",
            "/program/import",
            "/program/report?format=markdown",
            "/program/duplicates",
            "/api/projects/",
            "strict_mode: true",
            "Loading…",
            "program-loading",
            "appendKey",
            "hackerone",
            "bugcrowd",
            "yeswehack",
            "generic",
            "proxsynthBountyUi",
            "proxsynth-project-changed",
            "MutationObserver",
        ):
            self.assertIn(marker, self.js, f"bounty_ui.js missing {marker}")
        self.assertNotIn("innerHTML", self.js, "bounty_ui.js must never use unsafe HTML sinks")
        self.assertNotIn("innerHTML", self.html, "index.html must never use unsafe HTML sinks")

    def test_index_mount_script_and_size_budget(self):
        self.assertIn('<div id="scopeBountyMount"></div>', self.html)
        self.assertIn("/static/js/bounty_ui.js", self.html)
        self.assertLess(len(self.html.encode("utf-8")), 720_000, "index.html exceeded 720,000 byte budget")
        self.assertEqual(self.html.count("<template"), self.html.count("</template>"))
        for symbol in ("proxsynthScope", "loadEngagementScope", "saveEngagementScope", "renderBanner"):
            self.assertIn(symbol, self.scope_js)


if __name__ == "__main__":
    unittest.main()
