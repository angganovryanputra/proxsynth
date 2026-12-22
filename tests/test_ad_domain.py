"""Regression tests for the AD domain pack (ad_graph + ad_oracle)."""

from __future__ import annotations

import io
import json
import os
import shutil
import unittest
import uuid
import zipfile

from backend import oracles  # noqa: F401  (registers AD oracles)
from backend.ad_graph import (
    CATEGORIES,
    acl_abuse_paths,
    adcs_findings,
    audit_ad_offline,
    build_plan,
    dcsync_principals,
    delegation_findings,
    dns_srv_lookup,
    execute_role,
    import_bloodhound_zip,
    import_certipy_json,
    import_nxc_json,
    ldap_rootdse_fallback,
    parse_asrep_output,
    parse_kerberoast_output,
    shortest_path_to_da,
    trust_findings,
    upsert_ad_edge,
    upsert_ad_object,
)
from backend.coverage_taxonomy import DOMAIN_CATEGORIES, std_control
from backend.database import (
    ADCertificateTemplate,
    ADDomainInfo,
    ADEdge,
    ADObject,
    DomainCoverageCell,
    EngagementScope,
    EvidenceRecord,
    Finding,
    SessionLocal,
    init_db,
)
from backend.domain_coverage import ensure_cells
from backend.evidence_store import EVIDENCE_ROOT, store_blob, verify_evidence
from backend.finding_store import record_finding
from backend.oracles.registry import verify_finding
from backend.scope_policy import check as scope_check, upsert_scope
from backend.tool_provisioner import ensure as ensure_capability, reset_cache

ASREP_SAMPLE = "$krb5asrep$23$svc@CORP.LAB:abcdef0123456789abcdef0123456789"
KERB_SAMPLE = "$krb5tgs$23$*svc_sql$CORP.LAB$MSSQLSvc/dc.corp.lab:1433*$ABCDEF0123456789"


def _bloodhound_zip_bytes() -> bytes:
    users = [{
        "ObjectIdentifier": "S-1-5-21-7-1-1001",
        "Properties": {
            "name": "ALICE@CORP.LAB",
            "samaccountname": "alice",
            "enabled": True,
            "dontreqpreauth": True,
            "description": "AS-REP roastable user",
        },
        "Aces": [{
            "PrincipalSID": "S-1-5-21-7-1-1001",
            "PrincipalName": "ALICE@CORP.LAB",
            "RightName": "GenericAll",
            "ObjectSID": "S-1-5-21-7-1-2001",
        }],
    }]
    groups = [
        {
            "ObjectIdentifier": "S-1-5-21-7-1-2001",
            "Properties": {"name": "HELPDESK@CORP.LAB", "samaccountname": "helpdesk"},
            "Members": [],
        },
        {
            "ObjectIdentifier": "S-1-5-21-7-1-2002",
            "Properties": {"name": "DOMAIN ADMINS@CORP.LAB", "samaccountname": "Domain Admins"},
            "Members": [{"ObjectIdentifier": "S-1-5-21-7-1-2001", "ObjectType": "Group"}],
        },
    ]
    computers = [{
        "ObjectIdentifier": "S-1-5-21-7-1-3001",
        "Properties": {
            "name": "DC01.CORP.LAB",
            "samaccountname": "DC01$",
            "enabled": True,
            "unconstraineddelegation": True,
        },
        "Aces": [],
    }]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("20240101_users.json", json.dumps(users))
        zf.writestr("20240101_groups.json", json.dumps(groups))
        zf.writestr("20240101_computers.json", json.dumps(computers))
    return buf.getvalue()


def _certipy_payload(extra_flags=None) -> dict:
    vulns = {"ESC1": "Enrollee can specify SAN"}
    if extra_flags:
        vulns.update(extra_flags)
    return {
        "Certificate Templates": {
            "VulnTemplate": {
                "Template Name": "VulnTemplate",
                "Enabled": True,
                "Client Authentication": True,
                "Enrollment Rights": ["Domain Users", "Authenticated Users"],
                "[!] Vulnerabilities": vulns,
            }
        }
    }


class TestAdDomain(unittest.TestCase):
    def setUp(self):
        init_db()
        self._old_provider = os.environ.get("PROXSYNTH_TOOL_PROVIDER")
        self._old_live = os.environ.get("PROXSYNTH_LIVE")
        os.environ["PROXSYNTH_TOOL_PROVIDER"] = "mock"
        os.environ.pop("PROXSYNTH_LIVE", None)
        reset_cache()
        self.project = f"test_ad_domain_{uuid.uuid4().hex[:10]}"
        self.db = SessionLocal()

    def tearDown(self):
        try:
            self._cleanup()
        finally:
            self.db.close()
            if self._old_provider is None:
                os.environ.pop("PROXSYNTH_TOOL_PROVIDER", None)
            else:
                os.environ["PROXSYNTH_TOOL_PROVIDER"] = self._old_provider
            if self._old_live is None:
                os.environ.pop("PROXSYNTH_LIVE", None)
            else:
                os.environ["PROXSYNTH_LIVE"] = self._old_live
            reset_cache()

    def _cleanup(self):
        proj = self.project.strip().lower()
        self.db.expire_all()
        ev_ids = [r.evidence_id for r in self.db.query(EvidenceRecord).filter(EvidenceRecord.project == proj).all()]
        if ev_ids:
            self.db.query(Finding).filter(Finding.evidence_id.in_(ev_ids)).delete(synchronize_session=False)
        self.db.query(EvidenceRecord).filter(EvidenceRecord.project == proj).delete(synchronize_session=False)
        self.db.query(ADObject).filter(ADObject.project == proj).delete(synchronize_session=False)
        self.db.query(ADEdge).filter(ADEdge.project == proj).delete(synchronize_session=False)
        self.db.query(ADCertificateTemplate).filter(ADCertificateTemplate.project == proj).delete(synchronize_session=False)
        self.db.query(ADDomainInfo).filter(ADDomainInfo.project == proj).delete(synchronize_session=False)
        self.db.query(DomainCoverageCell).filter(DomainCoverageCell.project == proj).delete(synchronize_session=False)
        self.db.query(EngagementScope).filter(EngagementScope.project == proj).delete(synchronize_session=False)
        self.db.commit()
        try:
            shutil.rmtree(EVIDENCE_ROOT / proj, ignore_errors=True)
        except Exception:
            pass

    def _project_findings(self, category=None):
        self.db.expire_all()
        proj = self.project.strip().lower()
        ev_ids = [r.evidence_id for r in self.db.query(EvidenceRecord).filter(EvidenceRecord.project == proj).all()]
        if not ev_ids:
            return []
        q = self.db.query(Finding).filter(Finding.evidence_id.in_(ev_ids))
        if category:
            q = q.filter(Finding.category == category)
        return q.order_by(Finding.id.asc()).all()

    def _cell(self, category, domain="corp.lab"):
        self.db.expire_all()
        return (
            self.db.query(DomainCoverageCell)
            .filter(
                DomainCoverageCell.project == self.project.strip().lower(),
                DomainCoverageCell.domain == "AD",
                DomainCoverageCell.target_kind == "domain",
                DomainCoverageCell.target_id == domain,
                DomainCoverageCell.category == category,
            )
            .first()
        )

    # ------------------------------------------------------------------ imports
    def test_bloodhound_zip_import_graph_and_acl_paths(self):
        counts = import_bloodhound_zip(_bloodhound_zip_bytes(), self.project, "camp1", db=self.db)
        self.assertEqual(counts, {"users": 1, "groups": 2, "computers": 1, "ous": 0, "gpos": 0, "edges": 2})

        proj = self.project.strip().lower()
        objs = self.db.query(ADObject).filter(ADObject.project == proj).all()
        self.assertEqual(len(objs), 4)
        by_sam = {o.samaccountname.lower(): o for o in objs if o.samaccountname}
        self.assertIn("alice", by_sam)
        self.assertTrue(by_sam["alice"].to_dict()["flags"].get("dontreqpreauth"))
        self.assertTrue(by_sam["domain admins"].to_dict()["flags"].get("is_domain_admin"))
        # member of Domain Admins inherits the admin marker
        self.assertTrue(by_sam["helpdesk"].to_dict()["flags"].get("is_domain_admin"))

        edges = self.db.query(ADEdge).filter(ADEdge.project == proj).all()
        rels = {(e.src.lower(), e.dst.lower(), e.relation.lower()) for e in edges}
        self.assertIn(("alice@corp.lab", "helpdesk@corp.lab", "genericall"), rels)
        self.assertIn(("helpdesk@corp.lab", "domain admins@corp.lab", "member_of"), rels)

        with self.db.no_autoflush:
            pass
        paths = acl_abuse_paths(self.project, db=self.db)
        abuse = [p for p in paths if p["relation"].lower() == "genericall"]
        self.assertEqual(len(abuse), 1)
        self.assertEqual(abuse[0]["src"].lower(), "alice@corp.lab")
        self.assertEqual(abuse[0]["dst"].lower(), "helpdesk@corp.lab")
        self.assertTrue(abuse[0]["reaches_admin"])

        sp = shortest_path_to_da(self.project, start="alice", db=self.db)
        self.assertTrue(sp["found"])
        self.assertGreaterEqual(sp["hops"], 1)
        self.assertIn("domain admins", sp["path"][-1].lower())
        self.assertEqual(len(sp["path"]), sp["hops"] + 1)

        deleg = delegation_findings(self.project, db=self.db)
        self.assertTrue(any(d["type"] == "unconstrained" and "DC01" in d["principal"] for d in deleg))

    def test_certipy_import_and_adcs_findings(self):
        payload = _certipy_payload({"ESC8": "Relay to HTTP endpoint"})
        res = import_certipy_json(payload, self.project, "camp1", db=self.db)
        self.assertEqual(res["templates"], 1)
        self.assertEqual(res["esc"], 1)

        findings = adcs_findings(self.project, db=self.db)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["template"], "VulnTemplate")
        self.assertEqual(findings[0]["esc_flags"], ["ESC1", "ESC8"])
        self.assertIn("Domain Users", findings[0]["enrollment_rights"])

        # JSON string + file-path payloads also work
        res2 = import_certipy_json(json.dumps(_certipy_payload()), self.project, "camp1", db=self.db)
        self.assertEqual(res2["templates"], 1)

    def test_nxc_import_and_parsers(self):
        nxc = [{
            "host": "dc01.corp.lab",
            "domain": "corp.lab",
            "users": [{"username": "alice", "domain": "corp.lab"}, {"username": "bob"}],
            "groups": [{"name": "Helpdesk", "members": ["alice"]}],
        }]
        res = import_nxc_json(json.dumps(nxc), self.project, "camp1", db=self.db)
        self.assertEqual(res["users"], 2)
        self.assertEqual(res["groups"], 1)
        self.assertEqual(res["computers"], 1)
        self.assertEqual(res["edges"], 1)
        proj = self.project.strip().lower()
        names = {o.name.lower() for o in self.db.query(ADObject).filter(ADObject.project == proj).all()}
        self.assertTrue({"alice", "bob", "helpdesk", "dc01.corp.lab"} <= names)

        asrep = parse_asrep_output(f"some banner\n{ASREP_SAMPLE}\n")
        self.assertEqual(len(asrep), 1)
        self.assertEqual(asrep[0]["samaccountname"], "svc")
        self.assertEqual(asrep[0]["domain"], "CORP.LAB")
        self.assertEqual(parse_asrep_output("no hashes here"), [])

        kerb = parse_kerberoast_output(KERB_SAMPLE)
        self.assertEqual(len(kerb), 1)
        self.assertEqual(kerb[0]["samaccountname"], "svc_sql")
        self.assertEqual(kerb[0]["domain"], "CORP.LAB")
        self.assertEqual(kerb[0]["spn"], "MSSQLSvc/dc.corp.lab:1433")
        self.assertEqual(parse_kerberoast_output("nothing"), [])

        # Offline-safe helper contract
        self.assertFalse(dns_srv_lookup("")["ok"])
        self.assertFalse(ldap_rootdse_fallback("")["ok"])

    def test_manual_objects_edges_dcsync(self):
        uid = upsert_ad_object(
            self.project, "camp1", domain="corp.lab", object_type="user",
            name="bob", samaccountname="bob", sid="S-1-5-21-9-1001",
            flags={"dcsync": True, "useraccountcontrol": 524288,
                   "msds-allowedtodelegate": ["svc/app.corp.lab"]},
        )
        did = upsert_ad_object(
            self.project, "camp1", domain="corp.lab", object_type="group",
            name="Domain Admins", samaccountname="Domain Admins", sid="S-1-5-21-9-2001",
            flags={"is_domain_admin": True},
        )
        eid = upsert_ad_edge(self.project, "camp1", src="bob", dst="Domain Admins", relation="GenericAll")
        self.assertIsInstance(uid, int)
        self.assertIsInstance(did, int)
        self.assertIsInstance(eid, int)
        # upsert is idempotent
        self.assertEqual(
            upsert_ad_object(self.project, "camp1", domain="corp.lab", object_type="user",
                             name="bob", sid="S-1-5-21-9-1001", flags={"dcsync": True}) is not None,
            True,
        )
        self.assertEqual(len(self.db.query(ADObject).filter(ADObject.project == self.project.strip().lower()).all()), 2)

        dc = dcsync_principals(self.project, db=self.db)
        self.assertTrue(any(d["principal"].lower() == "bob" for d in dc))

        deleg = delegation_findings(self.project, db=self.db)
        types = {d["type"] for d in deleg if d["principal"].lower() == "bob"}
        self.assertIn("unconstrained", types)
        self.assertIn("constrained", types)

        sp = shortest_path_to_da(self.project, start="bob", db=self.db)
        self.assertTrue(sp["found"])
        self.assertEqual(sp["path"][-1], "Domain Admins")

    # ------------------------------------------------------------------ audit
    def test_audit_asrep_finding_verified_and_cell_vulnerable(self):
        fixture = {"domain": "corp.lab", "asrep_output": ASREP_SAMPLE}
        res = audit_ad_offline(self.project, "camp1", fixture=fixture, db=self.db)
        self.assertEqual(res["status"], "DONE")
        self.assertGreaterEqual(len(res["findings"]), 1)

        asrep = [f for f in res["findings"] if f["category"] == "ASREP_ROASTABLE"]
        self.assertEqual(len(asrep), 1)
        f = asrep[0]
        self.assertEqual(f["platform"], "AD")
        self.assertEqual(f["mitre_attack_id"], std_control("AD", "ASREP_ROASTABLE"))
        self.assertEqual(f["verification_status"], "VERIFIED_BY_ORACLE")
        self.assertEqual(f["oracle_verdict"], "VERIFIED")
        self.assertIn("ASREP", f["oracle_name"].upper())

        ev = verify_evidence(f["evidence_id"], db=self.db)
        self.assertTrue(ev["valid"], ev)
        self.assertEqual(ev["platform"], "AD")

        ver = verify_finding(finding_id=f["id"], project=self.project, db=self.db)
        self.assertEqual(ver["verdict"], "VERIFIED")
        self.assertEqual(ver["oracle_name"], "AD_ASREP_ORACLE")

        cell = self._cell("ASREP_ROASTABLE")
        self.assertIsNotNone(cell)
        self.assertEqual(cell.status, "VULNERABLE")
        self.assertEqual(cell.evidence_id, f["evidence_id"])
        # all 14 AD categories seeded
        self.db.expire_all()
        cells = (
            self.db.query(DomainCoverageCell)
            .filter(
                DomainCoverageCell.project == self.project.strip().lower(),
                DomainCoverageCell.domain == "AD",
                DomainCoverageCell.target_id == "corp.lab",
            )
            .all()
        )
        self.assertEqual(len(cells), len(DOMAIN_CATEGORIES["AD"]))

    def test_audit_kerberoast_and_password_policy_and_signing(self):
        fixture = {
            "domain": "corp.lab",
            "kerberoast_output": KERB_SAMPLE,
            "password_policy": {"minpwdlength": 7, "lockoutthreshold": 0},
            "signing": "disabled",
        }
        res = audit_ad_offline(self.project, "camp1", fixture=fixture, db=self.db)
        self.assertEqual(res["status"], "DONE")
        by_cat = {}
        for f in res["findings"]:
            by_cat.setdefault(f["category"], []).append(f)
        for cat in ("KERBEROASTABLE", "PASSWORD_POLICY", "SMB_SIGNING_RELAY"):
            self.assertIn(cat, by_cat)
            self.assertTrue(all(f["verification_status"] == "VERIFIED_BY_ORACLE" for f in by_cat[cat]))
            self.assertEqual(self._cell(cat).status, "VULNERABLE")

    def test_audit_bloodhound_acl_finding_verified(self):
        fixture = {"domain": "corp.lab", "bloodhound_zip": _bloodhound_zip_bytes()}
        res = audit_ad_offline(self.project, "camp1", fixture=fixture, db=self.db)
        self.assertEqual(res["status"], "DONE")
        acl = [f for f in res["findings"] if f["category"] == "ACL_ABUSE_PATH"]
        self.assertGreaterEqual(len(acl), 1)
        for f in acl:
            self.assertEqual(f["platform"], "AD")
            self.assertEqual(f["verification_status"], "VERIFIED_BY_ORACLE")
            self.assertEqual(f["oracle_verdict"], "VERIFIED")
            self.assertTrue(verify_evidence(f["evidence_id"], db=self.db)["valid"])
            ver = verify_finding(finding_id=f["id"], project=self.project, db=self.db)
            self.assertEqual(ver["verdict"], "VERIFIED")
            self.assertEqual(ver["oracle_name"], "AD_ACL_ABUSE_PATH_ORACLE")

        cell = self._cell("ACL_ABUSE_PATH")
        self.assertIsNotNone(cell)
        self.assertEqual(cell.status, "VULNERABLE")

        # Delegation from the BloodHound computer fixture is also caught.
        deleg = [f for f in res["findings"] if f["category"] == "DELEGATION"]
        self.assertGreaterEqual(len(deleg), 1)
        self.assertEqual(deleg[0]["oracle_verdict"], "VERIFIED")

    def test_audit_scope_out_of_scope_creates_no_evidence(self):
        upsert_scope(self.project, allowed_domains=["lab.local"])
        self.assertFalse(scope_check(self.project, "corp.example", "ad", domain="corp.example")["allowed"])
        res = audit_ad_offline(
            self.project, "camp1",
            fixture={"domain": "corp.example", "asrep_output": ASREP_SAMPLE.replace("CORP.LAB", "CORP.EXAMPLE")},
            db=self.db,
        )
        self.assertEqual(res["status"], "OUT_OF_SCOPE")
        self.assertIn("OUT_OF_SCOPE", res["reason"])
        self.assertEqual(res["findings"], [])
        self.assertEqual(res["cells_updated"], 0)
        self.db.expire_all()
        self.assertEqual(
            self.db.query(EvidenceRecord).filter(EvidenceRecord.project == self.project.strip().lower()).count(),
            0,
        )
        self.assertEqual(
            self.db.query(DomainCoverageCell).filter(DomainCoverageCell.project == self.project.strip().lower()).count(),
            0,
        )

    def test_audit_trust_fixture_creates_trust_finding(self):
        fixture = {
            "domain": "corp.lab",
            "trusts": [{"target_domain": "partner.lab", "direction": "bidirectional"}],
        }
        res = audit_ad_offline(self.project, "camp1", fixture=fixture, db=self.db)
        self.assertEqual(res["status"], "DONE")
        trust = [f for f in res["findings"] if f["category"] == "TRUST_ABUSE"]
        self.assertEqual(len(trust), 1)
        self.assertEqual(trust[0]["oracle_verdict"], "VERIFIED")
        self.assertEqual(self._cell("TRUST_ABUSE").status, "VULNERABLE")
        items = trust_findings(self.project, db=self.db)
        self.assertEqual(len(items), 1)

    def test_audit_certipy_fixture_adcs_finding(self):
        fixture = {"domain": "corp.lab", "certipy_json": _certipy_payload()}
        res = audit_ad_offline(self.project, "camp1", fixture=fixture, db=self.db)
        self.assertEqual(res["status"], "DONE")
        adcs = [f for f in res["findings"] if f["category"] == "ADCS_ESC"]
        self.assertEqual(len(adcs), 1)
        self.assertEqual(adcs[0]["verification_status"], "VERIFIED_BY_ORACLE")
        self.assertEqual(adcs[0]["oracle_verdict"], "VERIFIED")
        self.assertEqual(adcs[0]["oracle_name"], "AD_ADCS_ESC_ORACLE")
        self.assertEqual(self._cell("ADCS_ESC").status, "VULNERABLE")

    def test_oracle_explicit_negative_is_refuted(self):
        ev = store_blob(
            self.project, "TOOL_OUTPUT", "no asrep hashes found",
            filename="negative.json", campaign_id="camp1", platform="AD",
            target_ref="corp.lab", summary={"asrep": False, "verified": False},
            raw_excerpt="no asrep hashes found", tool="test", db=self.db,
        )
        rec = record_finding(
            self.project, title="Negative ASREP", severity="LOW", category="ASREP_ROASTABLE",
            platform="AD", evidence_id=ev["evidence_id"], evidence_text="no asrep hashes found",
            control_ref=std_control("AD", "ASREP_ROASTABLE"), mitre_attack_id=std_control("AD", "ASREP_ROASTABLE"),
            db=self.db,
        )
        self.assertEqual(rec["status"], "created")
        ver = verify_finding(finding_id=rec["finding"]["id"], project=self.project, db=self.db)
        self.assertEqual(ver["verdict"], "REFUTED")
        self.assertEqual(ver["oracle_name"], "AD_ASREP_ORACLE")
        self.db.expire_all()
        f = self.db.query(Finding).filter(Finding.id == rec["finding"]["id"]).first()
        self.assertEqual(f.verification_status, "FALSE_POSITIVE")

    # ------------------------------------------------------------------ execute_role
    def test_execute_role_discover_offline(self):
        res = execute_role_api("ad:discover", {"domain": "corp.lab"}, self.project)
        self.assertEqual(res["status"], "DONE")
        self.assertEqual(res["domain"], "corp.lab")
        self.assertEqual(res["cells_seeded"], len(DOMAIN_CATEGORIES["AD"]))
        self.assertEqual(res["domain_info"]["domain"], "corp.lab")

    def test_execute_role_roast_audit_offline(self):
        res = execute_role_api(
            "ad:roast_audit",
            {"domain": "corp.lab", "asrep_output": ASREP_SAMPLE},
            self.project,
        )
        self.assertEqual(res["status"], "DONE")
        cats = {f["category"] for f in res["findings"]}
        self.assertIn("ASREP_ROASTABLE", cats)
        self.assertTrue(all(f["oracle_verdict"] == "VERIFIED" for f in res["findings"]))
        self.assertEqual(self._cell("ASREP_ROASTABLE").status, "VULNERABLE")

    def test_execute_role_adcs_acl_delegation_trust_bloodhound_anon(self):
        adcs_res = execute_role_api(
            "ad:adcs_audit",
            {"domain": "corp.lab", "certipy_json": _certipy_payload()},
            self.project + "_a",
        )
        self.assertEqual(adcs_res["status"], "DONE")
        self.assertTrue(any(f["category"] == "ADCS_ESC" and f["oracle_verdict"] == "VERIFIED" for f in adcs_res["findings"]))

        acl_res = execute_role_api(
            "ad:acl_pathfind",
            {"domain": "corp.lab", "bloodhound_zip": _bloodhound_zip_bytes()},
            self.project + "_b",
        )
        self.assertEqual(acl_res["status"], "DONE")
        self.assertTrue(any(f["category"] == "ACL_ABUSE_PATH" and f["oracle_verdict"] == "VERIFIED" for f in acl_res["findings"]))

        deleg_res = execute_role_api(
            "ad:delegation_audit",
            {"domain": "corp.lab", "bloodhound_zip": _bloodhound_zip_bytes()},
            self.project + "_c",
        )
        self.assertEqual(deleg_res["status"], "DONE")
        self.assertTrue(any(f["category"] == "DELEGATION" and f["oracle_verdict"] == "VERIFIED" for f in deleg_res["findings"]))

        trust_res = execute_role_api(
            "ad:trust_audit",
            {"domain": "corp.lab", "trusts": [{"target_domain": "partner.lab", "direction": "bidirectional"}]},
            self.project + "_d",
        )
        self.assertEqual(trust_res["status"], "DONE")
        self.assertTrue(any(f["category"] == "TRUST_ABUSE" and f["oracle_verdict"] == "VERIFIED" for f in trust_res["findings"]))

        bh_res = execute_role_api(
            "ad:bloodhound",
            {"domain": "corp.lab", "bloodhound_zip": _bloodhound_zip_bytes()},
            self.project + "_e",
        )
        self.assertEqual(bh_res["status"], "DONE")

        anon_res = execute_role_api(
            "ad:anon_enum",
            {
                "domain": "corp.lab",
                "nxc_json": {"host": "dc01.corp.lab", "domain": "corp.lab",
                             "users": [{"username": "alice"}], "groups": ["Helpdesk"]},
            },
            self.project + "_f",
        )
        self.assertEqual(anon_res["status"], "DONE")
        self.assertTrue(any(f["category"] == "USERNAME_ENUM" and f["oracle_verdict"] == "VERIFIED" for f in anon_res["findings"]))

        # extra project cleanup for suffixed projects used above
        for suffix in ("_a", "_b", "_c", "_d", "_e", "_f"):
            self._cleanup_project(self.project + suffix)

    def _cleanup_project(self, project):
        proj = project.strip().lower()
        self.db.expire_all()
        ev_ids = [r.evidence_id for r in self.db.query(EvidenceRecord).filter(EvidenceRecord.project == proj).all()]
        if ev_ids:
            self.db.query(Finding).filter(Finding.evidence_id.in_(ev_ids)).delete(synchronize_session=False)
        self.db.query(EvidenceRecord).filter(EvidenceRecord.project == proj).delete(synchronize_session=False)
        self.db.query(ADObject).filter(ADObject.project == proj).delete(synchronize_session=False)
        self.db.query(ADEdge).filter(ADEdge.project == proj).delete(synchronize_session=False)
        self.db.query(ADCertificateTemplate).filter(ADCertificateTemplate.project == proj).delete(synchronize_session=False)
        self.db.query(ADDomainInfo).filter(ADDomainInfo.project == proj).delete(synchronize_session=False)
        self.db.query(DomainCoverageCell).filter(DomainCoverageCell.project == proj).delete(synchronize_session=False)
        self.db.query(EngagementScope).filter(EngagementScope.project == proj).delete(synchronize_session=False)
        self.db.commit()
        try:
            shutil.rmtree(EVIDENCE_ROOT / proj, ignore_errors=True)
        except Exception:
            pass

    def test_execute_role_without_fixture_skips_offline(self):
        res = execute_role_api("ad:roast_audit", {}, self.project)
        self.assertEqual(res["status"], "SKIPPED_OFFLINE")
        self.assertEqual(res["findings"], [])
        res2 = execute_role_api("ad:discover", {}, self.project)
        self.assertEqual(res2["status"], "SKIPPED_OFFLINE")

    # ------------------------------------------------------------------ plan / provisioning
    def test_build_plan_seeds_cells_and_all_roles(self):
        specs = build_plan(self.project, "camp1", "ad://corp.lab")
        expected_roles = {
            "ad:discover", "ad:anon_enum", "ad:roast_audit", "ad:bloodhound",
            "ad:acl_pathfind", "ad:adcs_audit", "ad:delegation_audit", "ad:trust_audit",
        }
        self.assertEqual({s["role"] for s in specs}, expected_roles)
        self.assertEqual(len(specs), len(expected_roles))
        self.assertEqual(len({s["dedupe_key"] for s in specs}), len(specs))
        for s in specs:
            for key in ("role", "objective", "dedupe_key", "priority", "inputs"):
                self.assertIn(key, s)
            self.assertEqual(s["inputs"]["domain"], "corp.lab")

        proj = self.project.strip().lower()
        self.db.expire_all()
        cells = (
            self.db.query(DomainCoverageCell)
            .filter(
                DomainCoverageCell.project == proj,
                DomainCoverageCell.domain == "AD",
                DomainCoverageCell.target_id == "corp.lab",
                DomainCoverageCell.target_kind == "domain",
            )
            .all()
        )
        self.assertEqual(len(cells), 14)
        self.assertEqual({c.category for c in cells}, set(DOMAIN_CATEGORIES["AD"]))
        self.assertEqual(CATEGORIES, list(DOMAIN_CATEGORIES["AD"]))
        di = self.db.query(ADDomainInfo).filter(ADDomainInfo.project == proj, ADDomainInfo.domain == "corp.lab").first()
        self.assertIsNotNone(di)

        # calls are idempotent
        specs2 = build_plan(self.project, "camp1", "corp.lab")
        self.assertEqual(len(specs2), 8)

    def test_capability_fallback_names_exist(self):
        res = ensure_capability("ad.acl_path", project=self.project)
        self.assertEqual(res["status"], "fallback")
        self.assertEqual(res["fallback_py"], "backend.ad_graph.acl_abuse_paths")
        import backend.ad_graph as adg

        for fn_name in ("dns_srv_lookup", "ldap_rootdse_fallback", "acl_abuse_paths"):
            self.assertTrue(callable(getattr(adg, fn_name, None)))


def execute_role_api(role, inputs, project):
    import asyncio

    return asyncio.run(execute_role(role=role, inputs=inputs, project=project, campaign_id="camp1"))


if __name__ == "__main__":
    unittest.main()
