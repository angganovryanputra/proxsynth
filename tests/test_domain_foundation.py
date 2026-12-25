"""Regression tests for the cross-domain foundation:
- schema/migrations columns
- evidence store hash + verify + anti-hallucination gate evidence path
- scope policy per-domain checks
- oracle registry dispatch + verification
- domain coverage atomic claims + scoring
- target classifier
"""

import json
import os
import unittest
import uuid

from backend.database import (
    SessionLocal,
    init_db,
    Finding,
    HttpLog,
    EvidenceRecord,
    ProtocolExchange,
    EngagementScope,
    EngagementInput,
    DomainCoverageCell,
    ToolCapability,
    CveRecord,
    ADObject,
    ADEdge,
    MobileApp,
    FirmwareImage,
    OTDevice,
)
from backend.evidence_store import store_blob, verify_evidence, store_exchange
from backend.scope_policy import check, upsert_scope, check_ot_write, load_scope
from backend.domain_coverage import (
    ensure_cells,
    claim_domain_cell,
    update_domain_cell,
    next_untested_domain_cells,
    domain_coverage_score,
)
from backend.coverage_taxonomy import DOMAIN_CATEGORIES, all_categories, std_control
from backend.target_classifier import classify_target
from backend.oracles.base import OracleResult
from backend.oracles import register_oracle, verify_finding, get_oracle
from backend.finding_store import record_finding
from backend.tool_catalog import CAPABILITIES, list_capabilities, capabilities_for_platform, capability_plan


class TestDomainFoundation(unittest.TestCase):
    def setUp(self):
        init_db()
        self.project = f"test_fnd_{uuid.uuid4().hex[:8]}"
        self.db = SessionLocal()

    def tearDown(self):
        try:
            from sqlalchemy import or_ as _or
            ev_ids = [r[0] for r in self.db.query(EvidenceRecord.evidence_id).filter(
                EvidenceRecord.project == self.project).all()]
            conds = [Finding.category.like("FND_TEST%"), Finding.title.like("FND_TEST%")]
            if ev_ids:
                conds.append(Finding.evidence_id.in_(ev_ids))
            self.db.query(Finding).filter(_or(*conds)).delete(synchronize_session=False)
            self.db.query(DomainCoverageCell).filter(DomainCoverageCell.project == self.project).delete(synchronize_session=False)
            self.db.query(EvidenceRecord).filter(EvidenceRecord.project == self.project).delete(synchronize_session=False)
            self.db.query(EngagementScope).filter(EngagementScope.project == self.project).delete(synchronize_session=False)
            self.db.query(ProtocolExchange).filter(ProtocolExchange.project == self.project).delete(synchronize_session=False)
            self.db.commit()
        finally:
            self.db.close()

    def test_tables_and_columns_exist(self):
        # new tables are queryable
        for model in (EvidenceRecord, ProtocolExchange, EngagementScope, EngagementInput,
                      DomainCoverageCell, ToolCapability, CveRecord, ADObject, ADEdge,
                      MobileApp, FirmwareImage, OTDevice):
            self.db.query(model).limit(1).all()
        # target_asset / target_service columns
        from backend.database import TargetAsset, TargetService
        cols_a = {c.name for c in TargetAsset.__table__.columns}
        self.assertIn("asset_type", cols_a)
        self.assertIn("platform", cols_a)
        cols_s = {c.name for c in TargetService.__table__.columns}
        for c in ("transport", "tls", "product", "version", "metadata_json"):
            self.assertIn(c, cols_s)
        cols_f = {c.name for c in Finding.__table__.columns}
        for c in ("evidence_id", "platform", "control_ref", "mitre_attack_id", "iec62443_ref"):
            self.assertIn(c, cols_f)
        self.assertTrue(Finding.__table__.columns["log_id"].nullable)

    def test_evidence_store_roundtrip_and_tamper(self):
        ev = store_blob(self.project, "TOOL_OUTPUT", "hello-world-evidence", filename="a.txt")
        self.assertTrue(ev["evidence_id"])
        self.assertEqual(verify_evidence(ev["evidence_id"], db=self.db)["valid"], True)
        # tamper with the file -> hash mismatch
        with open(ev["path"], "w", encoding="utf-8") as fh:
            fh.write("tampered")
        res = verify_evidence(ev["evidence_id"], db=self.db)
        self.assertFalse(res["valid"])
        self.assertEqual(res["reason"], "HASH_MISMATCH")

    def test_store_exchange_creates_evidence(self):
        ex = store_exchange(
            self.project, dst="10.0.0.5", dst_port=445, protocol="SMB",
            request=b"\x00\x01", response=b"\x02\x03", parsed={"signing": False},
            campaign_id="c1",
        )
        self.assertTrue(ex["evidence_id"])
        self.assertTrue(verify_evidence(ex["evidence_id"], db=self.db)["valid"])
        row = self.db.query(ProtocolExchange).filter(ProtocolExchange.exchange_id == ex["exchange_id"]).first()
        self.assertIsNotNone(row)
        self.assertEqual(row.protocol, "SMB")

    def test_finding_store_gate_rejects_non_http_without_evidence(self):
        r = record_finding(self.project, "FND_TEST no evidence", "HIGH", "SMB_SIGNING", "NETWORK", "")
        self.assertEqual(r["status"], "rejected")
        self.assertEqual(r["error_code"], "ANTI_HALLUCINATION_GATE_REJECTED")
        # with invalid evidence id
        r2 = record_finding(self.project, "FND_TEST bad evidence", "HIGH", "SMB_SIGNING", "NETWORK", "does-not-exist")
        self.assertEqual(r2["status"], "rejected")
        self.assertEqual(r2["error_code"], "EVIDENCE_NOT_FOUND")
        # with valid evidence
        ev = store_blob(self.project, "PROTOCOL_EXCHANGE", json.dumps({"verified": True}), filename="x.json")
        r3 = record_finding(self.project, "FND_TEST ok", "HIGH", "SMB_SIGNING", "NETWORK", ev["evidence_id"],
                            log_id=None, control_ref="CWE-757")
        self.assertEqual(r3["status"], "created")
        self.assertEqual(r3["finding"]["platform"], "NETWORK")
        self.assertEqual(r3["finding"]["evidence_id"], ev["evidence_id"])

    def test_gateway_validate_ground_truth_accepts_evidence(self):
        from mcp_core.gateway import validate_ground_truth, GroundTruthValidationError
        ev = store_blob(self.project, "TOOL_OUTPUT", "gt", filename="g.txt")
        rec = validate_ground_truth(self.db, self.project, evidence_id=ev["evidence_id"])
        self.assertEqual(rec.evidence_id, ev["evidence_id"])
        with self.assertRaises(GroundTruthValidationError):
            validate_ground_truth(self.db, self.project)
        with self.assertRaises(GroundTruthValidationError):
            validate_ground_truth(self.db, self.project, evidence_id="missing")

    def test_scope_policy_per_domain(self):
        upsert_scope(self.project, allowed_cidrs=["10.10.0.0/24"], allowed_ports=[443, 445],
                     allowed_domains=["corp.lab"], allowed_firmware_hashes=["abc123"],
                     allowed_packages=["com.allowed.app"], device_serials=["emulator-5554"],
                     allowed_ot_endpoints=["10.20.0.5:502"], ot_write_policy="read_only")
        self.assertTrue(check(self.project, "10.10.0.7", "port_scan", port=445)["allowed"])
        self.assertFalse(check(self.project, "10.10.0.7", "port_scan", port=22)["allowed"])
        self.assertFalse(check(self.project, "192.168.1.5", "port_scan", port=443)["allowed"])
        self.assertTrue(check(self.project, "dc.corp.lab", "ad", domain="dc.corp.lab")["allowed"])
        self.assertFalse(check(self.project, "evil.example", "ad", domain="evil.example")["allowed"])
        self.assertTrue(check(self.project, "fw.bin", "firmware", firmware_hash="abc123")["allowed"])
        self.assertFalse(check(self.project, "fw.bin", "firmware", firmware_hash="zzz")["allowed"])
        self.assertTrue(check(self.project, "app.apk", "apk", package="com.allowed.app")["allowed"])
        self.assertFalse(check(self.project, "app.apk", "apk", package="com.evil.app")["allowed"])
        self.assertTrue(check(self.project, "app.apk", "mobile_dynamic", package="com.allowed.app",
                              device_serial="emulator-5554")["allowed"])
        self.assertFalse(check(self.project, "app.apk", "mobile_dynamic", package="com.allowed.app",
                               device_serial="other-device")["allowed"])
        self.assertTrue(check(self.project, "ot://10.20.0.5", "ot", port=502)["allowed"])
        self.assertFalse(check(self.project, "ot://10.20.0.6", "ot", port=502)["allowed"])
        # OT write denied in read_only
        self.assertFalse(check_ot_write(self.project, "10.20.0.5:502", register=1)["allowed"])
        upsert_scope(self.project, ot_write_policy="allowlist",
                     allowed_ot_endpoints=["10.20.0.5:502"],
                     ot_register_ranges=[{"function": "holding_register", "start": 0, "end": 10}])
        self.assertTrue(check_ot_write(self.project, "10.20.0.5:502", register=5)["allowed"])
        self.assertFalse(check_ot_write(self.project, "10.20.0.5:502", register=50)["allowed"])
        self.assertFalse(check_ot_write(self.project, "10.20.0.6:502", register=5)["allowed"])

    def test_domain_coverage_atomic_claim_and_score(self):
        created = ensure_cells(self.project, "c1", "NETWORK", "10.0.0.1", target_kind="host")
        self.assertEqual(created, len(DOMAIN_CATEGORIES["NETWORK"]))
        # idempotent
        self.assertEqual(ensure_cells(self.project, "c1", "NETWORK", "10.0.0.1", target_kind="host"), 0)
        r1 = claim_domain_cell(self.project, "c1", "NETWORK", "10.0.0.1", "SMB_SIGNING", target_kind="host", claimed_by="w1")
        self.assertTrue(r1["claimed"])
        r2 = claim_domain_cell(self.project, "c1", "NETWORK", "10.0.0.1", "SMB_SIGNING", target_kind="host", claimed_by="w2")
        self.assertFalse(r2["claimed"])
        update_domain_cell(r1["cell_id"], status="VULNERABLE", evidence_id="ev1")
        r3 = claim_domain_cell(self.project, "c1", "NETWORK", "10.0.0.1", "SMB_SIGNING", target_kind="host", claimed_by="w2")
        self.assertFalse(r3["claimed"])
        self.assertEqual(r3["cell_status"], "VULNERABLE")
        score = domain_coverage_score(self.project, domain="NETWORK")
        self.assertEqual(score["total_cells"], len(DOMAIN_CATEGORIES["NETWORK"]))
        self.assertEqual(score["by_domain"]["NETWORK"]["vulnerable"], 1)
        self.assertGreater(score["coverage_percentage"], 0)
        open_cells = next_untested_domain_cells(self.project, domain="NETWORK", limit=50)
        self.assertEqual(len(open_cells), len(DOMAIN_CATEGORIES["NETWORK"]) - 1)

    def test_taxonomy_matches_prd(self):
        self.assertEqual(len(DOMAIN_CATEGORIES["NETWORK"]), 13)
        self.assertEqual(len(DOMAIN_CATEGORIES["AD"]), 14)
        self.assertEqual(len(DOMAIN_CATEGORIES["MOBILE"]), 13)
        self.assertEqual(len(DOMAIN_CATEGORIES["FIRMWARE"]), 12)
        self.assertEqual(len(DOMAIN_CATEGORIES["OT"]), 11)
        self.assertEqual(std_control("AD", "KERBEROASTABLE"), "T1558.003")
        self.assertIn("MASVS", std_control("MOBILE", "EXPORTED_COMPONENT"))
        self.assertIn("IEC", std_control("OT", "UNAUTH_READ"))
        self.assertEqual(std_control("FIRMWARE", "HARDCODED_CREDS"), "CWE-798")

    def test_target_classifier(self):
        self.assertEqual(classify_target("ad://corp.lab")["platform"], "ad")
        self.assertEqual(classify_target("10.0.0.0/24")["platform"], "network")
        self.assertEqual(classify_target("10.0.0.5:445")["platform"], "network")
        self.assertEqual(classify_target("https://example.com")["platform"], "web")
        self.assertEqual(classify_target("C:/lab/app.apk")["platform"], "mobile")
        self.assertEqual(classify_target("firmware://C:/lab/fw.bin")["platform"], "firmware")
        self.assertEqual(classify_target("ot://10.20.0.0/24")["platform"], "ot")
        self.assertEqual(classify_target("capture.pcap")["platform"], "ot")
        self.assertEqual(classify_target("anything", platform="ad")["platform"], "ad")

    def test_oracle_registry_dispatch_and_persistence(self):
        platform = "TESTPLATFORM"
        register_oracle(platform, "CAT_A", lambda f, ev, db: OracleResult(
            verdict="VERIFIED", oracle_name="TEST_ORACLE_A", evidence_id=ev.evidence_id))
        register_oracle(platform, "*", lambda f, ev, db: OracleResult(
            verdict="INCONCLUSIVE", oracle_name="TEST_ORACLE_DEFAULT", evidence_id=ev.evidence_id))
        ev = store_blob(self.project, "TOOL_OUTPUT", "oracle data", filename="o.txt")
        r = record_finding(self.project, "FND_TEST oracle", "HIGH", "CAT_A", platform, ev["evidence_id"])
        fid = r["finding"]["id"]
        res = verify_finding(finding_id=fid, db=self.db)
        self.assertEqual(res["verdict"], "VERIFIED")
        self.assertEqual(res["oracle_name"], "TEST_ORACLE_A")
        self.db.expire_all()
        f = self.db.query(Finding).filter(Finding.id == fid).first()
        self.assertEqual(f.verification_status, "VERIFIED_BY_ORACLE")
        self.assertEqual(f.oracle_verdict, "VERIFIED")
        # default oracle for unknown category
        r2 = record_finding(self.project, "FND_TEST oracle2", "LOW", "CAT_UNKNOWN", platform, ev["evidence_id"])
        res2 = verify_finding(finding_id=r2["finding"]["id"], db=self.db)
        self.assertEqual(res2["oracle_name"], "TEST_ORACLE_DEFAULT")
        self.assertEqual(res2["verdict"], "INCONCLUSIVE")
        # missing evidence -> inconclusive (never verified)
        f3 = Finding(log_id=None, evidence_id=None, platform=platform, title="FND_TEST no-ev",
                     severity="LOW", category="CAT_A", verification_status="UNVERIFIED")
        self.db.add(f3)
        self.db.commit()
        res3 = verify_finding(finding_id=f3.id, db=self.db)
        self.assertNotEqual(res3["verdict"], "VERIFIED")

    def test_tool_catalog_shape(self):
        self.assertGreaterEqual(len(CAPABILITIES), 30)
        self.assertEqual(len(capabilities_for_platform("network")), 10)
        self.assertEqual(len(capabilities_for_platform("ad")), 9)
        plan = capability_plan("ad")
        self.assertIn("netexec", plan["apt_packages"])
        self.assertTrue(list_capabilities("OT"))
        for cid, spec in CAPABILITIES.items():
            for key in ("domain", "binary", "apt_pkg", "pipx_pkg", "version_cmd", "output_mode", "fallback_py"):
                self.assertIn(key, spec, f"{cid} missing {key}")


if __name__ == "__main__":
    unittest.main()
