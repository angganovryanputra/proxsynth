"""Regression tests for bugs found during the comprehensive review pass."""

from __future__ import annotations

import asyncio
import json
import os
import unittest
import uuid
from datetime import datetime, timedelta

from backend.database import (
    SessionLocal, init_db, EvidenceRecord, Finding, DomainCoverageCell,
    EngagementScope, CampaignRecord, AgentTask, AgentArtifact, TargetAsset,
    TargetService, ADDomainInfo, MobileApp, FirmwareImage, OTDevice,
)
from backend.evidence_store import store_blob
from backend.finding_store import record_finding
from backend.scope_policy import upsert_scope, check
from backend.tool_catalog import list_capabilities, capabilities_for_platform
from backend.domain_coverage import ensure_cells, domain_coverage_score
from backend.domain_report import build_domain_report
from backend.domain_intake import surface_for_platform
from backend.evidence_retention import prune_evidence


class TestReviewBugfixes(unittest.TestCase):
    def setUp(self):
        init_db()
        self.project = f"test_bugfix_{uuid.uuid4().hex[:8]}"
        self.db = SessionLocal()
        self._old_provider = os.environ.get("PROXSYNTH_TOOL_PROVIDER")
        os.environ["PROXSYNTH_TOOL_PROVIDER"] = "mock"

    def tearDown(self):
        if self._old_provider is None:
            os.environ.pop("PROXSYNTH_TOOL_PROVIDER", None)
        else:
            os.environ["PROXSYNTH_TOOL_PROVIDER"] = self._old_provider
        try:
            self.db.expire_all()
            ev_ids = [r[0] for r in self.db.query(EvidenceRecord.evidence_id).filter(
                EvidenceRecord.project.like(self.project + "%")).all()]
            if ev_ids:
                self.db.query(Finding).filter(Finding.evidence_id.in_(ev_ids)).delete(synchronize_session=False)
            for m in (EvidenceRecord, DomainCoverageCell, EngagementScope, CampaignRecord,
                      AgentTask, AgentArtifact, ADDomainInfo, MobileApp, FirmwareImage, OTDevice):
                try:
                    self.db.query(m).filter(m.project.like(self.project + "%")).delete(synchronize_session=False)
                except Exception:
                    pass
            asset_ids = [a.id for a in self.db.query(TargetAsset).filter(TargetAsset.project.like(self.project + "%")).all()]
            if asset_ids:
                self.db.query(TargetService).filter(TargetService.asset_id.in_(asset_ids)).delete(synchronize_session=False)
            self.db.query(TargetAsset).filter(TargetAsset.project.like(self.project + "%")).delete(synchronize_session=False)
            self.db.commit()
        finally:
            self.db.close()

    def test_list_capabilities_normalizes_lowercase_domain(self):
        net = list_capabilities("network")
        self.assertEqual(len(net), len(capabilities_for_platform("network")))
        self.assertTrue(all(c["domain"] == "NETWORK" for c in net))
        self.assertTrue(all(c["domain"] == "OT" for c in list_capabilities("ot")))

    def test_scope_domain_suffix_and_cidr_hostname_bypass_blocked(self):
        p = self.project
        upsert_scope(p, allowed_domains=["corp.lab"])
        self.assertTrue(check(p, "dc.corp.lab", "ad", domain="dc.corp.lab")["allowed"])
        # suffix bypass attempt: evil host that merely contains corp.lab
        self.assertFalse(check(p, "corp.lab.evil.com", "ad", domain="corp.lab.evil.com")["allowed"])
        # IP denied when only domains are allowlisted
        self.assertFalse(check(p, "10.0.0.5", "ad")["allowed"])
        upsert_scope(p, allowed_domains=[], allowed_cidrs=["10.10.0.0/24"])
        self.assertTrue(check(p, "10.10.0.5", "port_scan", port=80)["allowed"])
        # hostname denied when only CIDRs are allowlisted
        self.assertFalse(check(p, "evil.example.com", "port_scan", port=80)["allowed"])

    def test_finding_store_rejects_cross_project_evidence(self):
        ev = store_blob(self.project, "TOOL_OUTPUT", json.dumps({"verified": True}), filename="ev.json")
        r = record_finding("other_project_xyz", "cross project", "HIGH", "SMB_SIGNING", "NETWORK", ev["evidence_id"])
        self.assertEqual(r["status"], "rejected")
        self.assertEqual(r["error_code"], "EVIDENCE_PROJECT_MISMATCH")
        r2 = record_finding(self.project, "same project", "HIGH", "SMB_SIGNING", "NETWORK", ev["evidence_id"])
        self.assertEqual(r2["status"], "created")

    def test_domain_report_all_projects_aggregates(self):
        p2 = self.project + "_b"
        try:
            ev = store_blob(self.project, "TOOL_OUTPUT", json.dumps({"verified": True}), filename="a.json",
                            platform="NETWORK", summary={"verified": True})
            record_finding(self.project, "net finding", "HIGH", "SMB_SIGNING", "NETWORK", ev["evidence_id"])
            ev2 = store_blob(p2, "TOOL_OUTPUT", json.dumps({"verified": True}), filename="b.json",
                             platform="OT", summary={"verified": True})
            record_finding(p2, "ot finding", "HIGH", "UNAUTH_READ", "OT", ev2["evidence_id"])
            ensure_cells(self.project, "c", "NETWORK", "10.0.0.1", target_kind="host")
            ensure_cells(p2, "c", "OT", "10.20.0.5", target_kind="device")
            rep = build_domain_report("all")
            self.assertGreaterEqual(rep["findings_total"], 2)
            self.assertIn("NETWORK", rep["by_platform"])
            self.assertIn("OT", rep["by_platform"])
            cov = domain_coverage_score("all")
            self.assertGreaterEqual(cov["total_cells"], 13 + 11)
            self.assertEqual(cov["project"], "all")
            surf = surface_for_platform("network", "all")
            self.assertEqual(surf["platform"], "network")
        finally:
            # cleanup p2 rows
            ev_ids = [r[0] for r in self.db.query(EvidenceRecord.evidence_id).filter(EvidenceRecord.project == p2).all()]
            if ev_ids:
                self.db.query(Finding).filter(Finding.evidence_id.in_(ev_ids)).delete(synchronize_session=False)
            self.db.query(EvidenceRecord).filter(EvidenceRecord.project == p2).delete(synchronize_session=False)
            self.db.query(DomainCoverageCell).filter(DomainCoverageCell.project == p2).delete(synchronize_session=False)
            self.db.commit()

    def test_evidence_retention_keeps_referenced_by_default(self):
        old = datetime.now() - timedelta(days=30)
        ev = store_blob(self.project, "TOOL_OUTPUT", "old evidence", filename="old.txt")
        ev_ref = store_blob(self.project, "TOOL_OUTPUT", "old referenced", filename="ref.txt")
        record_finding(self.project, "kept finding", "HIGH", "SMB_SIGNING", "NETWORK", ev_ref["evidence_id"])
        row = self.db.query(EvidenceRecord).filter(EvidenceRecord.evidence_id == ev["evidence_id"]).first()
        row.created_at = old
        row2 = self.db.query(EvidenceRecord).filter(EvidenceRecord.evidence_id == ev_ref["evidence_id"]).first()
        row2.created_at = old
        self.db.commit()
        res = prune_evidence(project=self.project, max_age_days=1, dry_run=False)
        self.assertGreaterEqual(res["deleted_records"], 1)
        # referenced evidence kept
        self.db.expire_all()
        self.assertIsNone(self.db.query(EvidenceRecord).filter(EvidenceRecord.evidence_id == ev["evidence_id"]).first())
        self.assertIsNotNone(self.db.query(EvidenceRecord).filter(EvidenceRecord.evidence_id == ev_ref["evidence_id"]).first())

    def test_domain_finding_verify_export_via_hexagon(self):
        from backend.cognitive_hexagon import verify_export_intent_router
        ev = store_blob(self.project, "PROTOCOL_EXCHANGE", json.dumps({"verified": True}),
                        filename="d.json", platform="NETWORK", summary={"verified": True})
        r = record_finding(self.project, "domain finding", "HIGH", "SMB_SIGNING", "NETWORK",
                           ev["evidence_id"], evidence_text="verified")
        fid = r["finding"]["id"]
        res = asyncio.run(verify_export_intent_router(finding_id=fid, format="auto", project=self.project))
        self.assertEqual(res.get("status"), "success")
        self.assertEqual(res.get("verification_verdict"), "VERIFIED")
        self.assertIn(ev["evidence_id"], res.get("report_markdown", ""))
        md = asyncio.run(verify_export_intent_router(finding_id=fid, format="report_markdown", project=self.project))
        self.assertEqual(md.get("status"), "success")
        nuc = asyncio.run(verify_export_intent_router(finding_id=fid, format="nuclei", project=self.project))
        self.assertEqual(nuc.get("status"), "error")

    def test_hexagon_auto_platform_for_schemes(self):
        from mcp_core.tools.hexagon import proxsynth_recon, proxsynth_audit
        r1 = json.loads(asyncio.run(proxsynth_recon(target="ad://corp.lab", platform="auto", project=self.project)))
        self.assertEqual(r1.get("platform"), "ad")
        r2 = json.loads(asyncio.run(proxsynth_audit(
            target_url="mobile://com.example.app", platform="auto", action="audit", project=self.project)))
        self.assertEqual(r2.get("platform"), "mobile")


if __name__ == "__main__":
    unittest.main()
