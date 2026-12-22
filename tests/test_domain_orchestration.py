"""End-to-end domain engagement orchestration tests (offline/mock):
TARGET_CLASSIFICATION -> CAPABILITY_PREFLIGHT -> PLANNING -> WORKER_POOL -> VERIFICATION -> REPORTING
for all five domain platforms, plus MCP platform routing.
"""

import asyncio
import json
import os
import unittest
import uuid

from backend.database import SessionLocal, init_db, DomainCoverageCell, EvidenceRecord, Finding
from backend import tool_provisioner as tp
from backend.engagement_orchestrator import run_engagement, get_engagement_status
from backend.coverage_taxonomy import DOMAIN_CATEGORIES


class TestDomainOrchestration(unittest.TestCase):
    TARGETS = {
        "network": ("10.10.0.5", "NETWORK"),
        "ad": ("ad://corp.lab", "AD"),
        "mobile": ("mobile://com.example.app", "MOBILE"),
        "firmware": ("firmware://C:/nonexistent/lab_fw.bin", "FIRMWARE"),
        "ot": ("ot://10.20.0.5", "OT"),
    }

    def setUp(self):
        init_db()
        self._old_provider = os.environ.get("PROXSYNTH_TOOL_PROVIDER")
        os.environ["PROXSYNTH_TOOL_PROVIDER"] = "mock"
        self._projects = []
        tp.reset_cache()

    def tearDown(self):
        if self._old_provider is None:
            os.environ.pop("PROXSYNTH_TOOL_PROVIDER", None)
        else:
            os.environ["PROXSYNTH_TOOL_PROVIDER"] = self._old_provider
        tp.reset_cache()
        try:
            from backend.database import (
                EvidenceRecord, Finding, DomainCoverageCell, EngagementScope,
                EngagementInput, TargetAsset, TargetService, ADObject, ADEdge,
                ADCertificateTemplate, ADDomainInfo, MobileApp, MobileComponent,
                MobilePermission, MobileSession, FirmwareImage, FirmwareComponent,
                FirmwareVulnerability, FirmwareSecret, FirmwareUpdate,
                OTDevice, OTEndpoint, OTPointMap, OTFlow, ToolCapability,
                AgentTask, AgentArtifact, CampaignRecord,
            )
            db = SessionLocal()
            try:
                for proj in self._projects:
                    ev_ids = [r[0] for r in db.query(EvidenceRecord.evidence_id).filter(
                        EvidenceRecord.project == proj).all()]
                    if ev_ids:
                        db.query(Finding).filter(Finding.evidence_id.in_(ev_ids)).delete(synchronize_session=False)
                    for model in (EvidenceRecord, DomainCoverageCell, EngagementScope, EngagementInput,
                                  ADObject, ADEdge, ADCertificateTemplate, ADDomainInfo,
                                  MobileComponent, MobilePermission, MobileSession, MobileApp,
                                  FirmwareVulnerability, FirmwareComponent, FirmwareSecret, FirmwareUpdate,
                                  FirmwareImage, OTFlow, OTPointMap, OTEndpoint, OTDevice,
                                  ToolCapability, TargetService, TargetAsset):
                        try:
                            db.query(model).filter(model.project == proj).delete(synchronize_session=False)
                        except Exception:
                            pass
                    db.query(AgentTask).filter(AgentTask.project == proj).delete(synchronize_session=False)
                    db.query(AgentArtifact).filter(AgentArtifact.project == proj).delete(synchronize_session=False)
                    db.query(CampaignRecord).filter(CampaignRecord.project == proj).delete(synchronize_session=False)
                db.commit()
            except Exception:
                db.rollback()
            finally:
                db.close()
        except Exception:
            pass

    def _run(self, platform, target):
        project = f"test_domorch_{platform}_{uuid.uuid4().hex[:8]}"
        self._projects.append(project)
        res = asyncio.run(run_engagement(
            target=target, project=project, goal="full_coverage",
            concurrency=2, budget_tasks=40, wait_for_completion=True,
            platform=platform, auto_verify=True,
        ))
        return project, res

    def test_all_domains_engage_pipeline(self):
        for platform, (target, dom) in self.TARGETS.items():
            with self.subTest(platform=platform):
                project, res = self._run(platform, target)
                self.assertEqual(res.get("status"), "COMPLETED", f"{platform}: {res.get('error')}")
                self.assertEqual(res.get("platform"), platform)
                self.assertIn("TARGET_CLASSIFICATION", res.get("phases_executed", []))
                self.assertIn("CAPABILITY_PREFLIGHT", res.get("phases_executed", []))
                self.assertIn("PLANNING", res.get("phases_executed", []))
                self.assertIn("WORKER_POOL", res.get("phases_executed", []))
                self.assertIn("REPORTING", res.get("phases_executed", []))
                self.assertIn("capability_plan", res)
                self.assertGreater(res["capability_plan"].get("total", 0), 0)
                # tasks planned for the domain pack
                self.assertGreaterEqual(res.get("metrics", {}).get("tasks_planned", 0), 1)
                # coverage cells seeded by build_plan
                db = SessionLocal()
                try:
                    cells = db.query(DomainCoverageCell).filter(
                        DomainCoverageCell.project == project,
                        DomainCoverageCell.domain == dom,
                    ).count()
                finally:
                    db.close()
                self.assertGreater(cells, 0, f"{platform}: no coverage cells seeded")
                # status endpoint reports the engagement
                st = get_engagement_status(res["campaign_id"])
                self.assertEqual(st.get("status"), "COMPLETED")
                self.assertEqual(st.get("platform"), platform)

    def test_mcp_engage_route_to_domain(self):
        from mcp_core.tools.hexagon import proxsynth_autonomous_step, proxsynth_audit
        project = f"test_mcpdom_{uuid.uuid4().hex[:8]}"
        self._projects.append(project)
        raw = asyncio.run(proxsynth_autonomous_step(
            action="engage", target="ot://10.20.0.5", platform="ot",
            project=project, run_to_completion=True, concurrency=2, max_steps=10,
        ))
        data = json.loads(raw)
        self.assertEqual(data.get("status"), "COMPLETED", data.get("error"))
        self.assertEqual(data.get("platform"), "ot")
        # targeted domain audit action
        raw2 = asyncio.run(proxsynth_audit(
            target_url="mobile://com.example.app", platform="mobile",
            project=project, action="audit",
        ))
        data2 = json.loads(raw2)
        self.assertEqual(data2.get("platform"), "mobile")
        self.assertEqual(data2.get("status"), "success")
        self.assertGreaterEqual(data2.get("tasks_run", 0), 1)


if __name__ == "__main__":
    unittest.main()
