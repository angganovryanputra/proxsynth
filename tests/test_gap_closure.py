import unittest
import asyncio
from unittest.mock import patch, AsyncMock

from backend.database import SessionLocal, init_db, TargetAsset, TargetEndpoint, CampaignRecord, ChainRule
from backend.coverage_matrix import (
    VULN_TEST_CATEGORIES,
    build_coverage_matrix_for_project,
    update_matrix_cell,
    coverage_score,
    next_untested_cells,
)
from backend.chain_engine import synthesize_chains_from_rules
from backend.autonomous_engine import AutonomousPentestEngine
from backend.worker_swarm import BusinessLogicWorker


class TestGapClosure(unittest.TestCase):
    def setUp(self):
        init_db()
        self.db = SessionLocal()
        self.project = "test_gap_closure_proj"
        self._cleanup()

    def _cleanup(self):
        self.db.query(CampaignRecord).filter(CampaignRecord.project == self.project).delete(synchronize_session=False)
        self.db.query(ChainRule).filter(ChainRule.project == self.project).delete(synchronize_session=False)
        asset_ids = [a.id for a in self.db.query(TargetAsset).filter(TargetAsset.project == self.project).all()]
        if asset_ids:
            self.db.query(TargetEndpoint).filter(TargetEndpoint.asset_id.in_(asset_ids)).delete(synchronize_session=False)
            self.db.query(TargetAsset).filter(TargetAsset.id.in_(asset_ids)).delete(synchronize_session=False)
        self.db.commit()
        self.db.expire_all()
        from backend.campaign_orchestrator import CAMPAIGN_REGISTRY
        for cid in [c for c, v in CAMPAIGN_REGISTRY.items() if v.get("project") == self.project]:
            CAMPAIGN_REGISTRY.pop(cid, None)

    def tearDown(self):
        self._cleanup()
        self.db.close()

    def _seed_endpoint(self, host="gap.local", method="POST", path="/api/files/download", params='["file","path"]'):
        asset = TargetAsset(project=self.project, host=host)
        self.db.add(asset)
        self.db.commit()
        self.db.refresh(asset)
        ep = TargetEndpoint(
            asset_id=asset.id,
            method=method,
            path=path,
            url=f"http://{host}{path}",
            parameters=params,
            tested_status="UNTESTED",
        )
        self.db.add(ep)
        self.db.commit()
        self.db.refresh(ep)
        return ep

    def test_new_hard_categories_present(self):
        self.assertIn("LFI_PATH_TRAVERSAL", VULN_TEST_CATEGORIES)
        self.assertIn("FILE_UPLOAD", VULN_TEST_CATEGORIES)
        ep = self._seed_endpoint()
        cells = next_untested_cells(self.project, limit=100, db=self.db)
        cats = {c["category"] for c in cells if c["endpoint_id"] == ep.id}
        self.assertIn("LFI_PATH_TRAVERSAL", cats)
        self.assertIn("FILE_UPLOAD", cats)

    def test_skipped_testing_blocked_count_as_coverage_gaps(self):
        ep = self._seed_endpoint()
        # SKIPPED must be preserved (not coerced to TESTING) and not count as tested.
        res = update_matrix_cell(self.project, ep.id, "AUTH_JWT_SECURITY", "SKIPPED", "no token", db=self.db)
        self.assertEqual(res["cell_status"], "SKIPPED")

        update_matrix_cell(self.project, ep.id, "RACE_CONDITION", "BLOCKED", "waf", db=self.db)
        update_matrix_cell(self.project, ep.id, "CSRF", "TESTING", "in flight", db=self.db)

        matrix = build_coverage_matrix_for_project(self.project, db=self.db)
        self.assertEqual(matrix["tested_cells_count"], 0)
        self.assertEqual(matrix["coverage_percentage"], 0.0)

        score = coverage_score(self.project, db=self.db)
        self.assertEqual(score["category_gaps"]["AUTH_JWT_SECURITY"], 1)
        self.assertEqual(score["category_gaps"]["RACE_CONDITION"], 1)
        self.assertEqual(score["category_gaps"]["CSRF"], 1)

        pending = next_untested_cells(self.project, limit=100, db=self.db)
        pending_map = {(c["endpoint_id"], c["category"]): c["current_status"] for c in pending}
        self.assertEqual(pending_map[(ep.id, "AUTH_JWT_SECURITY")], "SKIPPED")
        self.assertEqual(pending_map[(ep.id, "RACE_CONDITION")], "BLOCKED")
        self.assertEqual(pending_map[(ep.id, "CSRF")], "TESTING")

        # One PASSED_CLEAN cell counts toward coverage.
        update_matrix_cell(self.project, ep.id, "CSRF", "PASSED_CLEAN", "ok", db=self.db)
        matrix2 = build_coverage_matrix_for_project(self.project, db=self.db)
        self.assertEqual(matrix2["tested_cells_count"], 1)
        self.assertAlmostEqual(matrix2["coverage_percentage"], round(100.0 / len(VULN_TEST_CATEGORIES), 2), places=2)

    def test_rule_chain_is_executable_with_url_and_poc(self):
        findings = [
            {
                "id": 501,
                "title": "SSRF in image fetch url parameter",
                "category": "SSRF",
                "description": "server-side request forgery on url parameter",
                "evidence": "callback observed",
                "severity": "HIGH",
                "url": "http://app.local/fetch?id=1",
                "parameter": "url",
            }
        ]
        res = synthesize_chains_from_rules(project=self.project, min_confidence=0.5, findings=findings)
        self.assertEqual(res["status"], "success")
        self.assertIn("SSRF", res["capability_evidence"])
        self.assertEqual(res["capability_evidence"]["SSRF"][0]["url"], "http://app.local/fetch?id=1")

        chain = next(c for c in res["chains"] if c["rule_name"] == "SSRF_TO_CLOUD_METADATA")
        self.assertEqual(chain["hops"][0]["target_url"], "http://app.local/fetch?id=1")
        self.assertEqual(chain["hops"][0]["parameter"], "url")
        self.assertTrue(chain.get("poc_script"))
        self.assertIn("http://app.local/fetch?id=1", chain["poc_script"])

    def test_coverage_driven_pass_consumes_skipped_cells(self):
        ep = self._seed_endpoint()
        update_matrix_cell(self.project, ep.id, "CSRF", "SKIPPED", "earlier skip", db=self.db)

        engine = AutonomousPentestEngine(target="http://gap.local", project=self.project, concurrency=2)

        async def fake_audit(ep_arg, cat, sem=None):
            update_matrix_cell(self.project, ep_arg.id, cat, "PASSED_CLEAN", "audited by pass")

        with patch.object(engine, "audit_endpoint_category", side_effect=fake_audit) as mocked:
            cov_res = asyncio.run(
                engine.run_coverage_driven_pass(max_cells=1, categories=["CSRF"])
            )

        self.assertEqual(cov_res["cells_targeted"], 1)
        self.assertEqual(cov_res["cells_executed"], 1)
        self.assertGreater(cov_res["after_coverage_percentage"], cov_res["before_coverage_percentage"])
        mocked.assert_awaited_once()

    def test_business_logic_worker_reports_workflow_inference(self):
        self._seed_endpoint(host="shop.local", method="POST", path="/api/checkout", params="[]")
        worker = BusinessLogicWorker(
            target="http://shop.local/api/checkout",
            project=self.project,
            execute_workflows=False,
        )
        report = asyncio.run(worker.run(mock_mode=False))
        self.assertEqual(report["status"], "SUCCESS")
        self.assertIn("workflow_count", report["details"])
        self.assertIn("state_machine_runs", report["details"])

    def test_resume_campaign_reuses_campaign_id(self):
        import backend.campaign_orchestrator as co

        cid = "camp_gap_resume_0001"
        campaign = {
            "campaign_id": cid,
            "project": self.project,
            "status": "PAUSED_WAF_BLOCKED",
            "current_phase": "TRACK_5_SPIDER",
            "target_input": "https://target.local",
            "started_at": "2026-01-01T00:00:00",
            "completed_at": None,
            "phases_executed": ["spider"],
            "tracks_executed": ["spider"],
            "checkpoint": {
                "requested_modes": ["spider", "js_mine"],
                "completed_phases": ["spider"],
            },
            "metrics": {"findings": 2},
            "target_classification": {"url": "https://target.local"},
        }
        co._persist_campaign_to_db(campaign)

        async def fake_pipeline(**kwargs):
            return {
                "campaign_id": kwargs.get("campaign_id"),
                "status": "RUNNING",
                "project": self.project,
            }

        with patch.object(co, "_execute_campaign_pipeline", side_effect=fake_pipeline):
            res = asyncio.run(co.resume_campaign(cid, wait_for_completion=True))

        self.assertEqual(res["campaign_id"], cid)
        self.assertEqual(res["resumed_from"], cid)
        self.assertIn(cid, co.CAMPAIGN_REGISTRY)
        self.assertIn("spider", co.CAMPAIGN_REGISTRY[cid]["checkpoint"]["completed_phases"])


if __name__ == "__main__":
    unittest.main()
