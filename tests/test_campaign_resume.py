import unittest
import asyncio
from backend.database import SessionLocal, init_db, CampaignRecord, TargetAsset, TargetEndpoint, HttpLog
from backend.campaign_orchestrator import (
    CircuitBreaker,
    _persist_campaign_to_db,
    get_campaign_status,
    resume_campaign,
    CAMPAIGN_REGISTRY,
)
from backend.coverage_matrix import (
    coverage_score,
    next_untested_cells,
    build_coverage_matrix_for_project,
    update_matrix_cell,
    VULN_TEST_CATEGORIES,
)


class TestCampaignResumeAndCoverage(unittest.TestCase):
    def setUp(self):
        init_db()
        self.project = "test_campaign_resume_proj"
        self.db = SessionLocal()
        self._cleanup()

    def _cleanup(self):
        self.db.query(CampaignRecord).filter(CampaignRecord.project == self.project).delete(synchronize_session=False)
        self.db.query(HttpLog).filter(HttpLog.project == self.project).delete(synchronize_session=False)
        asset_ids = [a.id for a in self.db.query(TargetAsset).filter(TargetAsset.project == self.project).all()]
        if asset_ids:
            self.db.query(TargetEndpoint).filter(TargetEndpoint.asset_id.in_(asset_ids)).delete(synchronize_session=False)
            self.db.query(TargetAsset).filter(TargetAsset.id.in_(asset_ids)).delete(synchronize_session=False)
        self.db.commit()
        self.db.expire_all()
        for cid in [c for c, v in CAMPAIGN_REGISTRY.items() if v.get("project") == self.project]:
            CAMPAIGN_REGISTRY.pop(cid, None)

    def tearDown(self):
        self._cleanup()
        self.db.close()

    def test_circuit_breaker_trips_on_repeated_waf_blocks(self):
        cb = CircuitBreaker()
        self.assertTrue(cb.record_waf_analysis({"is_blocked_response": False, "vendors": []}))
        for _ in range(cb.waf_block_threshold - 1):
            self.assertTrue(cb.record_waf_analysis({
                "is_blocked_response": True,
                "vendors": [{"vendor": "Cloudflare"}]
            }))
        self.assertFalse(cb.record_waf_analysis({
            "is_blocked_response": True,
            "vendors": [{"vendor": "Cloudflare"}]
        }))
        self.assertTrue(cb.is_tripped)
        self.assertIn("WAF circuit breaker", cb.trip_reason)
        self.assertEqual(cb.waf_vendor_seen, "Cloudflare")

        # A clean response resets the consecutive counter before trip
        cb2 = CircuitBreaker()
        cb2.record_waf_analysis({"is_blocked_response": True, "vendors": [{"vendor": "AWS WAF"}]})
        cb2.record_waf_analysis({"is_blocked_response": False, "vendors": []})
        self.assertEqual(cb2.consecutive_waf_blocks, 0)
        self.assertFalse(cb2.is_tripped)

    def test_checkpoint_persisted_and_loaded_from_db(self):
        cid = "camp_test_resume_0001"
        campaign = {
            "campaign_id": cid,
            "project": self.project,
            "status": "PAUSED_WAF_BLOCKED",
            "current_phase": "TRACK_5_SPIDER",
            "target_input": "https://target.local",
            "started_at": "2026-01-01T00:00:00",
            "completed_at": None,
            "phases_executed": ["spider", "js_mine"],
            "tracks_executed": ["spider", "js_mine"],
            "checkpoint": {
                "requested_modes": ["spider", "js_mine", "bfla_audit"],
                "completed_phases": ["spider", "js_mine"],
            },
            "metrics": {"findings": 2},
            "target_classification": {"url": "https://target.local"},
            "circuit_breaker": {"is_tripped": True},
        }
        _persist_campaign_to_db(campaign)

        record = self.db.query(CampaignRecord).filter(CampaignRecord.campaign_id == cid).first()
        self.assertIsNotNone(record)
        self.assertIsNotNone(record.checkpoint_json)

        # Fresh status read from DB (simulate process restart)
        CAMPAIGN_REGISTRY.pop(cid, None)
        loaded = get_campaign_status(cid)
        self.assertEqual(loaded["status"], "PAUSED_WAF_BLOCKED")
        cp = loaded.get("checkpoint") or {}
        self.assertEqual(cp.get("requested_modes"), ["spider", "js_mine", "bfla_audit"])
        self.assertEqual(cp.get("completed_phases"), ["spider", "js_mine"])
        self.assertEqual(cp.get("completed_tracks"), ["spider", "js_mine"])

    def test_resume_campaign_not_found_and_already_completed(self):
        nf = asyncio.run(resume_campaign("camp_missing_xyz"))
        self.assertEqual(nf["status"], "NOT_FOUND")

        cid = "camp_test_done_0002"
        campaign = {
            "campaign_id": cid,
            "project": self.project,
            "status": "COMPLETED",
            "current_phase": "DONE",
            "target_input": "https://target.local",
            "started_at": "2026-01-01T00:00:00",
            "completed_at": "2026-01-01T00:10:00",
            "phases_executed": ["spider", "js_mine"],
            "tracks_executed": ["spider", "js_mine"],
            "checkpoint": {
                "requested_modes": ["spider", "js_mine"],
                "completed_phases": ["spider", "js_mine"],
            },
            "metrics": {},
            "target_classification": {"url": "https://target.local"},
        }
        _persist_campaign_to_db(campaign)
        done = asyncio.run(resume_campaign(cid))
        self.assertEqual(done["status"], "ALREADY_COMPLETED")

    def test_coverage_extended_categories_and_next_cells(self):
        self.assertIn("CSRF", VULN_TEST_CATEGORIES)
        self.assertIn("OPEN_REDIRECT", VULN_TEST_CATEGORIES)
        self.assertIn("RACE_CONDITION", VULN_TEST_CATEGORIES)
        self.assertIn("CORS_MISCONFIG", VULN_TEST_CATEGORIES)
        self.assertIn("REQUEST_SMUGGLING", VULN_TEST_CATEGORIES)
        self.assertIn("CACHE_POISONING", VULN_TEST_CATEGORIES)
        self.assertIn("XXE_DESERIALIZE", VULN_TEST_CATEGORIES)

        asset = TargetAsset(project=self.project, host="cov.example.local")
        self.db.add(asset)
        self.db.commit()
        self.db.refresh(asset)
        ep = TargetEndpoint(
            asset_id=asset.id, method="POST", path="/api/transfer",
            url="http://cov.example.local/api/transfer",
            parameters='["amount","to"]', tested_status="UNTESTED"
        )
        self.db.add(ep)
        self.db.commit()
        self.db.refresh(ep)

        score0 = coverage_score(self.project, self.db)
        self.assertEqual(score0["total_endpoints"], 1)
        self.assertEqual(score0["coverage_percentage"], 0.0)
        self.assertGreater(score0["high_value_gaps"], 0)

        cells = next_untested_cells(self.project, limit=5, db=self.db)
        self.assertEqual(len(cells), 5)
        self.assertEqual(cells[0]["endpoint_id"], ep.id)
        # Priorities should be descending
        self.assertEqual(cells, sorted(cells, key=lambda c: -c["priority"]))

        # Mark a cell BLOCKED; it should still be returned with elevated priority
        update_matrix_cell(self.project, ep.id, "BOLA_IDOR", "BLOCKED", "WAF blocked", db=self.db)
        cells2 = next_untested_cells(self.project, limit=20, categories=["BOLA_IDOR"], db=self.db)
        self.assertEqual(len(cells2), 1)
        self.assertEqual(cells2[0]["current_status"], "BLOCKED")

        # Mark all categories clean -> coverage 100%
        for cat in VULN_TEST_CATEGORIES:
            update_matrix_cell(self.project, ep.id, cat, "PASSED_CLEAN", "ok", db=self.db)
        score_full = coverage_score(self.project, self.db)
        self.assertTrue(score_full["is_fully_covered"])
        self.assertEqual(score_full["coverage_percentage"], 100.0)
        self.assertEqual(next_untested_cells(self.project, limit=5, db=self.db), [])


if __name__ == "__main__":
    unittest.main()
