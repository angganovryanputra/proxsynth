import unittest
import asyncio
from unittest.mock import patch, MagicMock
from backend.database import SessionLocal, init_db, TargetAsset, TargetEndpoint, Finding, HttpLog
from backend.autonomous_engine import AutonomousPentestEngine, run_autonomous_pentest

class TestAutonomousEngine(unittest.TestCase):
    def setUp(self):
        init_db()
        self.db = SessionLocal()
        self.project = "test_auto_engine_proj"

        # Cleanup project
        self.db.query(TargetEndpoint).filter(TargetEndpoint.url.like("%testapp.local%")).delete(synchronize_session=False)
        self.db.query(TargetAsset).filter(TargetAsset.project == self.project).delete(synchronize_session=False)
        self.db.query(HttpLog).filter(HttpLog.project == self.project).delete(synchronize_session=False)
        self.db.commit()

        # Seed asset & endpoint
        self.asset = TargetAsset(project=self.project, host="testapp.local")
        self.db.add(self.asset)
        self.db.commit()
        self.db.refresh(self.asset)

        self.ep = TargetEndpoint(
            asset_id=self.asset.id,
            method="GET",
            path="/api/v1/profile",
            url="http://testapp.local/api/v1/profile",
            tested_status="UNTESTED"
        )
        self.db.add(self.ep)
        self.db.commit()

    def tearDown(self):
        self.db.query(TargetEndpoint).filter(TargetEndpoint.url.like("%testapp.local%")).delete(synchronize_session=False)
        self.db.query(TargetAsset).filter(TargetAsset.project == self.project).delete(synchronize_session=False)
        self.db.query(HttpLog).filter(HttpLog.project == self.project).delete(synchronize_session=False)
        self.db.commit()
        self.db.close()

    def test_autonomous_engine_execution_and_deliverables(self):
        engine = AutonomousPentestEngine(
            target="http://testapp.local",
            project=self.project,
            goal="full_coverage",
            max_pages=5,
            concurrency=2,
            deep_verify=True
        )

        async def _mock_crawl(*args, **kwargs):
            return {"endpoints_discovered_count": 1, "scripts": []}

        async def _mock_oast(*args, **kwargs):
            return {"status": "COMPLETED", "confirmed_vulnerabilities_count": 0}

        def _mock_scope(*args, **kwargs):
            return {"total_subdomains_discovered": 0}

        def _mock_bola(*args, **kwargs):
            return {"vulnerable": False}

        async def _mock_bfla(*args, **kwargs):
            return {"is_vulnerable": False}

        async def _mock_fuzz(*args, **kwargs):
            return {"total_anomalies_confirmed": 0, "status": "success"}

        async def _mock_ma(*args, **kwargs):
            return {"is_vulnerable": False}

        async def _mock_bl(*args, **kwargs):
            return {"is_vulnerable": False}

        async def _mock_jwt(*args, **kwargs):
            return {"is_vulnerable": False}

        with patch("backend.autonomous_engine.auto_ingest_scope_targets", side_effect=_mock_scope), \
             patch("backend.autonomous_engine.crawl_and_map_target", side_effect=_mock_crawl), \
             patch("backend.autonomous_engine.spray_oast_canaries", side_effect=_mock_oast), \
             patch("backend.autonomous_engine.execute_bola_shadow_replay", side_effect=_mock_bola), \
             patch("backend.autonomous_engine.audit_bfla_endpoint", side_effect=_mock_bfla), \
             patch("backend.autonomous_engine.fuzz_endpoint_contextual", side_effect=_mock_fuzz), \
             patch("backend.autonomous_engine.audit_mass_assignment", side_effect=_mock_ma), \
             patch("backend.autonomous_engine.audit_numeric_business_logic", side_effect=_mock_bl), \
             patch("backend.autonomous_engine.audit_jwt_security", side_effect=_mock_jwt):
            result = asyncio.run(engine.run())

        self.assertEqual(result["status"], "COMPLETED")
        self.assertEqual(result["project"], self.project)
        self.assertIn("deliverables", result)

        deliverables = result["deliverables"]
        self.assertIn("markdown_report", deliverables)
        self.assertIn("sarif_data", deliverables)
        self.assertIn("coverage_report", deliverables)

        # Verify coverage matrix reports activity on the endpoint
        cov = deliverables["coverage_report"]
        self.assertGreater(cov["tested_cells_count"], 0)
        self.assertIn("markdown_table", cov)

if __name__ == "__main__":
    unittest.main()
