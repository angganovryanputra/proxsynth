import unittest
from backend.database import SessionLocal, init_db, TargetAsset, TargetEndpoint, Finding
from backend.harness_state_manager import get_agent_ledger_summary, record_endpoint_test_result

class TestHarnessState(unittest.TestCase):
    def setUp(self):
        init_db()
        self.db = SessionLocal()
        self.project = "test_harness_state_project"
        
        # Clean up any existing records for test project
        old_assets = self.db.query(TargetAsset).filter(TargetAsset.project == self.project).all()
        for a in old_assets:
            self.db.query(TargetEndpoint).filter(TargetEndpoint.asset_id == a.id).delete()
            self.db.delete(a)
        self.db.commit()

        asset = TargetAsset(
            project=self.project,
            host="api.corp.local",
            ip="10.0.0.5"
        )
        self.db.add(asset)
        self.db.commit()
        self.db.refresh(asset)
        self.asset_id = asset.id

        ep1 = TargetEndpoint(
            asset_id=self.asset_id,
            method="GET",
            path="/api/v1/users",
            url="http://api.corp.local/api/v1/users",
            tested_status="UNTESTED"
        )
        ep2 = TargetEndpoint(
            asset_id=self.asset_id,
            method="POST",
            path="/api/v1/transfer",
            url="http://api.corp.local/api/v1/transfer",
            tested_status="UNTESTED"
        )
        self.db.add_all([ep1, ep2])
        self.db.commit()
        self.ep1_id = ep1.id
        self.ep2_id = ep2.id

    def tearDown(self):
        # Cleanup
        self.db.query(TargetEndpoint).filter(TargetEndpoint.asset_id == self.asset_id).delete()
        self.db.query(TargetAsset).filter(TargetAsset.id == self.asset_id).delete()
        self.db.commit()
        self.db.close()

    def test_ledger_state_and_recording(self):
        # 1. Check initial summary
        summary = get_agent_ledger_summary(self.project, self.db)
        self.assertIn("total_assets", summary)
        self.assertEqual(summary["total_assets"], 1)
        self.assertEqual(summary["total_endpoints"], 2)
        self.assertEqual(summary["untested_count"], 2)
        self.assertEqual(summary["tested_count"], 0)
        self.assertIn("compact_agent_prompt", summary)
        self.assertLessEqual(len(summary["compact_agent_prompt"]), 800)

        # 2. Record endpoint test result
        record_endpoint_test_result(self.ep1_id, parameter="user_id", status="TESTED", db=self.db)
        self.db.commit()

        # 3. Check updated summary
        updated = get_agent_ledger_summary(self.project, self.db)
        self.assertEqual(updated["untested_count"], 1)
        self.assertEqual(updated["tested_count"], 1)
        self.assertIn("/api/v1/transfer", updated["next_priority_endpoints"][0]["path"])

    def test_harness_state_mcp_tool(self):
        import asyncio
        from mcp_core.tools.harness_state import proxsynth_harness_state
        import json

        res_str = asyncio.run(proxsynth_harness_state(action="summary", project=self.project))
        res = json.loads(res_str)
        self.assertEqual(res["status"], "success")
        self.assertEqual(res["total_assets"], 1)
        self.assertIn("compact_agent_prompt", res)

if __name__ == "__main__":
    unittest.main()
