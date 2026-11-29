import unittest
from backend.database import SessionLocal, init_db, TargetAsset, TargetEndpoint
from backend.route_reality_filter import is_endpoint_observed_in_graph

class TestRouteRealityFilter(unittest.TestCase):
    def setUp(self):
        init_db()
        self.db = SessionLocal()
        self.project = "test_reality_proj"
        asset = TargetAsset(project=self.project, host="api.corp.local")
        self.db.add(asset)
        self.db.commit()
        self.db.refresh(asset)
        self.asset_id = asset.id

        ep = TargetEndpoint(
            asset_id=self.asset_id,
            method="GET",
            path="/api/v1/profile",
            url="http://api.corp.local/api/v1/profile"
        )
        self.db.add(ep)
        self.db.commit()

    def tearDown(self):
        self.db.query(TargetEndpoint).filter(TargetEndpoint.asset_id == self.asset_id).delete()
        self.db.query(TargetAsset).filter(TargetAsset.id == self.asset_id).delete()
        self.db.commit()
        self.db.close()

    def test_observed_endpoint_passes(self):
        is_real, reason = is_endpoint_observed_in_graph("http://api.corp.local/api/v1/profile", self.project, self.db)
        self.assertTrue(is_real)
        self.assertIsNone(reason)

    def test_hallucinated_endpoint_blocked(self):
        is_real, reason = is_endpoint_observed_in_graph("http://api.corp.local/api/v1/fictitious_admin_backdoor", self.project, self.db)
        self.assertFalse(is_real)
        self.assertIn("not observed in attack graph", reason)

if __name__ == "__main__":
    unittest.main()
