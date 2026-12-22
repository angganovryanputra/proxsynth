import unittest
from backend.database import SessionLocal, init_db, TargetAsset, TargetEndpoint, FeatureNode, FeatureEdge, HttpLog
from backend.feature_graph_builder import (
    normalize_route,
    infer_feature_kind,
    extract_features_from_endpoints,
    build_feature_graph,
    get_feature_graph,
    feature_neighbors,
)


class TestFeatureGraph(unittest.TestCase):
    def setUp(self):
        init_db()
        self.project = "test_feature_graph_proj"
        self.db = SessionLocal()
        self._cleanup()
        self.host = "app.featuregraph.local"
        self.asset = TargetAsset(project=self.project, host=self.host)
        self.db.add(self.asset)
        self.db.commit()
        self.db.refresh(self.asset)

        self.eps = [
            TargetEndpoint(asset_id=self.asset.id, method="POST", path="/api/auth/login",
                           url=f"http://{self.host}/api/auth/login", tested_status="UNTESTED"),
            TargetEndpoint(asset_id=self.asset.id, method="GET", path="/api/orders",
                           url=f"http://{self.host}/api/orders", auth_required=True, tested_status="UNTESTED"),
            TargetEndpoint(asset_id=self.asset.id, method="POST", path="/api/orders",
                           url=f"http://{self.host}/api/orders", auth_required=True, tested_status="UNTESTED"),
            TargetEndpoint(asset_id=self.asset.id, method="GET", path="/api/orders/123",
                           url=f"http://{self.host}/api/orders/123", auth_required=True, tested_status="UNTESTED"),
            TargetEndpoint(asset_id=self.asset.id, method="POST", path="/api/orders/123/approve",
                           url=f"http://{self.host}/api/orders/123/approve", auth_required=True,
                           parameters='["approver_id","note"]', tested_status="UNTESTED"),
        ]
        self.db.add_all(self.eps)
        self.db.commit()
        self.log1 = HttpLog(project=self.project, method="GET", url=f"http://{self.host}/api/orders",
                            host=self.host, path="/api/orders", status_code=200)
        self.log2 = HttpLog(project=self.project, method="POST", url=f"http://{self.host}/api/orders/123/approve",
                            host=self.host, path="/api/orders/123/approve", status_code=200)
        self.db.add_all([self.log1, self.log2])
        self.db.commit()

    def _cleanup(self):
        self.db.query(FeatureEdge).filter(FeatureEdge.project == self.project).delete(synchronize_session=False)
        self.db.query(FeatureNode).filter(FeatureNode.project == self.project).delete(synchronize_session=False)
        self.db.query(HttpLog).filter(HttpLog.project == self.project).delete(synchronize_session=False)
        asset_ids = [a.id for a in self.db.query(TargetAsset).filter(TargetAsset.project == self.project).all()]
        if asset_ids:
            self.db.query(TargetEndpoint).filter(TargetEndpoint.asset_id.in_(asset_ids)).delete(synchronize_session=False)
            self.db.query(TargetAsset).filter(TargetAsset.id.in_(asset_ids)).delete(synchronize_session=False)
        self.db.commit()
        self.db.expire_all()

    def tearDown(self):
        self._cleanup()
        self.db.close()

    def test_normalize_route_collapses_ids(self):
        self.assertEqual(normalize_route("/api/orders/12345"), "/api/orders/{id}")
        self.assertEqual(normalize_route("/api/orders/550e8400-e29b-41d4-a716-446655440000"), "/api/orders/{uuid}")
        self.assertEqual(normalize_route("/api/orders/"), "/api/orders")
        self.assertEqual(normalize_route("api/items?x=1"), "/api/items")

    def test_infer_feature_kind(self):
        self.assertEqual(infer_feature_kind("POST", "/api/auth/login"), "AUTH")
        self.assertEqual(infer_feature_kind("GET", "/admin/users"), "ADMIN")
        self.assertEqual(infer_feature_kind("POST", "/api/orders/{id}/approve"), "WORKFLOW")
        self.assertEqual(infer_feature_kind("GET", "/api/orders/{id}"), "API")
        self.assertEqual(infer_feature_kind("GET", "/health"), "ENDPOINT")

    def test_extract_features_deduplicates_routes(self):
        feats = extract_features_from_endpoints([
            {"method": "GET", "path": "/api/orders/1", "host": self.host, "auth_required": True},
            {"method": "GET", "path": "/api/orders/2", "host": self.host, "auth_required": True},
            {"method": "GET", "path": "/api/orders/3", "host": self.host},
        ])
        self.assertEqual(len(feats), 1)
        self.assertEqual(feats[0]["feature_key"], "GET:/api/orders/{id}")
        self.assertEqual(feats[0]["occurrences"], 3)
        self.assertTrue(feats[0]["auth_required"])

    def test_build_and_query_feature_graph_with_edges(self):
        res = build_feature_graph(self.project)
        self.assertEqual(res["status"], "success")
        self.assertGreaterEqual(res["feature_count"], 4)
        keys = {f["feature_key"] for f in res["features"]}
        self.assertIn("GET:/api/orders", keys)
        self.assertIn("GET:/api/orders/{id}", keys)
        self.assertIn("POST:/api/orders/{id}/approve", keys)
        self.assertIn("POST:/api/auth/login", keys)

        relations = {(e["src_key"], e["dst_key"], e["relation"]) for e in res["edges"]}
        # Collection POST creates item
        self.assertIn(("POST:/api/orders", "GET:/api/orders/{id}", "CREATES"), relations)
        # Auth dependency links auth-required feature to login feature
        self.assertIn(("GET:/api/orders", "POST:/api/auth/login", "REQUIRES_AUTH"), relations)

        # get_feature_graph returns persisted graph
        stored = get_feature_graph(self.project)
        self.assertEqual(stored["feature_count"], res["feature_count"])

        # neighbors for the item feature
        neigh = feature_neighbors(self.project, "GET:/api/orders/{id}")
        self.assertEqual(neigh["status"], "success")
        self.assertTrue(len(neigh["incoming"]) >= 1)

        # Rebuild is idempotent (no duplicate rows)
        res2 = build_feature_graph(self.project)
        self.assertEqual(res2["feature_count"], res["feature_count"])


if __name__ == "__main__":
    unittest.main()
