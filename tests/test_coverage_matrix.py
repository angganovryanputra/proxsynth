import unittest
from backend.database import SessionLocal, init_db, TargetAsset, TargetEndpoint
from backend.coverage_matrix import (
    VULN_TEST_CATEGORIES,
    build_coverage_matrix_for_project,
    update_matrix_cell,
    get_coverage_audit_report
)

class TestCoverageMatrix(unittest.TestCase):
    def setUp(self):
        init_db()
        self.db = SessionLocal()
        self.project = "test_cov_proj"
        
        # Clean up any residual data for this test project
        asset = self.db.query(TargetAsset).filter(TargetAsset.project == self.project).first()
        if asset:
            self.db.query(TargetEndpoint).filter(TargetEndpoint.asset_id == asset.id).delete()
            self.db.delete(asset)
            self.db.commit()

        # Seed asset and endpoints
        self.asset = TargetAsset(project=self.project, host="api.corp.local")
        self.db.add(self.asset)
        self.db.commit()
        self.db.refresh(self.asset)

        self.ep1 = TargetEndpoint(
            asset_id=self.asset.id,
            method="GET",
            path="/api/v1/users/1",
            url="http://api.corp.local/api/v1/users/1",
            tested_status="UNTESTED"
        )
        self.ep2 = TargetEndpoint(
            asset_id=self.asset.id,
            method="POST",
            path="/api/v1/transfer",
            url="http://api.corp.local/api/v1/transfer",
            parameters='["recipient", "amount"]',
            tested_status="UNTESTED"
        )
        self.db.add_all([self.ep1, self.ep2])
        self.db.commit()

    def tearDown(self):
        self.db.query(TargetEndpoint).filter(TargetEndpoint.asset_id == self.asset.id).delete()
        self.db.query(TargetAsset).filter(TargetAsset.id == self.asset.id).delete()
        self.db.commit()
        self.db.close()

    def test_build_coverage_matrix(self):
        matrix_data = build_coverage_matrix_for_project(self.project, self.db)
        self.assertEqual(matrix_data["project"], self.project)
        self.assertEqual(matrix_data["total_endpoints"], 2)
        self.assertTrue(len(matrix_data["matrix"]) == 2)
        
        # Verify initial coverage percentage is 0%
        self.assertEqual(matrix_data["coverage_percentage"], 0.0)
        self.assertEqual(matrix_data["total_cells"], 2 * len(VULN_TEST_CATEGORIES))

    def test_update_matrix_cell_and_report(self):
        # Update cell for ep1 on BOLA_IDOR
        update_matrix_cell(
            project=self.project,
            endpoint_id=self.ep1.id,
            vuln_category="BOLA_IDOR",
            status="PASSED_CLEAN",
            notes="Replayed secondary identity; object segregation intact.",
            db=self.db
        )

        # Update cell for ep2 on INJECTION_FUZZ to VULNERABLE
        update_matrix_cell(
            project=self.project,
            endpoint_id=self.ep2.id,
            vuln_category="INJECTION_FUZZ",
            status="VULNERABLE",
            notes="SQL injection confirmed on amount parameter.",
            finding_id=99,
            db=self.db
        )

        report = get_coverage_audit_report(self.project, self.db)
        self.assertIn("coverage_percentage", report)
        self.assertGreater(report["coverage_percentage"], 0.0)
        self.assertEqual(report["vulnerable_cells_count"], 1)
        self.assertEqual(report["clean_cells_count"], 1)
        self.assertIn("markdown_table", report)
        self.assertIn("api.corp.local/api/v1/users/1", report["markdown_table"])

if __name__ == "__main__":
    unittest.main()
