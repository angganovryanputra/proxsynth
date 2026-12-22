import unittest
import asyncio
from backend.database import SessionLocal, init_db, HttpLog
from backend.workflow_inferer import infer_workflow_from_logs, infer_workflow_state_machine
from backend.worker_swarm import (
    aggregate_swarm_results,
    run_specialized_swarm,
    BusinessLogicWorker,
    WafBypassWorker,
)


class _DummyLog:
    def __init__(self, id, method, url, path, host="shop.example.local", status_code=200):
        self.id = id
        self.method = method
        self.url = url
        self.path = path
        self.host = host
        self.status_code = status_code


class TestBusinessLogicWorker(unittest.TestCase):
    def setUp(self):
        init_db()
        self.project = "test_workflow_infer_proj"
        self.db = SessionLocal()
        self.db.query(HttpLog).filter(HttpLog.project == self.project).delete()
        self.db.commit()

    def tearDown(self):
        self.db.query(HttpLog).filter(HttpLog.project == self.project).delete()
        self.db.commit()
        self.db.close()

    def test_infer_workflow_from_logs_orders_steps(self):
        host = "shop.example.local"
        logs = [
            _DummyLog(1, "POST", f"http://{host}/api/cart/add", "/api/cart/add"),
            _DummyLog(2, "POST", f"http://{host}/api/checkout", "/api/checkout"),
            _DummyLog(3, "POST", f"http://{host}/api/orders/1/approve", "/api/orders/1/approve"),
            _DummyLog(4, "POST", f"http://{host}/api/orders/1/pay", "/api/orders/1/pay"),
        ]
        res = infer_workflow_from_logs(logs)
        self.assertEqual(res["status"], "success")
        self.assertGreaterEqual(res["workflow_count"], 1)
        wf = res["workflows"][0]
        self.assertGreaterEqual(wf["step_count"], 2)
        self.assertTrue(wf["has_state_changing_step"])
        self.assertTrue(len(res["test_candidates"]) >= 1)
        mutations = {c["mutation"] for c in res["test_candidates"]}
        self.assertIn("skip_verification", mutations)
        self.assertIn("tamper_amount", mutations)

    def test_infer_workflow_state_machine_from_db_logs(self):
        host = "shop.example.local"
        for m, p in [("POST", "/api/cart/add"), ("POST", "/api/cart/checkout"), ("POST", "/api/orders/5/pay")]:
            self.db.add(HttpLog(
                project=self.project, method=m, url=f"http://{host}{p}", host=host,
                path=p, status_code=200
            ))
        self.db.commit()
        res = infer_workflow_state_machine(project=self.project)
        self.assertEqual(res["status"], "success")
        self.assertGreaterEqual(res["workflow_count"], 1)
        self.assertTrue(any(w["root_path"].startswith("/api/") for w in res["workflows"]))

    def test_aggregate_swarm_results(self):
        reports = [
            {"worker_id": 1, "worker_type": "BUSINESS_LOGIC", "target": "a.local", "findings_found": 2, "status": "SUCCESS", "duration_seconds": 1.5},
            {"worker_id": 2, "worker_type": "WAF_BYPASS", "target": "b.local", "findings_found": 1, "status": "SUCCESS", "duration_seconds": 0.5},
            {"worker_id": 3, "worker_type": "WAF_BYPASS", "target": "b.local", "findings_found": 0, "status": "ERROR: boom", "duration_seconds": 0.2},
        ]
        agg = aggregate_swarm_results(reports)
        self.assertEqual(agg["total_workers"], 3)
        self.assertEqual(agg["total_findings"], 3)
        self.assertEqual(agg["by_worker_type"]["WAF_BYPASS"]["workers"], 2)
        self.assertEqual(agg["by_worker_type"]["WAF_BYPASS"]["findings_found"], 1)
        self.assertEqual(agg["error_count"], 1)
        self.assertTrue(agg["has_findings"])
        self.assertEqual(agg["by_target"][0]["target"], "a.local")

    def test_specialized_swarm_mock_and_waf_worker_dry_run(self):
        res = asyncio.run(run_specialized_swarm(
            worker_type="business_logic",
            targets=["admin.example.local", "shop.example.local"],
            project=self.project,
            concurrency=2,
            mock_mode=True,
        ))
        self.assertEqual(res["status"], "COMPLETED")
        self.assertEqual(len(res["reports"]), 2)
        self.assertEqual(res["aggregation"]["total_findings"], 1)

        waf_res = asyncio.run(WafBypassWorker(
            target="https://waf-dryrun.example.local/",
            project=self.project,
            vuln_type="SQLI",
            dry_run=True,
        ).run(mock_mode=False))
        self.assertEqual(waf_res["worker_type"], "WAF_BYPASS")
        self.assertEqual(waf_res["status"], "SUCCESS")
        self.assertGreaterEqual(len(waf_res["details"]["bypasses"]), 1)


if __name__ == "__main__":
    unittest.main()
