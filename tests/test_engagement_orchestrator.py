"""
Regression tests for the autonomous engagement runtime + 8-phase orchestrator:
- atomic task claim/lease, expiry requeue, completion, cancel
- durable artifacts and dedupe-safe planning
- behavior baseline anomaly detection
- end-to-end mocked engagement pipeline (phases, task graph, status)
- MCP actions: proxsynth_autonomous_step engage/agents/delegate/complete_task/status/resume/cancel
- MCP context actions: features, behavior
- MCP resources: surface/features, agents/tasks, campaigns/{id}/status template
"""

import asyncio
import json
import unittest
import uuid
from datetime import datetime, timedelta
from unittest.mock import AsyncMock, patch

from backend.database import (
    SessionLocal,
    init_db,
    HttpLog,
    Finding,
    TargetAsset,
    TargetEndpoint,
    AgentTask,
    AgentArtifact,
    CampaignRecord,
)
from backend.agent_runtime import (
    add_artifact,
    cancel_campaign_tasks,
    claim_next_task,
    complete_task,
    create_task,
    delegation_block,
    fail_task,
    list_artifacts,
    plan_tasks,
    requeue_expired,
    task_counts,
    task_tree,
)
from backend.engagement_orchestrator import (
    ENGAGEMENT_REGISTRY,
    build_behavior_baseline,
    cancel_engagement,
    complete_delegated_task,
    get_engagement_delegation,
    get_engagement_status,
    run_engagement,
)


class TestEngagementOrchestrator(unittest.TestCase):
    project = "test_engagement_harness_proj"

    def setUp(self):
        init_db()
        self.db = SessionLocal()
        self.cids = []
        self._cleanup()

    def _cleanup(self):
        self.db.expire_all()
        for cid in list(self.cids):
            self.db.query(AgentTask).filter(AgentTask.campaign_id == cid).delete(synchronize_session=False)
            self.db.query(AgentArtifact).filter(AgentArtifact.campaign_id == cid).delete(synchronize_session=False)
            self.db.query(CampaignRecord).filter(CampaignRecord.campaign_id == cid).delete(synchronize_session=False)
            ENGAGEMENT_REGISTRY.pop(cid, None)
        self.db.query(AgentTask).filter(AgentTask.project == self.project).delete(synchronize_session=False)
        self.db.query(AgentArtifact).filter(AgentArtifact.project == self.project).delete(synchronize_session=False)
        self.db.query(CampaignRecord).filter(CampaignRecord.project == self.project).delete(synchronize_session=False)
        logs = self.db.query(HttpLog).filter(HttpLog.project == self.project).all()
        for l in logs:
            self.db.query(Finding).filter(Finding.log_id == l.id).delete(synchronize_session=False)
            self.db.delete(l)
        asset_ids = [a.id for a in self.db.query(TargetAsset).filter(TargetAsset.project == self.project).all()]
        if asset_ids:
            self.db.query(TargetEndpoint).filter(TargetEndpoint.asset_id.in_(asset_ids)).delete(
                synchronize_session=False
            )
            self.db.query(TargetAsset).filter(TargetAsset.id.in_(asset_ids)).delete(synchronize_session=False)
        self.db.commit()
        self.db.expire_all()

    def tearDown(self):
        self._cleanup()
        self.db.close()

    def _cid(self, prefix="eng_test"):
        cid = f"{prefix}_{uuid.uuid4().hex[:8]}"
        self.cids.append(cid)
        return cid

    def _seed_endpoint(self, host="eng.local", method="GET", path="/api/items", params="[]"):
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
        return asset, ep

    def _seed_log(self, host="eng.local", method="GET", path="/api/items", status_code=200,
                  resp_body="ok", duration_ms=10):
        log = HttpLog(
            project=self.project,
            agent_id="primary_agent",
            source="TEST",
            method=method,
            url=f"http://{host}{path}",
            host=host,
            path=path,
            status_code=status_code,
            duration_ms=duration_ms,
            request_headers="{}",
            request_body="",
            response_headers="{}",
            response_body=resp_body,
            timestamp=datetime.now(),
        )
        self.db.add(log)
        self.db.commit()
        self.db.refresh(log)
        return log

    # ------------------------------------------------------------------ runtime
    def test_claim_lease_expiry_completion_and_cancel(self):
        cid = self._cid("eng_runtime")
        t = create_task(
            cid, self.project, role="vuln:BOLA_IDOR",
            objective="test claim", inputs={"endpoint_id": 1}, priority=50,
        )
        self.assertIsNotNone(t)
        tid = t["task_id"]

        first = claim_next_task(campaign_id=cid, owner="worker-A", lease_seconds=60)
        self.assertIsNotNone(first)
        self.assertEqual(first["task_id"], tid)
        self.assertEqual(first["status"], "RUNNING")
        self.assertEqual(first["lease_owner"], "worker-A")
        self.assertEqual(first["attempts"], 1)

        # Already leased -> second worker gets nothing
        self.assertIsNone(claim_next_task(campaign_id=cid, owner="worker-B", lease_seconds=60))

        # Force lease expiry -> next claim steals and increments attempts
        row = self.db.query(AgentTask).filter(AgentTask.task_id == tid).first()
        row.lease_expires_at = datetime.now() - timedelta(seconds=10)
        self.db.commit()
        second = claim_next_task(campaign_id=cid, owner="worker-B", lease_seconds=60)
        self.assertIsNotNone(second)
        self.assertEqual(second["lease_owner"], "worker-B")
        self.assertEqual(second["attempts"], 2)

        # Complete
        done = complete_task(tid, result={"ok": True})
        self.assertEqual(done["status"], "DONE")
        self.assertEqual(done["result"], {"ok": True})
        self.assertIsNone(claim_next_task(campaign_id=cid, owner="worker-C"))

        # Requeue expiry when attempts exhausted -> FAILED
        cid2 = self._cid("eng_runtime2")
        t2 = create_task(cid2, self.project, role="behavior", objective="expire", max_attempts=1)
        claimed = claim_next_task(campaign_id=cid2, owner="w", lease_seconds=60)
        row2 = self.db.query(AgentTask).filter(AgentTask.task_id == claimed["task_id"]).first()
        row2.lease_expires_at = datetime.now() - timedelta(seconds=5)
        self.db.commit()
        requeued = requeue_expired(0)
        self.assertGreaterEqual(requeued, 1)
        self.db.expire_all()
        row2 = self.db.query(AgentTask).filter(AgentTask.task_id == claimed["task_id"]).first()
        self.assertEqual(row2.status, "FAILED")

        # Fail with remaining attempts -> requeued to PENDING
        cid3 = self._cid("eng_runtime3")
        t3 = create_task(cid3, self.project, role="verify", objective="failme", max_attempts=2)
        claimed3 = claim_next_task(campaign_id=cid3, owner="w", lease_seconds=60)
        failed = fail_task(claimed3["task_id"], "boom")
        self.assertEqual(failed["status"], "PENDING")
        self.assertIn("boom", failed["result"].get("error", ""))

        # Cancel
        cid4 = self._cid("eng_runtime4")
        create_task(cid4, self.project, role="report", objective="cancel me")
        n = cancel_campaign_tasks(cid4)
        self.assertEqual(n, 1)
        self.assertEqual(task_counts(cid4)["by_status"].get("CANCELLED"), 1)

    def test_artifacts_and_delegation_block(self):
        cid = self._cid("eng_artifacts")
        add_artifact(cid, "plan", {"x": 1}, project=self.project)
        arts = list_artifacts(cid)
        self.assertEqual(len(arts), 1)
        self.assertEqual(arts[0]["kind"], "plan")
        self.assertEqual(arts[0]["payload"], {"x": 1})

        create_task(cid, self.project, role="vuln:CSRF", objective="audit csrf")
        blocks = delegation_block(cid)
        self.assertEqual(len(blocks), 1)
        self.assertIn("proxsynth_audit", blocks[0]["allowed_tools"])
        self.assertEqual(blocks[0]["complete_with"]["tool"], "proxsynth_autonomous_step")

    # ------------------------------------------------------------------ baseline
    def test_behavior_baseline_anomalies(self):
        self._seed_log(path="/api/items", status_code=200, resp_body="a" * 100, duration_ms=10)
        self._seed_log(path="/api/items", status_code=200, resp_body="a" * 900, duration_ms=10)
        self._seed_log(path="/api/denied", status_code=200, resp_body="Access Denied: permission denied", duration_ms=10)
        self._seed_log(path="/api/err", status_code=503, resp_body="down", duration_ms=500)
        self._seed_log(path="/api/err", status_code=503, resp_body="down", duration_ms=10)

        baseline = build_behavior_baseline(self.project, host="eng.local")
        self.assertEqual(baseline["project"], self.project)
        self.assertGreaterEqual(baseline["routes_profiled"], 3)
        types = {a["type"] for a in baseline["anomalies"]}
        self.assertIn("length_variance", types)
        self.assertIn("soft_error", types)
        self.assertIn("server_error", types)
        self.assertIn("timing_outlier", types)

    # ------------------------------------------------------------------ planning
    def test_plan_tasks_dedupe_and_roles(self):
        _, ep = self._seed_endpoint(path="/api/admin/users")
        self._seed_log(path="/api/admin/users", status_code=200, resp_body="ok")
        cid = self._cid("eng_plan")
        res1 = plan_tasks(campaign_id=cid, project=self.project, goal="full_coverage", max_cells=3, max_tasks=30, db=self.db)
        self.assertGreaterEqual(res1["total_tasks"], 3)
        self.assertIn("vuln", res1["by_role"])
        self.assertIn("report", res1["by_role"])
        self.assertIn("chain", res1["by_role"])
        self.assertGreater(res1["created"], 0)

        res2 = plan_tasks(campaign_id=cid, project=self.project, goal="full_coverage", max_cells=3, max_tasks=30, db=self.db)
        self.assertEqual(res2["created"], 0)
        self.assertEqual(res2["skipped"], res2["total_tasks"])

        tasks = self.db.query(AgentTask).filter(AgentTask.campaign_id == cid).all()
        roles = {t.role for t in tasks}
        self.assertTrue(any(r.startswith("vuln:") for r in roles))
        self.assertIn("feature_audit", roles)
        self.assertIn("behavior", roles)
        tree = task_tree(cid)
        self.assertGreaterEqual(len(tree), 1)

    # ------------------------------------------------------------------ pipeline
    def test_engagement_pipeline_phases_and_status(self):
        _, ep = self._seed_endpoint(path="/api/items")
        self._seed_log(path="/api/items", status_code=200, resp_body="ok")
        cid = self._cid("eng_pipe")

        async def fake_execute(task, project):
            return {"status": "DONE", "role": task.get("role"), "mock": True}

        async def run():
            with patch(
                "backend.cognitive_hexagon.recon_intent_router",
                new=AsyncMock(return_value={"status": "success", "next_action": {}}),
            ), patch(
                "backend.engagement_orchestrator._execute_task",
                new=fake_execute,
            ), patch(
                "backend.engagement_orchestrator._verify_unverified_findings",
                new=AsyncMock(return_value={"candidates": 0, "verified": 0, "errors": 0}),
            ):
                return await run_engagement(
                    target="http://eng.local",
                    project=self.project,
                    concurrency=3,
                    max_pages=1,
                    max_cells=2,
                    budget_tasks=12,
                    wait_for_completion=True,
                    campaign_id=cid,
                )

        report = asyncio.run(run())
        self.assertEqual(report["status"], "COMPLETED")
        self.assertEqual(report["campaign_id"], cid)
        phases = report["phases_executed"]
        for expected in (
            "TARGET_CLASSIFICATION", "RECON_SEEDING", "SURFACE_MODEL",
            "BEHAVIOR_BASELINE", "PLANNING", "WORKER_POOL", "VERIFICATION", "REPORTING",
        ):
            self.assertIn(expected, phases)
        self.assertGreater(report["metrics"]["tasks_planned"], 0)
        self.assertGreater(report.get("worker_pool", {}).get("processed", 0), 0)
        self.assertEqual(report["task_counts"]["by_status"].get("DONE", 0) > 0, True)

        # Artifacts written to blackboard
        kinds = {a["kind"] for a in list_artifacts(cid)}
        self.assertIn("surface_model", kinds)
        self.assertIn("behavior_baseline", kinds)
        self.assertIn("plan", kinds)

        status = get_engagement_status(cid)
        self.assertEqual(status["status"], "COMPLETED")
        self.assertEqual(status["campaign_id"], cid)
        self.assertIn("task_counts", status)
        self.assertIn("metrics", status)

        # Persisted CampaignRecord exists
        rec = self.db.query(CampaignRecord).filter(CampaignRecord.campaign_id == cid).first()
        self.assertIsNotNone(rec)

    def test_engagement_async_returns_immediately_then_cancel(self):
        cid = self._cid("eng_async")

        async def slow_recon(*args, **kwargs):
            await asyncio.sleep(5)
            return {}

        async def run():
            with patch("backend.cognitive_hexagon.recon_intent_router", new=slow_recon):
                res = await run_engagement(
                    target="http://slow.invalid",
                    project=self.project,
                    max_pages=1,
                    wait_for_completion=False,
                    campaign_id=cid,
                )
                self.assertEqual(res["status"], "RUNNING")
                self.assertEqual(res["campaign_id"], cid)
                self.assertIn("status_resource", res)
                st = get_engagement_status(cid)
                self.assertIn(st.get("status"), ("RUNNING", "COMPLETED", "CANCELLED"))
                cancelled = await cancel_engagement(cid)
                self.assertEqual(cancelled["status"], "CANCELLED")
                # let cancellation settle
                for _ in range(20):
                    await asyncio.sleep(0.02)
                return res, cancelled

        res, cancelled = asyncio.run(run())
        self.assertEqual(res["campaign_id"], cid)
        self.assertTrue(cancelled["runner_cancelled"] or cancelled["tasks_cancelled"] >= 0)
        self.assertEqual(get_engagement_status(cid)["status"], "CANCELLED")

    def test_resume_after_cancel_and_list_engagements(self):
        from backend.engagement_orchestrator import list_engagements, resume_engagement

        cid = self._cid("eng_resume")

        async def slow_recon(*args, **kwargs):
            await asyncio.sleep(5)
            return {}

        async def fake_execute(task, project):
            return {"status": "DONE", "role": task.get("role"), "mock": True}

        async def run():
            with patch("backend.cognitive_hexagon.recon_intent_router", new=slow_recon):
                await run_engagement(
                    target="http://resume.invalid", project=self.project,
                    max_pages=1, wait_for_completion=False, campaign_id=cid,
                )
            await cancel_engagement(cid)
            for _ in range(10):
                await asyncio.sleep(0.02)
            with patch(
                "backend.cognitive_hexagon.recon_intent_router",
                new=AsyncMock(return_value={"status": "success", "next_action": {}}),
            ), patch(
                "backend.engagement_orchestrator._execute_task",
                new=fake_execute,
            ), patch(
                "backend.engagement_orchestrator._verify_unverified_findings",
                new=AsyncMock(return_value={"candidates": 0, "verified": 0, "errors": 0}),
            ):
                res = await resume_engagement(cid, concurrency=2, budget_tasks=8, wait_for_completion=True)
            listed = list_engagements(project=self.project)
            return res, listed

        res, listed = asyncio.run(run())
        self.assertEqual(res["status"], "COMPLETED")
        self.assertEqual(res["campaign_id"], cid)
        self.assertIn(cid, {e["campaign_id"] for e in listed["engagements"]})
        self.assertEqual(get_engagement_status(cid)["status"], "COMPLETED")

    # ------------------------------------------------------------------ MCP actions
    def test_mcp_actions_engage_agents_delegate_complete_task(self):
        from mcp_core.tools.hexagon import proxsynth_autonomous_step
        from mcp_core.tools.context import proxsynth_context

        _, ep = self._seed_endpoint(path="/api/items")
        self._seed_log(path="/api/items", status_code=200, resp_body="ok")
        cid = self._cid("eng_mcp")

        async def fake_execute(task, project):
            return {"status": "DONE", "role": task.get("role"), "mock": True}

        async def run():
            with patch(
                "backend.cognitive_hexagon.recon_intent_router",
                new=AsyncMock(return_value={"status": "success", "next_action": {}}),
            ), patch(
                "backend.engagement_orchestrator._execute_task",
                new=fake_execute,
            ), patch(
                "backend.engagement_orchestrator._verify_unverified_findings",
                new=AsyncMock(return_value={"candidates": 0, "verified": 0, "errors": 0}),
            ):
                raw = await proxsynth_autonomous_step(
                    action="engage",
                    target="http://eng.local",
                    project=self.project,
                    campaign_id=None,
                    max_steps=3,
                    max_pages=1,
                    concurrency=2,
                    run_to_completion=True,
                )
            return raw

        data = json.loads(asyncio.run(run()))
        # run_engagement generates its own id; register it for cleanup
        actual_cid = data.get("campaign_id")
        if actual_cid:
            self.cids.append(actual_cid)
        self.assertEqual(data["status"], "COMPLETED")

        agents_raw = asyncio.run(proxsynth_autonomous_step(action="agents", campaign_id=actual_cid))
        agents = json.loads(agents_raw)
        self.assertEqual(agents["campaign_id"], actual_cid)
        self.assertIn("tasks", agents)
        self.assertGreater(agents["counts"]["total"], 0)

        # pending task for delegation + complete_task
        pending = create_task(actual_cid, self.project, role="feature_audit", objective="analyze login flow")
        deleg = json.loads(asyncio.run(proxsynth_autonomous_step(action="delegate", campaign_id=actual_cid)))
        self.assertEqual(deleg["status"], "success")
        self.assertTrue(any(b["task_id"] == pending["task_id"] for b in deleg["delegate"]))

        comp = json.loads(asyncio.run(proxsynth_autonomous_step(
            action="complete_task",
            task_id=pending["task_id"],
            result={"summary": "done via host sub-agent"},
        )))
        self.assertEqual(comp["status"], "success")
        self.assertEqual(comp["task"]["status"], "DONE")

        # status via engagement_status and status with eng_ prefix
        st1 = json.loads(asyncio.run(proxsynth_autonomous_step(action="engagement_status", campaign_id=actual_cid)))
        st2 = json.loads(asyncio.run(proxsynth_autonomous_step(action="status", campaign_id=actual_cid)))
        self.assertEqual(st1["status"], "COMPLETED")
        self.assertEqual(st2["campaign_id"], actual_cid)

        # context features + behavior
        feat_raw = asyncio.run(proxsynth_context(action="features", project=self.project))
        self.assertNotIn("\n", feat_raw)
        feat = json.loads(feat_raw)
        self.assertEqual(feat["status"], "success")
        self.assertGreaterEqual(feat["feature_count"], 1)

        beh = json.loads(asyncio.run(proxsynth_context(action="behavior", project=self.project, host="eng.local")))
        self.assertEqual(beh["status"], "success")
        self.assertGreaterEqual(beh["routes_profiled"], 1)

    # ------------------------------------------------------------------ resources
    def test_resources_include_surface_agents_and_campaign_template(self):
        from mcp_core.server import build_mcp

        mcp = build_mcp()
        rm = mcp._resource_manager
        uris = {str(r.uri) for r in rm.list_resources()}
        self.assertIn("resource://surface/features", uris)
        self.assertIn("resource://agents/tasks", uris)
        templates = {t.uri_template for t in rm.list_templates()}
        self.assertIn("resource://campaigns/{campaign_id}/status", templates)

        surface_json = rm._resources["resource://surface/features"].fn()
        parsed = json.loads(surface_json)
        self.assertIn("features", parsed)
        self.assertIn("feature_count", parsed)

        tmpl = rm._templates["resource://campaigns/{campaign_id}/status"]
        cid = self._cid("eng_resource")
        create_task(cid, self.project, role="report", objective="resource check")
        st = json.loads(tmpl.fn(cid))
        self.assertEqual(st["campaign_id"], cid)


if __name__ == "__main__":
    unittest.main()
