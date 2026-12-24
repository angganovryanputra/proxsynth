"""End-to-end offline business-logic closed-loop test.

Covers the deterministic loop from captured HTTP traffic to promoted graph nodes,
business-logic context, planner tasks, worker execution with fixture bypass,
oracle-verified finding, observation + graph rebuild, re-planning exclusion of
resolved candidates, and read-only context/resource paths.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
import unittest
import uuid
from pathlib import Path

from backend.database import (
    ActiveSession,
    AgentArtifact,
    AgentTask,
    CampaignRecord,
    EngagementAuditLog,
    EngagementScope,
    EvidenceRecord,
    FeatureEdge,
    FeatureNode,
    Finding,
    GraphEdge,
    HitlApproval,
    HttpLog,
    SessionLocal,
    TargetAsset,
    TargetEndpoint,
    TargetService,
    WorkflowRecord,
    init_db,
)
from backend.evidence_store import EVIDENCE_ROOT
from backend.feature_graph_builder import build_feature_graph
from backend.graph_builder import build_graph
from backend.business_logic_context import build_business_logic_context
from backend.workflow_executor import run_workflow_audit
from backend.workflow_inferer import get_workflow, list_workflows, sync_workflows


ROOT = Path(__file__).resolve().parents[1]


class TestWorkflowEndToEnd(unittest.TestCase):
    def setUp(self):
        init_db()
        self.project = f"test_wfe2e_{uuid.uuid4().hex[:10]}"
        self.host = "api.e2e.local"
        self.db = SessionLocal()
        self._cleanup()
        self._seed_traffic_and_endpoints()

    def tearDown(self):
        try:
            self._cleanup()
        finally:
            self.db.close()
            shutil.rmtree(EVIDENCE_ROOT / self.project, ignore_errors=True)

    def _cleanup(self):
        p = self.project
        self.db.expire_all()
        log_ids = [r[0] for r in self.db.query(HttpLog.id).filter(HttpLog.project == p).all()]
        ev_ids = [r[0] for r in self.db.query(EvidenceRecord.evidence_id).filter(EvidenceRecord.project == p).all()]
        if log_ids:
            self.db.query(Finding).filter(Finding.log_id.in_(log_ids)).delete(synchronize_session=False)
        if ev_ids:
            self.db.query(Finding).filter(Finding.evidence_id.in_(ev_ids)).delete(synchronize_session=False)
        self.db.query(Finding).filter(Finding.project == p).delete(synchronize_session=False)
        for model in (
            GraphEdge, WorkflowRecord, AgentTask, AgentArtifact, CampaignRecord,
            HitlApproval, EngagementAuditLog, EngagementScope, ActiveSession,
            FeatureEdge, FeatureNode, EvidenceRecord, HttpLog,
        ):
            try:
                self.db.query(model).filter(model.project == p).delete(synchronize_session=False)
            except Exception:
                pass
        asset_ids = [a.id for a in self.db.query(TargetAsset).filter(TargetAsset.project == p).all()]
        if asset_ids:
            self.db.query(TargetEndpoint).filter(TargetEndpoint.asset_id.in_(asset_ids)).delete(synchronize_session=False)
            self.db.query(TargetService).filter(TargetService.asset_id.in_(asset_ids)).delete(synchronize_session=False)
        self.db.query(TargetAsset).filter(TargetAsset.project == p).delete(synchronize_session=False)
        self.db.commit()
        self.db.expire_all()

    def _add_log(self, method, path, agent_id="admin_agent", query="", request_body="",
                 response_body="", request_headers='{"Authorization": "Bearer tok"}',
                 status_code=200):
        url = f"https://{self.host}{path}"
        if query:
            url = f"{url}?{query}"
        log = HttpLog(
            project=self.project,
            agent_id=agent_id,
            method=method,
            url=url,
            host=self.host,
            path=path,
            status_code=status_code,
            request_body=request_body,
            response_body=response_body,
            request_headers=request_headers,
            response_headers="{}",
        )
        self.db.add(log)
        return log

    def _seed_traffic_and_endpoints(self):
        asset = TargetAsset(project=self.project, host=self.host)
        self.db.add(asset)
        self.db.commit()
        self.db.refresh(asset)
        self.db.add_all([
            TargetEndpoint(
                asset_id=asset.id, method="POST", path="/api/orders",
                url=f"https://{self.host}/api/orders", auth_required=True,
                parameters='["amount","status","owner_id"]',
            ),
            TargetEndpoint(
                asset_id=asset.id, method="POST", path="/api/orders/1/approve",
                url=f"https://{self.host}/api/orders/1/approve", auth_required=True,
                parameters='["status","owner_id"]',
            ),
            TargetEndpoint(
                asset_id=asset.id, method="POST", path="/api/orders/1/pay",
                url=f"https://{self.host}/api/orders/1/pay", auth_required=True,
                parameters='["amount","status"]',
            ),
        ])
        self._add_log(
            "POST", "/api/orders",
            query="amount=100&status=approved",
            request_body='{"amount": 100, "status": "approved", "owner_id": 42}',
            response_body='{"id": 1, "status": "approved", "amount": 100}',
            status_code=201,
        )
        self._add_log(
            "POST", "/api/orders/1/approve",
            request_body='{"amount": 100, "status": "approved", "owner_id": 42}',
            response_body='{"id": 1, "status": "approved"}',
        )
        self._add_log(
            "POST", "/api/orders/1/pay",
            request_body='{"amount": 100, "status": "paid", "owner_id": 42}',
            response_body='{"id": 1, "status": "paid"}',
        )
        # Multi-actor traffic on the same host/root: actor bucket stays single-step (ignored)
        # while endpoint-derived workflow logic must not duplicate the multi-actor workflow id.
        self._add_log(
            "POST", "/api/orders/1/cancel",
            agent_id="user_agent",
            request_body='{"status": "cancelled"}',
            response_body='{"error": "forbidden"}',
            request_headers='{"Authorization": "Bearer user-tok"}',
            status_code=403,
        )
        self.db.commit()

    def _snapshot_counts(self):
        self.db.expire_all()
        p = self.project
        log_ids = [r[0] for r in self.db.query(HttpLog.id).filter(HttpLog.project == p).all()]
        ev_ids = [r[0] for r in self.db.query(EvidenceRecord.evidence_id).filter(EvidenceRecord.project == p).all()]
        findings_query = self.db.query(Finding).filter(Finding.project == p)
        if ev_ids:
            findings_query = self.db.query(Finding).filter(
                (Finding.project == p) | (Finding.evidence_id.in_(ev_ids))
            )
        elif log_ids:
            findings_query = self.db.query(Finding).filter(
                (Finding.project == p) | (Finding.log_id.in_(log_ids))
            )
        return {
            "workflows": self.db.query(WorkflowRecord).filter(WorkflowRecord.project == p).count(),
            "graph_edges": self.db.query(GraphEdge).filter(GraphEdge.project == p).count(),
            "feature_nodes": self.db.query(FeatureNode).filter(FeatureNode.project == p).count(),
            "feature_edges": self.db.query(FeatureEdge).filter(FeatureEdge.project == p).count(),
            "evidence": self.db.query(EvidenceRecord).filter(EvidenceRecord.project == p).count(),
            "findings": findings_query.count(),
            "tasks": self.db.query(AgentTask).filter(AgentTask.project == p).count(),
            "artifacts": self.db.query(AgentArtifact).filter(AgentArtifact.project == p).count(),
            "all_workflows": self.db.query(WorkflowRecord).filter(WorkflowRecord.project == "all").count(),
            "all_graph_edges": self.db.query(GraphEdge).filter(GraphEdge.project == "all").count(),
        }

    def test_business_logic_closed_loop_end_to_end(self):
        from backend.agent_runtime import create_task, plan_tasks
        from backend.engagement_orchestrator import _run_worker_pool
        from mcp_core.tools.enhancements import get_feature_graph_tool
        from mcp_core.tools.context import proxsynth_context

        # 1. Feature graph + workflow sync -> persisted workflow with ranked candidates.
        built_fg = build_feature_graph(self.project, db=self.db)
        self.assertEqual(built_fg["status"], "success")
        sync_res = sync_workflows(self.project)
        self.assertEqual(sync_res["status"], "success")
        self.assertEqual(sync_res["created"], 1)
        self.assertEqual(sync_res["workflow_count"], 1)
        wf = sync_res["workflows"][0]
        wf_id = wf["workflow_id"]
        self.assertTrue(wf_id.endswith("__admin_agent"), wf_id)
        self.assertEqual(wf["source"], "TRAFFIC")
        self.assertEqual(len(wf["steps"]), 3)
        self.assertGreaterEqual(len(wf["candidates"]), 5)
        self.assertFalse(any(w.get("source") == "ENDPOINT" for w in list_workflows(self.project)))
        self.assertEqual(len(list_workflows(self.project)), 1)
        candidate_by_mut = {c["mutation"]: c for c in wf["candidates"]}
        self.assertTrue({
            "skip_verification", "tamper_amount", "replay_final_step",
            "swap_identity", "parallel_state_change",
        } <= set(candidate_by_mut))
        for cand in wf["candidates"]:
            self.assertEqual(cand["status"], "PENDING")
            self.assertIsInstance(cand["priority"], int)

        # 2. Graph projection -> workflow/candidate/feature/role/entity nodes + typed edges.
        g = build_graph(self.project)
        self.assertEqual(g["status"], "success")
        nodes = {n["id"]: n for n in g["nodes"]}
        wf_node_key = f"workflow:{wf_id}"
        self.assertIn(wf_node_key, nodes)
        self.assertEqual(nodes[wf_node_key]["type"], "workflow")
        cand_nodes = [n for n in g["nodes"] if n["type"] == "candidate"]
        self.assertEqual(len(cand_nodes), len(wf["candidates"]))
        for step in wf["steps"]:
            self.assertIn(f"feature:{step['feature_key']}", nodes)
        self.assertIn("role:admin_agent", nodes)
        self.assertIn("entity:order", nodes)
        rels = {e["relation"] for e in g["edges"]}
        for rel in ("CONTAINS", "TRANSITIONS_TO", "HAS_CANDIDATE", "REQUIRES_ROLE", "OPERATES_ON", "TARGETS"):
            self.assertIn(rel, rels, f"missing graph relation {rel}")

        # 3. Business-logic context + proxsynth_context features focus.
        ctx = build_business_logic_context(self.project, workflow_id=wf_id, budget_tokens=4000)
        self.assertEqual(ctx["status"], "success")
        self.assertEqual(ctx["mode"], "workflow")
        self.assertEqual(ctx["selected_workflow"]["workflow_id"], wf_id)
        self.assertEqual(len(ctx["suggested_candidates"]), 5)
        priorities = [c["priority"] for c in ctx["suggested_candidates"]]
        self.assertEqual(priorities, sorted(priorities, reverse=True))
        for sc in ctx["suggested_candidates"]:
            self.assertEqual(sc["next_action"]["tool"], "proxsynth_audit")
            self.assertEqual(sc["next_action"]["arguments"]["vuln_focus"], "business_logic")
        self.assertTrue(ctx["next_actions"])
        mcp_focus = json.loads(asyncio.run(proxsynth_context(
            action="features", project=self.project, focus="business_logic",
            workflow_id=wf_id, token_budget=1500,
        )))
        self.assertEqual(mcp_focus["status"], "success")
        self.assertEqual(mcp_focus["selected_workflow"]["workflow_id"], wf_id)
        self.assertEqual(mcp_focus["budget"]["limit_tokens"], 1500)

        # 4. Planner -> bizlogic:<mutation> tasks with dedupe/priority + terminal chain/report.
        cid_plan = f"wfe2e_plan_{uuid.uuid4().hex[:8]}"
        plan = plan_tasks(
            campaign_id=cid_plan, project=self.project, goal="full_coverage",
            max_tasks=80, db=self.db,
        )
        self.assertGreater(plan["total_tasks"], 0)
        self.db.expire_all()
        tasks = self.db.query(AgentTask).filter(AgentTask.campaign_id == cid_plan).all()
        roles = {t.role for t in tasks}
        self.assertIn("chain", roles)
        self.assertIn("report", roles)
        biz_tasks = {t.role: t for t in tasks if t.role.startswith("bizlogic:")}
        for mut in candidate_by_mut:
            self.assertIn(f"bizlogic:{mut}", biz_tasks)
            t = biz_tasks[f"bizlogic:{mut}"]
            self.assertEqual(t.dedupe_key, f"bizlogic:{wf_id}:{mut}")
            self.assertIsInstance(t.priority, int)
            inputs = json.loads(t.inputs_json)
            self.assertEqual(inputs["workflow_id"], wf_id)
            self.assertEqual(inputs["mutation"], mut)
            self.assertEqual(inputs["candidate_id"], candidate_by_mut[mut]["candidate_id"])
        terminal_keys = {t.dedupe_key for t in tasks if t.role in ("chain", "report")}
        self.assertEqual(terminal_keys, {"chain:terminal", "report:terminal"})
        self.assertEqual(len({t.dedupe_key for t in tasks if t.dedupe_key}), len([t for t in tasks if t.dedupe_key]))
        plan_again = plan_tasks(
            campaign_id=cid_plan, project=self.project, goal="full_coverage",
            max_tasks=80, db=self.db,
        )
        self.assertEqual(plan_again["created"], 0)
        self.assertEqual(plan_again["total_tasks"], plan["total_tasks"])

        # 5. Worker pool executes one bizlogic task with fixture bypass -> finding/oracle/observation.
        cid_worker = f"wfe2e_worker_{uuid.uuid4().hex[:8]}"
        fixture = {
            "base": {"steps": [
                {"name": "post_orders", "status_code": 200},
                {"name": "post_approve", "status_code": 200},
                {"name": "post_pay", "status_code": 200},
            ]},
            "mutated": {"steps": [
                {"name": "post_orders", "status_code": 200},
                {"name": "post_approve", "status": "SKIPPED_BY_MUTATION"},
                {"name": "post_pay", "status_code": 200},
            ]},
        }
        worker_task = create_task(
            cid_worker, self.project,
            role="bizlogic:skip_verification",
            objective="Test skip_verification business logic bypass",
            inputs={
                "kind": "bizlogic", "workflow_id": wf_id,
                "mutation": "skip_verification", "fixture": fixture,
            },
            dedupe_key=f"bizlogic:{wf_id}:skip_verification",
            priority=60,
        )
        self.assertIsNotNone(worker_task)
        pool_res = asyncio.run(_run_worker_pool(cid_worker, self.project, concurrency=1, budget_tasks=5))
        self.assertEqual(pool_res["processed"], 1)
        self.assertEqual(pool_res["failed"], 0)
        self.db.expire_all()
        row = self.db.query(AgentTask).filter(AgentTask.task_id == worker_task["task_id"]).first()
        self.assertIsNotNone(row)
        self.assertEqual(row.status, "DONE")
        result = json.loads(row.result_json)
        self.assertEqual(result["status"], "DONE")
        self.assertEqual(result["verdict"], "BYPASS_CONFIRMED")
        self.assertTrue(result["bypass"])
        self.assertTrue(result["evidence_id"])
        finding_id = result["finding_id"]
        self.assertIsNotNone(finding_id)
        self.assertTrue(result["observation_recorded"])
        finding = self.db.query(Finding).filter(Finding.id == finding_id).first()
        self.assertIsNotNone(finding)
        self.assertEqual(finding.category, "BUSINESS_LOGIC")
        self.assertEqual(finding.verification_status, "VERIFIED_BY_ORACLE")
        self.assertEqual(finding.oracle_verdict, "VERIFIED")
        self.assertIn("BUSINESS_LOGIC", finding.oracle_name or "")
        self.assertEqual(finding.evidence_id, result["evidence_id"])
        wf_after = get_workflow(self.project, wf_id)
        cand_after = next(c for c in wf_after["candidates"] if c["mutation"] == "skip_verification")
        self.assertEqual(cand_after["status"], "CONFIRMED")
        self.assertEqual(cand_after["finding_id"], finding_id)
        self.assertEqual(cand_after["evidence_id"], result["evidence_id"])
        self.assertEqual(len(wf_after["observations"]), 1)
        self.assertEqual(wf_after["observations"][0]["verdict"], "BYPASS_CONFIRMED")

        # 5b. Refute another candidate with fixture statuses.
        refuted = asyncio.run(run_workflow_audit(
            self.project, wf_id, "tamper_amount",
            fixture={"statuses": [200, 200, 400]},
        ))
        self.assertEqual(refuted["status"], "DONE")
        self.assertEqual(refuted["verdict"], "REFUTED")
        self.assertFalse(refuted["bypass"])
        self.assertIsNone(refuted["finding_id"])
        self.assertTrue(refuted["observation_recorded"])
        wf_ref = get_workflow(self.project, wf_id)
        cand_ref = next(c for c in wf_ref["candidates"] if c["mutation"] == "tamper_amount")
        self.assertEqual(cand_ref["status"], "REFUTED")
        self.assertEqual(len(wf_ref["observations"]), 2)

        # 6. Rebuild graph -> CONFIRMED_BY + OBSERVED_TRANSITION projection edges.
        g2 = build_graph(self.project)
        cand_key = f"candidate:{wf_id}:skip_verification"
        finding_key = f"finding:{finding_id}"
        confirmed_edges = [
            e for e in g2["edges"]
            if e["relation"] == "CONFIRMED_BY" and e["source"] == cand_key and e["target"] == finding_key
        ]
        self.assertEqual(len(confirmed_edges), 1)
        self.assertEqual(confirmed_edges[0]["source_tool"], "workflow_executor")
        self.assertEqual(confirmed_edges[0]["evidence_id"], result["evidence_id"])
        self.assertEqual(confirmed_edges[0]["metadata"]["workflow_id"], wf_id)
        observed_edges = [e for e in g2["edges"] if e["relation"] == "OBSERVED_TRANSITION"]
        self.assertGreaterEqual(len(observed_edges), 1)
        self.assertTrue(all(e["source_tool"] == "workflow_executor" for e in observed_edges))
        self.assertTrue(any(e["evidence_id"] == result["evidence_id"] for e in observed_edges))
        g2_nodes = {n["id"]: n for n in g2["nodes"]}
        self.assertEqual(g2_nodes[cand_key]["attrs"]["status"], "CONFIRMED")
        self.assertEqual(g2_nodes[cand_key]["attrs"]["finding_id"], finding_id)

        # 7. Context excludes resolved candidates and surfaces known outcome/compact observation.
        ctx2 = build_business_logic_context(self.project, workflow_id=wf_id, budget_tokens=4000)
        self.assertEqual(ctx2["status"], "success")
        suggested_muts = {c["mutation"] for c in ctx2["suggested_candidates"]}
        self.assertNotIn("skip_verification", suggested_muts)
        self.assertNotIn("tamper_amount", suggested_muts)
        self.assertEqual(suggested_muts, {"replay_final_step", "swap_identity", "parallel_state_change"})
        self.assertEqual(ctx2["summary"]["confirmed_count"], 1)
        self.assertEqual(ctx2["summary"]["refuted_count"], 1)
        self.assertEqual(ctx2["summary"]["pending_count"], 3)
        known_by_mut = {ko["mutation"]: ko for ko in ctx2["known_outcomes"]}
        self.assertEqual(known_by_mut["skip_verification"]["status"], "CONFIRMED")
        self.assertEqual(known_by_mut["skip_verification"]["finding_id"], finding_id)
        self.assertEqual(known_by_mut["skip_verification"]["evidence_id"], result["evidence_id"])
        self.assertEqual(known_by_mut["tamper_amount"]["status"], "REFUTED")
        sel_obs = ctx2["selected_workflow"]["observations"]
        self.assertEqual(len(sel_obs), 2)
        for obs in sel_obs:
            self.assertNotIn("details", obs)
            for key in ("mutation", "verdict", "evidence_id", "finding_id", "tested_at"):
                self.assertIn(key, obs)
        self.assertEqual(ctx2["selected_workflow"]["candidates"][0]["status"], "CONFIRMED")

        # 8. Re-plan in a new campaign -> confirmed/refuted candidates are not re-planned.
        cid_replan = f"wfe2e_replan_{uuid.uuid4().hex[:8]}"
        plan_new = plan_tasks(
            campaign_id=cid_replan, project=self.project, goal="full_coverage",
            max_tasks=80, db=self.db,
        )
        self.assertGreater(plan_new["total_tasks"], 0)
        self.db.expire_all()
        replan_tasks = self.db.query(AgentTask).filter(AgentTask.campaign_id == cid_replan).all()
        replan_roles = {t.role for t in replan_tasks}
        self.assertIn("bizlogic:replay_final_step", replan_roles)
        self.assertIn("bizlogic:swap_identity", replan_roles)
        self.assertIn("bizlogic:parallel_state_change", replan_roles)
        self.assertNotIn("bizlogic:skip_verification", replan_roles)
        self.assertNotIn("bizlogic:tamper_amount", replan_roles)
        self.assertIn("chain", replan_roles)
        self.assertIn("report", replan_roles)
        # Re-sync during planning preserved resolved statuses and bypass flags.
        wf_replan = get_workflow(self.project, wf_id)
        cand_conf = next(c for c in wf_replan["candidates"] if c["mutation"] == "skip_verification")
        self.assertEqual(cand_conf["status"], "CONFIRMED")
        self.assertTrue(cand_conf["bypass"])
        cand_ref2 = next(c for c in wf_replan["candidates"] if c["mutation"] == "tamper_amount")
        self.assertEqual(cand_ref2["status"], "REFUTED")
        self.assertFalse(cand_ref2["bypass"])

        # 9. Read paths after sync mutate nothing (context/API/MCP/resources).
        before = self._snapshot_counts()
        self.assertGreaterEqual(before["workflows"], 1)
        self.assertGreaterEqual(before["graph_edges"], 1)
        _ = build_business_logic_context(self.project, workflow_id=wf_id, budget_tokens=2000)
        _ = build_business_logic_context(self.project, feature_key="POST:/api/orders/{id}/approve")
        self.assertEqual(self._snapshot_counts(), before)
        tool_res = json.loads(asyncio.run(get_feature_graph_tool(
            project=self.project, focus="business_logic", workflow_id=wf_id, budget_tokens=800,
        )))
        self.assertEqual(tool_res["status"], "success")
        self.assertEqual(self._snapshot_counts(), before)
        ctx_mcp = json.loads(asyncio.run(proxsynth_context(
            action="features", project=self.project, focus="business_logic",
            workflow_id=wf_id, token_budget=800,
        )))
        self.assertEqual(ctx_mcp["status"], "success")
        self.assertEqual(self._snapshot_counts(), before)
        norm_mcp = json.loads(asyncio.run(proxsynth_context(
            action="features", project=self.project,
        )))
        self.assertEqual(norm_mcp["status"], "success")
        self.assertEqual(self._snapshot_counts(), before)

        from mcp_core.server import build_mcp
        import mcp_core.gateway as gateway
        old_active = gateway._active_project
        old_write = gateway._active_write_project
        gateway._active_project = self.project
        gateway._active_write_project = self.project
        try:
            rm = build_mcp()._resource_manager
            for uri in (
                "resource://surface/features",
                "resource://surface/workflows",
                "resource://surface/business_logic",
            ):
                parsed = json.loads(rm._resources[uri].fn())
                self.assertEqual(parsed.get("project"), self.project)
                self.assertEqual(self._snapshot_counts(), before, f"{uri} mutated state on read")
            tmpl = rm._templates["resource://workflow/{workflow_id}"]
            detail_res = json.loads(tmpl.fn(wf_id))
            self.assertEqual(detail_res["status"], "success")
            self.assertEqual(detail_res["workflow_id"], wf_id)
            self.assertEqual(self._snapshot_counts(), before)
        finally:
            gateway._active_project = old_active
            gateway._active_write_project = old_write


class TestGraphViewStaticSanity(unittest.TestCase):
    def setUp(self):
        self.graph_js = (ROOT / "frontend" / "js" / "graph_view.js").read_text(encoding="utf-8")
        self.html = (ROOT / "frontend" / "index.html").read_text(encoding="utf-8")

    def test_load_uses_sequence_counter_for_stale_responses(self):
        self.assertIn("var loadSeq = 0;", self.graph_js)
        self.assertIn("var seq = ++loadSeq;", self.graph_js)
        self.assertIn("if (seq !== loadSeq) return;", self.graph_js)
        load_start = self.graph_js.index("function load()")
        load_body = self.graph_js[load_start:load_start + 1400]
        self.assertGreaterEqual(load_body.count("if (seq !== loadSeq) return;"), 2,
                                "both success and error handlers must ignore stale responses")
        self.assertNotIn("innerHTML", self.graph_js)

    def test_feature_map_mount_avoids_redundant_outer_scroll(self):
        marker = 'id="featureMapSvgMount"'
        start = self.html.index(marker)
        snippet = self.html[start:start + 260]
        self.assertIn("overflow:hidden", snippet)
        self.assertNotIn("overflow:auto", snippet)
        self.assertIn("md:col-span-2", snippet)

    def test_graph_view_js_syntax_with_node_if_available(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not available")
        proc = subprocess.run(
            [node, "--check", str(ROOT / "frontend" / "js" / "graph_view.js")],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)


if __name__ == "__main__":
    unittest.main()
