"""Tests for the closed-loop workflow executor, oracle, planner and worker integration."""

from __future__ import annotations

import asyncio
import copy
import json
import os
import shutil
import unittest
import uuid
from datetime import datetime
from unittest.mock import AsyncMock, patch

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
    WorkflowRecord,
    init_db,
)
from backend.evidence_store import EVIDENCE_ROOT, verify_evidence
from backend.scope_policy import upsert_scope
from backend.workflow_inferer import (
    get_workflow,
    list_workflows,
    record_workflow_observation,
    sync_workflows,
)
from backend.workflow_executor import (
    _PLACEHOLDER_RE,
    _build_fixture_results,
    _first_invalid_step_url,
    _numeric_placeholder_overrides,
    _step_ok,
    _tamper_one,
    evaluate_workflow_mutation,
    plan_bizlogic_task_specs,
    run_workflow_audit,
)


def _make_base():
    return {
        "steps": [
            {"name": "post_orders", "status_code": 200},
            {"name": "post_approve", "status_code": 200},
            {"name": "post_pay", "status_code": 200},
        ]
    }


class TestWorkflowExecutor(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        init_db()
        cls.project = f"test_wfexec_{uuid.uuid4().hex[:10]}"
        cls.host = "shop.example.local"

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(EVIDENCE_ROOT / cls.project, ignore_errors=True)

    def setUp(self):
        init_db()
        self.db = SessionLocal()
        self._old_env = os.environ.get("PROXSYNTH_AUTO_APPROVE_HIGH_RISK")
        os.environ.pop("PROXSYNTH_AUTO_APPROVE_HIGH_RISK", None)
        self._cleanup()
        self._seed_logs()

    def tearDown(self):
        try:
            self._cleanup()
        finally:
            if self._old_env is None:
                os.environ.pop("PROXSYNTH_AUTO_APPROVE_HIGH_RISK", None)
            else:
                os.environ["PROXSYNTH_AUTO_APPROVE_HIGH_RISK"] = self._old_env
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
        self.db.query(GraphEdge).filter(GraphEdge.project == p).delete(synchronize_session=False)
        self.db.query(WorkflowRecord).filter(WorkflowRecord.project == p).delete(synchronize_session=False)
        self.db.query(AgentTask).filter(AgentTask.project == p).delete(synchronize_session=False)
        self.db.query(AgentArtifact).filter(AgentArtifact.project == p).delete(synchronize_session=False)
        self.db.query(CampaignRecord).filter(CampaignRecord.project == p).delete(synchronize_session=False)
        self.db.query(HitlApproval).filter(HitlApproval.project == p).delete(synchronize_session=False)
        try:
            self.db.query(EngagementAuditLog).filter(EngagementAuditLog.project == p).delete(synchronize_session=False)
        except Exception:
            pass
        self.db.query(EngagementScope).filter(EngagementScope.project == p).delete(synchronize_session=False)
        self.db.query(ActiveSession).filter(ActiveSession.project == p).delete(synchronize_session=False)
        self.db.query(FeatureEdge).filter(FeatureEdge.project == p).delete(synchronize_session=False)
        self.db.query(FeatureNode).filter(FeatureNode.project == p).delete(synchronize_session=False)
        self.db.query(EvidenceRecord).filter(EvidenceRecord.project == p).delete(synchronize_session=False)
        self.db.query(HttpLog).filter(HttpLog.project == p).delete(synchronize_session=False)
        asset_ids = [a.id for a in self.db.query(TargetAsset).filter(TargetAsset.project == p).all()]
        if asset_ids:
            self.db.query(TargetEndpoint).filter(TargetEndpoint.asset_id.in_(asset_ids)).delete(synchronize_session=False)
        self.db.query(TargetAsset).filter(TargetAsset.project == p).delete(synchronize_session=False)
        self.db.commit()
        self.db.expire_all()

    def _add_log(self, method, path, request_body="", response_body="", status_code=200, agent_id="primary_agent",
                 request_headers='{"Authorization": "Bearer tok"}'):
        log = HttpLog(
            project=self.project,
            agent_id=agent_id,
            source="TEST",
            method=method,
            url=f"https://{self.host}{path}",
            host=self.host,
            path=path,
            status_code=status_code,
            duration_ms=10,
            request_headers=request_headers,
            request_body=request_body,
            response_headers="{}",
            response_body=response_body,
            timestamp=datetime.now(),
        )
        self.db.add(log)
        return log

    def _seed_logs(self):
        self._add_log(
            "POST", "/api/orders",
            request_body='{"amount": 50, "status": "new", "owner_id": 1}',
            response_body='{"id": 1, "status": "new"}', status_code=201,
        )
        self._add_log(
            "POST", "/api/orders/1/approve",
            request_body='{"status": "approved", "owner_id": 1}',
            response_body='{"id": 1, "status": "approved"}',
        )
        self._add_log(
            "POST", "/api/orders/1/pay",
            request_body='{"amount": 50, "status": "paid"}',
            response_body='{"id": 1, "status": "paid"}',
        )
        self.db.commit()

    def _sync(self):
        res = sync_workflows(self.project)
        self.assertEqual(res["status"], "success")
        self.assertGreaterEqual(res["workflow_count"], 1)
        wf = res["workflows"][0]
        return wf["workflow_id"], wf

    # ------------------------------------------------------------------ 1. pure evaluator
    def test_evaluate_workflow_mutation_all_mutations_and_invariants(self):
        base = _make_base()
        wf = {
            "workflow_id": "wf_test",
            "invariants": [
                {"id": "approval_requires_approver", "mutation_hint": "skip_verification"},
                {"id": "non_negative_amount", "mutation_hint": "tamper_amount"},
                {"id": "owner_isolation", "mutation_hint": "swap_identity"},
                {"id": "transition_order", "mutation_hint": "parallel_state_change"},
                {"id": "terminal_idempotency", "mutation_hint": "replay_final_step"},
            ],
        }

        # skip_verification: bypass / refuted / inconclusive
        skip_mut = {"steps": [
            {"name": "post_orders", "status_code": 200},
            {"name": "post_approve", "status": "SKIPPED_BY_MUTATION"},
            {"name": "post_pay", "status_code": 200},
        ]}
        res = evaluate_workflow_mutation("skip_verification", base, skip_mut, wf)
        self.assertEqual(res["verdict"], "BYPASS_CONFIRMED")
        self.assertTrue(res["bypass"])
        self.assertTrue(res["base_ok"])
        self.assertEqual(res["invariant"], "approval_requires_approver")
        self.assertIn("approval_requires_approver", res["invariants_checked"])
        refuted = evaluate_workflow_mutation("skip_verification", base, {"steps": [
            {"name": "post_orders", "status_code": 200},
            {"name": "post_approve", "status_code": 200},
            {"name": "post_pay", "status_code": 422},
        ]}, wf)
        self.assertEqual(refuted["verdict"], "REFUTED")
        self.assertFalse(refuted["bypass"])
        inconclusive = evaluate_workflow_mutation("skip_verification", base, {"steps": []}, wf)
        self.assertEqual(inconclusive["verdict"], "INCONCLUSIVE")
        self.assertEqual(evaluate_workflow_mutation("skip_verification", {"steps": []}, skip_mut, wf)["verdict"], "INCONCLUSIVE")

        # tamper_amount: bypass / refuted / inconclusive
        res = evaluate_workflow_mutation("tamper_amount", base, {"steps": [
            {"name": "post_orders", "status_code": 200},
            {"name": "post_approve", "status_code": 200},
            {"name": "post_pay", "status_code": 200},
        ]}, wf)
        self.assertEqual(res["verdict"], "BYPASS_CONFIRMED")
        self.assertEqual(res["invariant"], "non_negative_amount")
        refuted = evaluate_workflow_mutation("tamper_amount", base, {"steps": [
            {"name": "post_pay", "status_code": 400},
        ]}, wf)
        self.assertEqual(refuted["verdict"], "REFUTED")
        self.assertEqual(evaluate_workflow_mutation("tamper_amount", base, {"steps": []}, wf)["verdict"], "INCONCLUSIVE")

        # swap_identity: bypass / refuted / inconclusive
        res = evaluate_workflow_mutation("swap_identity", base, {"steps": [
            {"name": "post_orders", "status_code": 200},
            {"name": "post_approve", "status_code": 200},
            {"name": "post_pay", "status_code": 200},
        ]}, wf)
        self.assertEqual(res["verdict"], "BYPASS_CONFIRMED")
        self.assertEqual(res["invariant"], "owner_isolation")
        refuted = evaluate_workflow_mutation("swap_identity", base, {"steps": [
            {"name": "post_pay", "status_code": 403},
        ]}, wf)
        self.assertEqual(refuted["verdict"], "REFUTED")
        self.assertEqual(evaluate_workflow_mutation("swap_identity", base, {"steps": []}, wf)["verdict"], "INCONCLUSIVE")

        # replay_final_step: bypass / refuted (4xx and duplicate_detected) / inconclusive
        res = evaluate_workflow_mutation("replay_final_step", base, {
            "steps": base["steps"] + [{"name": "post_pay", "status_code": 200}],
            "replay_steps": [{"name": "post_pay", "status_code": 200}],
        }, wf)
        self.assertEqual(res["verdict"], "BYPASS_CONFIRMED")
        self.assertEqual(res["invariant"], "terminal_idempotency")
        refuted = evaluate_workflow_mutation("replay_final_step", base, {
            "replay_steps": [{"name": "post_pay", "status_code": 409}],
        }, wf)
        self.assertEqual(refuted["verdict"], "REFUTED")
        dup = evaluate_workflow_mutation("replay_final_step", base, {
            "steps": [{"name": "post_pay", "status_code": 200}],
            "duplicate_detected": True,
        }, wf)
        self.assertEqual(dup["verdict"], "REFUTED")
        self.assertEqual(dup["reason"], "DUPLICATE_REJECTED")
        self.assertEqual(evaluate_workflow_mutation("replay_final_step", base, {"steps": []}, wf)["verdict"], "INCONCLUSIVE")
        empty_replay = evaluate_workflow_mutation("replay_final_step", base, {
            "steps": base["steps"],
            "replay_steps": [],
        }, wf)
        self.assertEqual(empty_replay["verdict"], "INCONCLUSIVE")
        self.assertFalse(empty_replay["bypass"])
        self.assertEqual(empty_replay["reason"], "NO_REPLAY_STEPS")

        # parallel_state_change: bypass / refuted / inconclusive
        res = evaluate_workflow_mutation("parallel_state_change", base, {
            "parallel_results": [
                {"name": "post_pay", "status_code": 200},
                {"name": "post_pay", "status_code": 201},
            ],
        }, wf)
        self.assertEqual(res["verdict"], "BYPASS_CONFIRMED")
        self.assertEqual(res["invariant"], "transition_order")
        refuted = evaluate_workflow_mutation("parallel_state_change", base, {
            "parallel_results": [
                {"name": "post_pay", "status_code": 200},
                {"name": "post_pay", "status_code": 409},
            ],
        }, wf)
        self.assertEqual(refuted["verdict"], "REFUTED")
        inconclusive = evaluate_workflow_mutation("parallel_state_change", base, {
            "steps": [{"name": "post_pay", "status_code": 200}],
        }, wf)
        self.assertEqual(inconclusive["verdict"], "INCONCLUSIVE")
        empty_parallel = evaluate_workflow_mutation("parallel_state_change", base, {
            "steps": base["steps"],
            "parallel_results": [],
        }, wf)
        self.assertEqual(empty_parallel["verdict"], "INCONCLUSIVE")
        self.assertFalse(empty_parallel["bypass"])
        self.assertEqual(empty_parallel["reason"], "INSUFFICIENT_PARALLEL_STEPS")

        # Generic overrides + anomaly + prefixed/suffixed mutation names
        res = evaluate_workflow_mutation("prefixed_skip_verification_v2", base, {
            "bypass": True, "reason": "fixture said bypass",
        }, wf)
        self.assertEqual(res["verdict"], "BYPASS_CONFIRMED")
        self.assertTrue(res["bypass"])
        res = evaluate_workflow_mutation("replay_final_step_retry", base, {
            "bypass": False, "reason": "duplicate rejected",
        }, wf)
        self.assertEqual(res["verdict"], "REFUTED")
        res = evaluate_workflow_mutation("replay_final_step", base, {
            "bypass": False, "reason": "stable behavior",
        }, wf)
        self.assertEqual(res["verdict"], "INCONCLUSIVE")
        res = evaluate_workflow_mutation("tamper_amount", base, {
            "steps": [], "anomalies": [{"type": "BUSINESS_LOGIC_BYPASS_CONFIRMED"}],
        }, wf)
        self.assertEqual(res["verdict"], "BYPASS_CONFIRMED")

        # Fallback invariant mapping: mutation_hint match, then first id, then empty
        wf_hint = {"invariants": [{"id": "custom_inv", "mutation_hint": "tamper_amount"}]}
        self.assertEqual(evaluate_workflow_mutation("tamper_amount", base, {"steps": []}, wf_hint)["invariant"], "custom_inv")
        wf_no_hint = {"invariants": [{"id": "first_inv"}]}
        self.assertEqual(evaluate_workflow_mutation("tamper_amount", base, {"steps": []}, wf_no_hint)["invariant"], "first_inv")
        self.assertEqual(evaluate_workflow_mutation("tamper_amount", base, {"steps": []}, {})["invariant"], "")

    # ------------------------------------------------------------------ 2. fixture bypass + refuted + graph
    def test_fixture_skip_bypass_records_evidence_finding_observation_graph(self):
        wf_id, _ = self._sync()
        fixture = {
            "base": {"steps": [
                {"name": "a", "status_code": 200},
                {"name": "verify", "status_code": 200},
                {"name": "pay", "status_code": 200},
            ]},
            "mutated": {"steps": [
                {"name": "a", "status_code": 200},
                {"name": "verify", "status": "SKIPPED_BY_MUTATION"},
                {"name": "pay", "status_code": 200},
            ]},
        }
        res = asyncio.run(run_workflow_audit(
            self.project, wf_id, "skip_verification", fixture=fixture,
        ))
        self.assertEqual(res["status"], "DONE")
        self.assertEqual(res["verdict"], "BYPASS_CONFIRMED")
        self.assertTrue(res["bypass"])
        self.assertTrue(res["observation_recorded"])
        self.assertTrue(res["evidence_id"])
        ev_check = verify_evidence(res["evidence_id"])
        self.assertTrue(ev_check["valid"])
        self.assertIsNotNone(res["finding_id"])

        self.db.expire_all()
        finding = self.db.query(Finding).filter(Finding.id == res["finding_id"]).first()
        self.assertIsNotNone(finding)
        self.assertEqual(finding.category, "BUSINESS_LOGIC")
        self.assertEqual(finding.verification_status, "VERIFIED_BY_ORACLE")
        self.assertEqual(finding.oracle_verdict, "VERIFIED")
        self.assertIn("WEB_BUSINESS_LOGIC", finding.oracle_name)

        wf = get_workflow(self.project, wf_id)
        cand = next(c for c in wf["candidates"] if c["mutation"] == "skip_verification")
        self.assertEqual(cand["status"], "CONFIRMED")
        self.assertEqual(cand["finding_id"], res["finding_id"])
        self.assertEqual(len(wf["observations"]), 1)
        self.assertEqual(wf["observations"][0]["verdict"], "BYPASS_CONFIRMED")

        from backend.graph_builder import build_graph
        g = build_graph(self.project)
        cand_key = f"candidate:{wf_id}:skip_verification"
        finding_key = f"finding:{res['finding_id']}"
        cby = [
            e for e in g["edges"]
            if e["relation"] == "CONFIRMED_BY" and e["source"] == cand_key and e["target"] == finding_key
        ]
        self.assertEqual(len(cby), 1)
        observed = [e for e in g["edges"] if e["relation"] == "OBSERVED_TRANSITION"]
        self.assertGreaterEqual(len(observed), 1)
        self.assertTrue(all(e["source_tool"] == "workflow_executor" for e in observed))

    def test_fixture_refuted_yields_refuted_candidate_no_finding(self):
        wf_id, _ = self._sync()
        fixture = {
            "base": {"steps": [
                {"name": "post_orders", "status_code": 200},
                {"name": "post_approve", "status_code": 200},
                {"name": "post_pay", "status_code": 200},
            ]},
            "mutated": {"steps": [
                {"name": "post_orders", "status_code": 200},
                {"name": "post_approve", "status_code": 200},
                {"name": "post_pay", "status_code": 422},
            ]},
        }
        res = asyncio.run(run_workflow_audit(
            self.project, wf_id, "skip_verification", fixture=fixture,
        ))
        self.assertEqual(res["status"], "DONE")
        self.assertEqual(res["verdict"], "REFUTED")
        self.assertFalse(res["bypass"])
        self.assertIsNone(res["finding_id"])
        self.assertTrue(res["observation_recorded"])
        self.assertEqual(
            self.db.query(Finding).filter(Finding.project == self.project).count(),
            0,
        )
        wf = get_workflow(self.project, wf_id)
        cand = next(c for c in wf["candidates"] if c["mutation"] == "skip_verification")
        self.assertEqual(cand["status"], "REFUTED")

    # ------------------------------------------------------------------ 3. direct shortcut fixture
    def test_fixture_direct_shortcut_refuted(self):
        wf_id, _ = self._sync()
        res = asyncio.run(run_workflow_audit(
            self.project, wf_id, "replay_final_step",
            fixture={"bypass": False, "verdict": "REFUTED", "reason": "duplicate rejected"},
        ))
        self.assertEqual(res["status"], "DONE")
        self.assertEqual(res["verdict"], "REFUTED")
        self.assertFalse(res["bypass"])
        self.assertIsNone(res["finding_id"])
        wf = get_workflow(self.project, wf_id)
        cand = next(c for c in wf["candidates"] if c["mutation"] == "replay_final_step")
        self.assertEqual(cand["status"], "REFUTED")

    # ------------------------------------------------------------------ 4. out-of-scope guard
    def test_out_of_scope_skips_without_observation_or_evidence(self):
        wf_id, _ = self._sync()
        upsert_scope(self.project, allowed_cidrs=["10.0.0.0/24"])
        res = asyncio.run(run_workflow_audit(
            self.project, wf_id, "skip_verification",
            fixture={"statuses": [200, 200, 200], "skipped_steps": ["post_approve"]},
        ))
        self.assertEqual(res["status"], "DONE")
        self.assertEqual(res["verdict"], "SKIPPED_OUT_OF_SCOPE")
        self.assertFalse(res["bypass"])
        self.assertFalse(res["observation_recorded"])
        self.assertEqual(res["evidence_id"], "")
        self.assertIsNone(res["finding_id"])
        self.assertIn("OUT_OF_SCOPE", res["reason"])
        wf = get_workflow(self.project, wf_id)
        self.assertEqual(wf["observations"], [])
        cand = next(c for c in wf["candidates"] if c["mutation"] == "skip_verification")
        self.assertEqual(cand["status"], "PENDING")
        self.assertEqual(
            self.db.query(EvidenceRecord).filter(EvidenceRecord.project == self.project).count(),
            0,
        )

    # ------------------------------------------------------------------ 5. HITL pending path (live)
    def test_live_hitl_pending_records_pending_approval_without_execution(self):
        wf_id, _ = self._sync()
        with patch(
            "backend.workflow_executor._execute_live_mutation",
            new=AsyncMock(side_effect=AssertionError("live mutation must not execute while HITL pending")),
        ):
            res = asyncio.run(run_workflow_audit(self.project, wf_id, "skip_verification"))
        self.assertEqual(res["status"], "DONE")
        self.assertEqual(res["verdict"], "PENDING_APPROVAL")
        self.assertFalse(res["bypass"])
        self.assertIsNone(res["finding_id"])
        self.assertTrue(res["observation_recorded"])
        self.assertTrue(res.get("hitl_request_id"))
        self.assertEqual(res["evidence_id"], "")
        wf = get_workflow(self.project, wf_id)
        cand = next(c for c in wf["candidates"] if c["mutation"] == "skip_verification")
        self.assertEqual(cand["status"], "PENDING_APPROVAL")
        self.assertEqual(len(wf["observations"]), 1)
        self.assertEqual(wf["observations"][0]["verdict"], "PENDING_APPROVAL")
        self.db.expire_all()
        approval = (
            self.db.query(HitlApproval)
            .filter(HitlApproval.project == self.project, HitlApproval.action_type == "workflow_audit")
            .first()
        )
        self.assertIsNotNone(approval)
        self.assertEqual(approval.status, "PENDING")

    def test_workflow_not_found_returns_error(self):
        res = asyncio.run(run_workflow_audit(self.project, "wf_missing", "skip_verification", fixture={}))
        self.assertEqual(res["status"], "ERROR")
        self.assertEqual(res["error"], "WORKFLOW_NOT_FOUND")

    # ------------------------------------------------------------------ 6. planner helper
    def test_plan_bizlogic_task_specs_excludes_resolved_and_orders_specs(self):
        wf_id, _ = self._sync()
        res_skip = asyncio.run(run_workflow_audit(
            self.project, wf_id, "skip_verification",
            fixture={"statuses": [200, 200, 200], "skipped_steps": ["post_approve"]},
        ))
        self.assertEqual(res_skip["verdict"], "BYPASS_CONFIRMED")
        res_tamper = asyncio.run(run_workflow_audit(
            self.project, wf_id, "tamper_amount",
            fixture={"statuses": [200, 200, 400]},
        ))
        self.assertEqual(res_tamper["verdict"], "REFUTED")

        wf = get_workflow(self.project, wf_id)
        cand_by_mut = {c["mutation"]: c for c in wf["candidates"]}
        specs = plan_bizlogic_task_specs(self.project, max_candidates=8)
        self.assertEqual(len(specs), 3)
        mutations = {s["inputs"]["mutation"] for s in specs}
        self.assertEqual(mutations, {"replay_final_step", "swap_identity", "parallel_state_change"})
        for spec in specs:
            mut = spec["inputs"]["mutation"]
            cand = cand_by_mut[mut]
            self.assertEqual(spec["role"], f"bizlogic:{mut}")
            self.assertEqual(spec["dedupe_key"], f"bizlogic:{wf_id}:{mut}")
            expected_priority = int(min(
                95,
                55 + int(cand["priority"] or 0) // 4 + (10 if int(wf["score"] or 0) >= 65 else 0),
            ))
            self.assertEqual(spec["priority"], expected_priority)
            inputs = spec["inputs"]
            for key in (
                "kind", "workflow_id", "mutation", "candidate_id", "host", "root_path",
                "reason", "invariant", "severity", "target_url", "feature_key",
            ):
                self.assertIn(key, inputs)
            self.assertEqual(inputs["kind"], "bizlogic")
            self.assertEqual(inputs["workflow_id"], wf_id)
            self.assertEqual(inputs["candidate_id"], cand["candidate_id"])
            self.assertEqual(inputs["host"], wf["host"])
            self.assertEqual(inputs["target_url"], cand["target_url"])
            self.assertEqual(inputs["severity"], cand["severity"])

        limited = plan_bizlogic_task_specs(self.project, max_candidates=2)
        self.assertEqual(len(limited), 2)
        priorities = [s["inputs"]["mutation"] for s in specs if s["inputs"]["mutation"] in {
            x["inputs"]["mutation"] for x in limited
        }]
        self.assertEqual(len(priorities), 2)

    # ------------------------------------------------------------------ 7. plan_tasks integration
    def test_plan_tasks_includes_bizlogic_and_reserves_terminal_tasks(self):
        from backend.agent_runtime import create_task, list_tasks, plan_tasks

        cid_full = f"wfexec_plan_{uuid.uuid4().hex[:8]}"
        plan_full = plan_tasks(
            campaign_id=cid_full, project=self.project, goal="full_coverage",
            max_tasks=30, db=self.db,
        )
        self.assertGreater(plan_full["total_tasks"], 0)
        tasks_full = list_tasks(cid_full, limit=200)
        roles_full = {t["role"] for t in tasks_full}
        self.assertIn("chain", roles_full)
        self.assertIn("report", roles_full)
        for mut in ("skip_verification", "tamper_amount", "replay_final_step", "swap_identity", "parallel_state_change"):
            self.assertIn(f"bizlogic:{mut}", roles_full)

        cid_small = f"wfexec_plan_small_{uuid.uuid4().hex[:8]}"
        plan_small = plan_tasks(
            campaign_id=cid_small, project=self.project, goal="full_coverage",
            max_tasks=5, db=self.db,
        )
        tasks_small = list_tasks(cid_small, limit=200)
        roles_small = {t["role"] for t in tasks_small}
        self.assertIn("chain", roles_small)
        self.assertIn("report", roles_small)
        self.assertLessEqual(plan_small["total_tasks"], 5)

        # clean orphan campaign tasks created above
        self.db.query(AgentTask).filter(AgentTask.campaign_id.in_([cid_full, cid_small])).delete(
            synchronize_session=False
        )
        self.db.commit()

    # ------------------------------------------------------------------ 8. worker integration
    def test_worker_pool_completes_bizlogic_task_with_fixture(self):
        from backend.agent_runtime import create_task
        from backend.engagement_orchestrator import _run_worker_pool

        wf_id, _ = self._sync()
        cid = f"wfexec_worker_{uuid.uuid4().hex[:8]}"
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
        task = create_task(
            cid, self.project,
            role="bizlogic:skip_verification",
            objective="Test skip_verification",
            inputs={"kind": "bizlogic", "workflow_id": wf_id, "mutation": "skip_verification", "fixture": fixture},
            dedupe_key=f"bizlogic:{wf_id}:skip_verification",
            priority=60,
        )
        self.assertIsNotNone(task)
        pool_res = asyncio.run(_run_worker_pool(cid, self.project, concurrency=1, budget_tasks=5))
        self.assertEqual(pool_res["processed"], 1)
        self.assertEqual(pool_res["failed"], 0)
        self.db.expire_all()
        row = self.db.query(AgentTask).filter(AgentTask.task_id == task["task_id"]).first()
        self.assertIsNotNone(row)
        self.assertEqual(row.status, "DONE")
        result = json.loads(row.result_json)
        self.assertEqual(result.get("verdict"), "BYPASS_CONFIRMED")
        self.assertTrue(result.get("bypass"))
        self.assertTrue(result.get("finding_id"))
        wf = get_workflow(self.project, wf_id)
        cand = next(c for c in wf["candidates"] if c["mutation"] == "skip_verification")
        self.assertEqual(cand["status"], "CONFIRMED")
        self.assertGreaterEqual(len(wf["observations"]), 1)

    # ------------------------------------------------------------------ 8b. live-path offline coverage
    def _make_runner_recorder(self, captured=None, error_rows=False):
        async def fake_run(steps, mutations=None, project="default", **kwargs):
            mutations = mutations or {}
            if captured is not None:
                captured.append({
                    "steps": copy.deepcopy([dict(s) for s in steps]),
                    "mutations": copy.deepcopy(mutations),
                    "project": project,
                })
            skip = set(mutations.get("skip_steps") or [])
            results = []
            anomalies = []
            for s in steps:
                name = s.get("name")
                if name in skip:
                    results.append({"step": name, "status": "SKIPPED_BY_MUTATION", "details": "skipped"})
                elif error_rows:
                    results.append({"step": name, "status_code": None, "error": "timeout"})
                else:
                    results.append({"step": name, "status_code": 200, "url": s.get("url")})
            if skip:
                anomalies.append({
                    "type": "BUSINESS_LOGIC_BYPASS_CONFIRMED",
                    "severity": "CRITICAL",
                    "skipped_steps": list(skip),
                })
            return {
                "status": "COMPLETED",
                "results": results,
                "anomalies": anomalies,
                "context_state": {"order_id": 1},
            }

        return fake_run

    def test_evaluator_anomaly_bypass_gated_by_base_ok(self):
        mutated = {
            "steps": [
                {"name": "a", "status_code": 200},
                {"name": "verify", "status": "SKIPPED_BY_MUTATION"},
                {"name": "pay", "status_code": 200},
            ],
            "anomalies": [{"type": "BUSINESS_LOGIC_BYPASS_CONFIRMED"}],
        }
        for base in (
            {"steps": [
                {"name": "a", "status_code": 500},
                {"name": "verify", "status_code": 200},
                {"name": "pay", "status_code": 200},
            ]},
            {"steps": [
                {"name": "a", "status_code": 200},
                {"name": "verify", "status_code": 403},
                {"name": "pay", "status_code": 200},
            ]},
        ):
            res = evaluate_workflow_mutation("skip_verification", base, mutated)
            self.assertNotEqual(res["verdict"], "BYPASS_CONFIRMED")
            self.assertFalse(res["bypass"])
            self.assertIn(res["verdict"], ("INCONCLUSIVE", "REFUTED"))
        healthy = evaluate_workflow_mutation("skip_verification", _make_base(), mutated)
        self.assertEqual(healthy["verdict"], "BYPASS_CONFIRMED")

    def test_evidence_store_failure_fails_closed_without_finding_or_confirmation(self):
        wf_id, _ = self._sync()
        fixture = {
            "base": {"steps": [
                {"name": "a", "status_code": 200},
                {"name": "verify", "status_code": 200},
                {"name": "pay", "status_code": 200},
            ]},
            "mutated": {"steps": [
                {"name": "a", "status_code": 200},
                {"name": "verify", "status": "SKIPPED_BY_MUTATION"},
                {"name": "pay", "status_code": 200},
            ]},
        }
        self.db.expire_all()
        findings_before = self.db.query(Finding).count()
        for label, patcher in (
            ("exception", patch("backend.workflow_executor.store_blob", side_effect=RuntimeError("disk full"))),
            ("missing_id", patch("backend.workflow_executor.store_blob", return_value={})),
        ):
            with self.subTest(label=label):
                with patcher:
                    res = asyncio.run(run_workflow_audit(
                        self.project, wf_id, "skip_verification", fixture=fixture,
                    ))
                self.assertEqual(res["status"], "ERROR")
                self.assertEqual(res.get("error"), "EVIDENCE_STORE_FAILED")
                self.assertEqual(res["verdict"], "INCONCLUSIVE")
                self.assertFalse(res["bypass"])
                self.assertIsNone(res["finding_id"])
                self.assertFalse(res["observation_recorded"])
                self.assertEqual(res["evidence_id"], "")
                wf = get_workflow(self.project, wf_id)
                self.assertEqual(wf["observations"], [])
                cand = next(c for c in wf["candidates"] if c["mutation"] == "skip_verification")
                self.assertEqual(cand["status"], "PENDING")
        self.db.expire_all()
        self.assertEqual(self.db.query(Finding).count(), findings_before)
        self.assertEqual(
            self.db.query(EvidenceRecord).filter(EvidenceRecord.project == self.project).count(),
            0,
        )

    def test_live_tamper_without_tamperable_field_is_inconclusive(self):
        for log in self.db.query(HttpLog).filter(HttpLog.project == self.project).all():
            log.request_body = '{"status": "ok"}'
            log.url = f"https://{self.host}{log.path}"
            log.request_headers = '{"Accept": "application/json"}'
        self.db.commit()
        wf_id, _ = self._sync()
        fake = AsyncMock(side_effect=AssertionError("unchanged tamper request must not execute"))
        old_env = os.environ.get("PROXSYNTH_AUTO_APPROVE_HIGH_RISK")
        os.environ["PROXSYNTH_AUTO_APPROVE_HIGH_RISK"] = "1"
        try:
            with patch("backend.workflow_engine.run_workflow_sequence", new=fake):
                res = asyncio.run(run_workflow_audit(self.project, wf_id, "tamper_amount"))
        finally:
            if old_env is None:
                os.environ.pop("PROXSYNTH_AUTO_APPROVE_HIGH_RISK", None)
            else:
                os.environ["PROXSYNTH_AUTO_APPROVE_HIGH_RISK"] = old_env
        fake.assert_not_called()
        self.assertEqual(res["status"], "DONE")
        self.assertEqual(res["verdict"], "INCONCLUSIVE")
        self.assertFalse(res["bypass"])
        self.assertEqual(res["reason"], "NO_TAMPERABLE_FIELD")
        self.assertIsNone(res["finding_id"])
        self.assertTrue(res["observation_recorded"])
        wf = get_workflow(self.project, wf_id)
        cand = next(c for c in wf["candidates"] if c["mutation"] == "tamper_amount")
        self.assertEqual(cand["status"], "NEEDS_REVIEW")

    def test_live_approved_all_mutations_offline(self):
        wf_id, _ = self._sync()
        captured = []
        fake = self._make_runner_recorder(captured=captured)
        old_env = os.environ.get("PROXSYNTH_AUTO_APPROVE_HIGH_RISK")
        os.environ["PROXSYNTH_AUTO_APPROVE_HIGH_RISK"] = "1"
        finding_ids = []
        try:
            with patch("backend.workflow_engine.run_workflow_sequence", side_effect=fake):
                for mutation in (
                    "skip_verification", "tamper_amount", "swap_identity",
                    "replay_final_step", "parallel_state_change",
                ):
                    res = asyncio.run(run_workflow_audit(self.project, wf_id, mutation))
                    self.assertEqual(res["status"], "DONE", mutation)
                    self.assertEqual(res["verdict"], "BYPASS_CONFIRMED", mutation)
                    self.assertTrue(res["bypass"], mutation)
                    self.assertTrue(res["evidence_id"], mutation)
                    self.assertIsNotNone(res["finding_id"], mutation)
                    self.assertTrue(res["observation_recorded"], mutation)
                    self.assertTrue(verify_evidence(res["evidence_id"])["valid"], mutation)
                    finding_ids.append(res["finding_id"])
        finally:
            if old_env is None:
                os.environ.pop("PROXSYNTH_AUTO_APPROVE_HIGH_RISK", None)
            else:
                os.environ["PROXSYNTH_AUTO_APPROVE_HIGH_RISK"] = old_env
        self.assertEqual(len(set(finding_ids)), 5)
        self.assertGreaterEqual(len(captured), 10)
        # Tamper steps were actually mutated before execution
        tamper_calls = [
            c for c in captured
            if any("-1" in str(s.get("body") or "") for s in c["steps"])
        ]
        self.assertTrue(tamper_calls)
        wf = get_workflow(self.project, wf_id)
        self.assertEqual(len(wf["observations"]), 5)
        self.assertEqual(sum(1 for c in wf["candidates"] if c["status"] == "CONFIRMED"), 5)
        self.db.expire_all()
        findings = self.db.query(Finding).filter(Finding.id.in_(finding_ids)).all()
        self.assertEqual(len(findings), 5)
        for finding in findings:
            self.assertEqual(finding.category, "BUSINESS_LOGIC")
            self.assertEqual(finding.verification_status, "VERIFIED_BY_ORACLE")
            self.assertTrue(finding.evidence_id)

    def test_fixture_empty_replay_and_parallel_lists_are_inconclusive(self):
        wf_id, _ = self._sync()
        for mutation, fixture in (
            ("replay_final_step", {"replay_steps": []}),
            ("parallel_state_change", {"parallel_results": []}),
        ):
            with self.subTest(mutation=mutation):
                self.db.expire_all()
                findings_before = self.db.query(Finding).count()
                res = asyncio.run(run_workflow_audit(
                    self.project, wf_id, mutation, fixture=fixture,
                ))
                self.assertEqual(res["status"], "DONE")
                self.assertEqual(res["verdict"], "INCONCLUSIVE")
                self.assertFalse(res["bypass"])
                self.assertIsNone(res["finding_id"])
                self.db.expire_all()
                self.assertEqual(self.db.query(Finding).count(), findings_before)
                wf = get_workflow(self.project, wf_id)
                cand = next(c for c in wf["candidates"] if c["mutation"] == mutation)
                self.assertNotEqual(cand["status"], "CONFIRMED")

    def test_live_empty_replay_and_parallel_results_are_inconclusive(self):
        wf_id, _ = self._sync()
        old_env = os.environ.get("PROXSYNTH_AUTO_APPROVE_HIGH_RISK")
        os.environ["PROXSYNTH_AUTO_APPROVE_HIGH_RISK"] = "1"

        def _baseline_result(steps):
            return {
                "status": "COMPLETED",
                "results": [
                    {"step": s.get("name"), "status_code": 200, "url": s.get("url")}
                    for s in steps
                ],
                "anomalies": [],
                "context_state": {"order_id": 1},
            }

        try:
            # Live replay: baseline succeeds, replay runner returns no rows.
            replay_calls = {"n": 0}

            async def replay_fake(steps, mutations=None, project="default", **kwargs):
                replay_calls["n"] += 1
                if replay_calls["n"] == 1:
                    return _baseline_result(steps)
                return {"status": "COMPLETED", "results": [], "anomalies": [], "context_state": {}}

            with patch("backend.workflow_engine.run_workflow_sequence", side_effect=replay_fake):
                res_replay = asyncio.run(run_workflow_audit(
                    self.project, wf_id, "replay_final_step",
                ))
            self.assertEqual(res_replay["verdict"], "INCONCLUSIVE")
            self.assertEqual(res_replay["reason"], "NO_REPLAY_STEPS")
            self.assertFalse(res_replay["bypass"])
            self.assertIsNone(res_replay["finding_id"])

            # Live parallel: baseline succeeds, both parallel runners raise.
            for label, fail_mode in (("raise", "raise"), ("empty", "empty")):
                with self.subTest(parallel_failure=label):
                    par_calls = {"n": 0}

                    async def parallel_fake(steps, mutations=None, project="default", **kwargs):
                        par_calls["n"] += 1
                        if par_calls["n"] == 1:
                            return _baseline_result(steps)
                        if fail_mode == "raise":
                            raise RuntimeError("parallel runner exploded")
                        return {"status": "COMPLETED", "results": [], "anomalies": [], "context_state": {}}

                    with patch("backend.workflow_engine.run_workflow_sequence", side_effect=parallel_fake):
                        res_par = asyncio.run(run_workflow_audit(
                            self.project, wf_id, "parallel_state_change",
                        ))
                    self.assertEqual(res_par["verdict"], "INCONCLUSIVE")
                    self.assertEqual(res_par["reason"], "INSUFFICIENT_PARALLEL_STEPS")
                    self.assertFalse(res_par["bypass"])
                    self.assertIsNone(res_par["finding_id"])
        finally:
            if old_env is None:
                os.environ.pop("PROXSYNTH_AUTO_APPROVE_HIGH_RISK", None)
            else:
                os.environ["PROXSYNTH_AUTO_APPROVE_HIGH_RISK"] = old_env
        wf = get_workflow(self.project, wf_id)
        for mutation in ("replay_final_step", "parallel_state_change"):
            cand = next(c for c in wf["candidates"] if c["mutation"] == mutation)
            self.assertNotEqual(cand["status"], "CONFIRMED")

    def test_live_runner_failure_is_normalized_and_never_bypass(self):
        wf_id, _ = self._sync()
        old_env = os.environ.get("PROXSYNTH_AUTO_APPROVE_HIGH_RISK")
        os.environ["PROXSYNTH_AUTO_APPROVE_HIGH_RISK"] = "1"
        try:
            with patch(
                "backend.workflow_engine.run_workflow_sequence",
                new=AsyncMock(side_effect=RuntimeError("runner exploded")),
            ):
                res = asyncio.run(run_workflow_audit(self.project, wf_id, "skip_verification"))
            self.assertEqual(res["status"], "DONE")
            self.assertEqual(res["verdict"], "INCONCLUSIVE")
            self.assertFalse(res["bypass"])
            self.assertIsNone(res["finding_id"])
            self.assertEqual(res["reason"], "BASE_SEQUENCE_FAILED")

            bad_rows = self._make_runner_recorder(error_rows=True)
            with patch("backend.workflow_engine.run_workflow_sequence", side_effect=bad_rows):
                res2 = asyncio.run(run_workflow_audit(self.project, wf_id, "skip_verification"))
            self.assertEqual(res2["status"], "DONE")
            self.assertEqual(res2["verdict"], "INCONCLUSIVE")
            self.assertFalse(res2["bypass"])
            self.assertIsNone(res2["finding_id"])
            self.assertEqual(res2["reason"], "BASE_SEQUENCE_FAILED")
        finally:
            if old_env is None:
                os.environ.pop("PROXSYNTH_AUTO_APPROVE_HIGH_RISK", None)
            else:
                os.environ["PROXSYNTH_AUTO_APPROVE_HIGH_RISK"] = old_env
        wf = get_workflow(self.project, wf_id)
        cand = next(c for c in wf["candidates"] if c["mutation"] == "skip_verification")
        self.assertNotEqual(cand["status"], "CONFIRMED")
        self.assertEqual(len(wf["observations"]), 2)
        ev_ids = [o.get("evidence_id") for o in wf["observations"] if o.get("evidence_id")]
        self.assertEqual(len(ev_ids), 2)
        self.db.expire_all()
        self.assertEqual(self.db.query(Finding).filter(Finding.evidence_id.in_(ev_ids)).count(), 0)

    def test_live_scope_denial_blocks_before_hitl_or_runner(self):
        wf_id, _ = self._sync()
        upsert_scope(self.project, allowed_cidrs=["10.0.0.0/24"])
        old_env = os.environ.get("PROXSYNTH_AUTO_APPROVE_HIGH_RISK")
        os.environ["PROXSYNTH_AUTO_APPROVE_HIGH_RISK"] = "1"
        try:
            with patch(
                "backend.workflow_engine.run_workflow_sequence",
                new=AsyncMock(side_effect=AssertionError("out-of-scope live run must not execute")),
            ):
                res = asyncio.run(run_workflow_audit(self.project, wf_id, "skip_verification"))
        finally:
            if old_env is None:
                os.environ.pop("PROXSYNTH_AUTO_APPROVE_HIGH_RISK", None)
            else:
                os.environ["PROXSYNTH_AUTO_APPROVE_HIGH_RISK"] = old_env
        self.assertEqual(res["status"], "DONE")
        self.assertEqual(res["verdict"], "SKIPPED_OUT_OF_SCOPE")
        self.assertFalse(res["bypass"])
        self.assertFalse(res["observation_recorded"])
        self.assertEqual(res["evidence_id"], "")
        self.assertIsNone(res["finding_id"])
        wf = get_workflow(self.project, wf_id)
        self.assertEqual(wf["observations"], [])
        self.db.expire_all()
        self.assertEqual(
            self.db.query(HitlApproval).filter(HitlApproval.project == self.project).count(), 0
        )
        self.assertEqual(
            self.db.query(EvidenceRecord).filter(EvidenceRecord.project == self.project).count(), 0
        )

    def test_live_credential_redaction_in_evidence_and_observations(self):
        secrets = [
            "LIVE_SECRET_TOKEN_ABC", "LIVE_SECRET_COOKIE_XYZ",
            "ALT_SECRET_COOKIE_999", "ALT_SECRET_BEARER_888",
        ]
        headers_json = json.dumps({
            "Authorization": "Bearer LIVE_SECRET_TOKEN_ABC",
            "Cookie": "session=LIVE_SECRET_COOKIE_XYZ",
        })
        for log in self.db.query(HttpLog).filter(HttpLog.project == self.project).all():
            log.request_headers = headers_json
        session = ActiveSession(
            project=self.project, domain=self.host, identity_role="victim", is_active=True,
        )
        session.set_encrypted_state({
            "cookies": [{"name": "session", "value": "ALT_SECRET_COOKIE_999"}],
            "bearer_token": "ALT_SECRET_BEARER_888",
        })
        self.db.add(session)
        self.db.commit()
        wf_id, _ = self._sync()
        captured = []
        fake = self._make_runner_recorder(captured=captured)
        old_env = os.environ.get("PROXSYNTH_AUTO_APPROVE_HIGH_RISK")
        os.environ["PROXSYNTH_AUTO_APPROVE_HIGH_RISK"] = "1"
        try:
            with patch("backend.workflow_engine.run_workflow_sequence", side_effect=fake):
                res = asyncio.run(run_workflow_audit(self.project, wf_id, "swap_identity"))
        finally:
            if old_env is None:
                os.environ.pop("PROXSYNTH_AUTO_APPROVE_HIGH_RISK", None)
            else:
                os.environ["PROXSYNTH_AUTO_APPROVE_HIGH_RISK"] = old_env
        self.assertEqual(res["status"], "DONE")
        self.assertEqual(res["verdict"], "BYPASS_CONFIRMED")
        self.assertTrue(res["bypass"])
        self.assertIsNotNone(res["finding_id"])
        swapped_calls = [
            c for c in captured
            if any(
                "ALT_SECRET" in str(v)
                for s in c["steps"]
                for v in (s.get("headers") or {}).values()
            )
        ]
        self.assertTrue(swapped_calls)
        from pathlib import Path
        self.db.expire_all()
        ev = self.db.query(EvidenceRecord).filter(
            EvidenceRecord.evidence_id == res["evidence_id"]
        ).first()
        self.assertIsNotNone(ev)
        blob_text = Path(ev.path).read_text(encoding="utf-8", errors="ignore")
        wf = get_workflow(self.project, wf_id)
        finding = self.db.query(Finding).filter(Finding.id == res["finding_id"]).first()
        haystacks = [
            blob_text,
            ev.summary_json or "",
            ev.raw_excerpt or "",
            json.dumps(wf.get("observations") or []),
            json.dumps(wf.get("candidates") or []),
            json.dumps(res),
            finding.evidence or "",
            finding.description or "",
        ]
        for secret in secrets:
            for hay in haystacks:
                self.assertNotIn(secret, hay)
        self.assertEqual(wf["observations"][0]["verdict"], "BYPASS_CONFIRMED")

    # ------------------------------------------------------------------ 8c. Task 5 deferred fixes
    def test_fixture_explicit_verdict_without_bypass_uses_full_vocabulary(self):
        wf_id, _ = self._sync()
        cases = (
            ({"verdict": "CLEAN"}, "REFUTED", "REFUTED"),
            ({"verdict": "SAFE"}, "REFUTED", "REFUTED"),
            ({"verdict": "CLEAN", "reason": "clean report"}, "REFUTED", "REFUTED"),
            ({"verdict": "FALSE_POSITIVE"}, "REFUTED", "REFUTED"),
            ({"verdict": "NEGATIVE"}, "REFUTED", "REFUTED"),
            ({"verdict": "NOT_VULNERABLE"}, "REFUTED", "REFUTED"),
            ({"verdict": "REFUTED"}, "REFUTED", "REFUTED"),
            ({"verdict": "clean"}, "REFUTED", "REFUTED"),
            ({"verdict": "Clean"}, "REFUTED", "REFUTED"),
            ({"verdict": "refuted"}, "REFUTED", "REFUTED"),
            ({"verdict": "Refuted"}, "REFUTED", "REFUTED"),
            ({"verdict": "safe"}, "REFUTED", "REFUTED"),
            ({"verdict": "Safe"}, "REFUTED", "REFUTED"),
            ({"verdict": "false_positive"}, "REFUTED", "REFUTED"),
            ({"verdict": "INCONCLUSIVE"}, "INCONCLUSIVE", "NEEDS_REVIEW"),
            ({"verdict": "NEEDS_REVIEW"}, "INCONCLUSIVE", "NEEDS_REVIEW"),
            ({"verdict": "SKIPPED_OUT_OF_SCOPE"}, "INCONCLUSIVE", "NEEDS_REVIEW"),
            ({"verdict": "ERROR"}, "INCONCLUSIVE", "NEEDS_REVIEW"),
            ({"verdict": "inconclusive"}, "INCONCLUSIVE", "NEEDS_REVIEW"),
            ({"verdict": "Inconclusive"}, "INCONCLUSIVE", "NEEDS_REVIEW"),
            ({"bypass": False, "verdict": "SAFE"}, "REFUTED", "REFUTED"),
            ({"bypass": False, "verdict": "safe"}, "REFUTED", "REFUTED"),
            ({"bypass": False, "verdict": "clean"}, "REFUTED", "REFUTED"),
            ({"bypass": False, "verdict": "INCONCLUSIVE"}, "INCONCLUSIVE", "NEEDS_REVIEW"),
            ({"bypass": False, "verdict": "inconclusive"}, "INCONCLUSIVE", "NEEDS_REVIEW"),
            # Explicit verdict wins over reason-text heuristics.
            ({"verdict": "INCONCLUSIVE", "reason": "rejected something"}, "INCONCLUSIVE", "NEEDS_REVIEW"),
            ({"verdict": "CLEAN", "reason": "looks rejected but clean"}, "REFUTED", "REFUTED"),
        )
        for fixture, expected_verdict, expected_status in cases:
            res = asyncio.run(run_workflow_audit(
                self.project, wf_id, "tamper_amount", fixture=fixture,
            ))
            self.assertEqual(res["status"], "DONE", fixture)
            self.assertEqual(res["verdict"], expected_verdict, fixture)
            self.assertFalse(res["bypass"], fixture)
            self.assertIsNone(res["finding_id"], fixture)
            wf = get_workflow(self.project, wf_id)
            cand = next(c for c in wf["candidates"] if c["mutation"] == "tamper_amount")
            self.assertEqual(cand["status"], expected_status, fixture)

    def test_evaluator_explicit_verdict_case_insensitive_and_bypass_false(self):
        base = _make_base()
        for verdict_str, expected in (
            ("clean", "REFUTED"), ("Clean", "REFUTED"),
            ("refuted", "REFUTED"), ("Refuted", "REFUTED"),
            ("safe", "REFUTED"), ("false_positive", "REFUTED"),
            ("inconclusive", "INCONCLUSIVE"), ("Inconclusive", "INCONCLUSIVE"),
        ):
            ev = evaluate_workflow_mutation("tamper_amount", base, {"verdict": verdict_str})
            self.assertEqual(ev["verdict"], expected, verdict_str)
            self.assertFalse(ev["bypass"], verdict_str)
        for verdict_str, expected in (
            ("SAFE", "REFUTED"), ("safe", "REFUTED"), ("clean", "REFUTED"),
            ("INCONCLUSIVE", "INCONCLUSIVE"), ("inconclusive", "INCONCLUSIVE"),
        ):
            ev = evaluate_workflow_mutation(
                "tamper_amount", base, {"bypass": False, "verdict": verdict_str}
            )
            self.assertEqual(ev["verdict"], expected, verdict_str)
            self.assertFalse(ev["bypass"], verdict_str)

    def test_fixture_minimal_base_and_mutated_steps_default_to_200(self):
        wf_id, wf = self._sync()
        step_refs = [
            {
                "name": s.get("name") or s.get("step_name") or "",
                "method": s.get("method") or "",
                "path": s.get("path") or "",
                "feature_key": s.get("feature_key") or "",
                "url": s.get("url") or "",
            }
            for s in wf["steps"]
        ]
        minimal = {"base": {"steps": [{"name": "a"}]}, "mutated": {"steps": [{"name": "a"}]}}
        base_res, mut_res = _build_fixture_results(wf, step_refs, minimal)
        self.assertEqual([s.get("status_code") for s in base_res["steps"]], [200])
        self.assertEqual([s.get("status_code") for s in mut_res["steps"]], [200])
        ev = evaluate_workflow_mutation("tamper_amount", base_res, mut_res, workflow=wf)
        self.assertTrue(ev["base_ok"])
        self.assertNotEqual(ev["reason"], "BASE_SEQUENCE_FAILED")
        self.assertEqual(ev["verdict"], "BYPASS_CONFIRMED")
        self.assertTrue(ev["bypass"])

        # Explicit status fields on base/mutated steps are preserved.
        base_res2, mut_res2 = _build_fixture_results(wf, step_refs, {
            "base": {"steps": [
                {"name": "a", "status_code": 500},
                {"name": "b"},
                {"name": "c", "ok": False},
            ]},
            "mutated": {"steps": [
                {"name": "a", "ok": True},
                {"name": "b", "status": "SKIPPED_BY_MUTATION"},
                {"name": "c", "status_code": 422},
            ]},
        })
        self.assertEqual(base_res2["steps"][0].get("status_code"), 500)
        self.assertEqual(base_res2["steps"][1].get("status_code"), 200)
        self.assertIs(base_res2["steps"][2].get("ok"), False)
        self.assertEqual(mut_res2["steps"][0].get("ok"), True)
        self.assertEqual(mut_res2["steps"][1].get("status"), "SKIPPED_BY_MUTATION")
        self.assertEqual(mut_res2["steps"][2].get("status_code"), 422)

        res = asyncio.run(run_workflow_audit(
            self.project, wf_id, "tamper_amount", fixture=minimal,
        ))
        self.assertEqual(res["status"], "DONE")
        self.assertEqual(res["verdict"], "BYPASS_CONFIRMED")
        self.assertTrue(res["bypass"])
        self.assertNotEqual(res["reason"], "BASE_SEQUENCE_FAILED")

    def test_placeholder_regex_aligns_with_engine_variable_pattern(self):
        from backend.workflow_engine import VARIABLE_PATTERN
        self.assertEqual(_PLACEHOLDER_RE.pattern, VARIABLE_PATTERN.pattern)
        self.assertEqual(
            _numeric_placeholder_overrides({"url": "https://x.test/pay?amount={{amount}}", "body": ""}),
            {"amount": "-1"},
        )
        self.assertEqual(
            _numeric_placeholder_overrides({"url": "https://x.test/pay?amount={{ amount }}", "body": ""}),
            {},
        )
        spaced_step, changed, overrides = _tamper_one({
            "url": "https://x.test/pay",
            "headers": {},
            "body": '{"amount": "{{ amount }}"}',
        })
        self.assertFalse(changed)
        self.assertEqual(overrides, {})
        compact_step, changed2, overrides2 = _tamper_one({
            "url": "https://x.test/pay",
            "headers": {},
            "body": '{"amount": "{{amount}}"}',
        })
        self.assertTrue(changed2)
        self.assertEqual(overrides2, {"amount": "-1"})

    def test_step_ok_present_none_ok_is_false(self):
        self.assertFalse(_step_ok({"name": "x", "ok": None, "status_code": 200}))
        self.assertTrue(_step_ok({"name": "x", "ok": True, "status_code": 500}))
        self.assertFalse(_step_ok({"name": "x", "ok": False, "status_code": 200}))
        self.assertFalse(_step_ok({"name": "x", "status": "SKIPPED_BY_MUTATION", "ok": True}))
        self.assertTrue(_step_ok({"name": "x", "status_code": 201}))
        self.assertFalse(_step_ok({"name": "x", "status_code": 500}))

    def test_invalid_step_url_fails_closed_before_hitl_or_runner(self):
        wf_id, _ = self._sync()
        self.assertEqual(
            _first_invalid_step_url(
                [{"name": "a", "url": ""}, {"name": "b", "url": "/relative"}],
                {"host": ""},
            ),
            "a",
        )
        for bad_url in ("", "/relative/path", "ftp://host/x", "https:///no-host", "not a url"):
            self.assertEqual(
                _first_invalid_step_url([{"name": "step_bad", "url": bad_url}], {"host": ""}),
                "step_bad",
                bad_url,
            )
        self.assertIsNone(
            _first_invalid_step_url([{"name": "ok", "url": "https://example.test/x"}], {})
        )
        self.assertEqual(
            _first_invalid_step_url([{"name": "host_built", "url": "", "path": "/x"}], {"host": "example.test"}),
            None,
        )

        # Make the persisted workflow step URL relative -> fail closed with no HITL/runner/observation.
        self.db.expire_all()
        row = self.db.query(WorkflowRecord).filter(
            WorkflowRecord.project == self.project, WorkflowRecord.workflow_id == wf_id
        ).first()
        self.assertIsNotNone(row)
        steps = json.loads(row.steps_json)
        bad_name = steps[0].get("name") or steps[0].get("step_name") or "step_1"
        steps[0]["url"] = "/relative/orders"
        row.steps_json = json.dumps(steps)
        self.db.commit()

        with patch(
            "backend.workflow_engine.run_workflow_sequence",
            new=AsyncMock(side_effect=AssertionError("invalid URL must never execute")),
        ) as fake_runner, patch(
            "backend.hitl.gate",
            side_effect=AssertionError("invalid URL must fail before HITL"),
        ) as fake_gate:
            res = asyncio.run(run_workflow_audit(self.project, wf_id, "skip_verification"))
        fake_runner.assert_not_called()
        fake_gate.assert_not_called()
        self.assertEqual(res["status"], "DONE")
        self.assertEqual(res["verdict"], "SKIPPED_OUT_OF_SCOPE")
        self.assertFalse(res["bypass"])
        self.assertEqual(res["reason"], f"INVALID_STEP_URL:{bad_name}")
        self.assertFalse(res["observation_recorded"])
        self.assertEqual(res["evidence_id"], "")
        self.assertIsNone(res["finding_id"])
        self.db.expire_all()
        self.assertEqual(self.db.query(HitlApproval).filter(HitlApproval.project == self.project).count(), 0)
        self.assertEqual(self.db.query(EvidenceRecord).filter(EvidenceRecord.project == self.project).count(), 0)
        wf = get_workflow(self.project, wf_id)
        self.assertEqual(wf["observations"], [])

    def test_hydrated_invalid_step_url_revalidated_before_runner(self):
        wf_id, _ = self._sync()
        old_env = os.environ.get("PROXSYNTH_AUTO_APPROVE_HIGH_RISK")
        os.environ["PROXSYNTH_AUTO_APPROVE_HIGH_RISK"] = "1"
        bad_hydrated = [
            {"name": "post_orders", "method": "POST", "path": "/api/orders", "url": "https://ok.example.test/api/orders",
             "feature_key": "POST:/api/orders", "headers": {"Authorization": "Bearer secret"}, "body": ""},
            {"name": "post_pay", "method": "POST", "path": "/api/orders/1/pay", "url": "/relative/pay",
             "feature_key": "POST:/api/orders/{id}/pay", "headers": {"Authorization": "Bearer secret"}, "body": ""},
        ]
        try:
            with patch("backend.workflow_executor._hydrate_steps", return_value=bad_hydrated), patch(
                "backend.workflow_engine.run_workflow_sequence",
                new=AsyncMock(side_effect=AssertionError("hydrated invalid URL must never execute")),
            ) as fake_runner:
                res = asyncio.run(run_workflow_audit(self.project, wf_id, "skip_verification"))
        finally:
            if old_env is None:
                os.environ.pop("PROXSYNTH_AUTO_APPROVE_HIGH_RISK", None)
            else:
                os.environ["PROXSYNTH_AUTO_APPROVE_HIGH_RISK"] = old_env
        fake_runner.assert_not_called()
        self.assertEqual(res["status"], "DONE")
        self.assertEqual(res["verdict"], "SKIPPED_OUT_OF_SCOPE")
        self.assertEqual(res["reason"], "INVALID_STEP_URL:post_pay")
        self.assertFalse(res["observation_recorded"])
        self.assertIsNone(res["finding_id"])
        wf = get_workflow(self.project, wf_id)
        self.assertEqual(wf["observations"], [])
        self.db.expire_all()
        self.assertEqual(self.db.query(Finding).filter(Finding.project == self.project).count(), 0)

    def test_fixture_override_and_defaults_edge_cases(self):
        wf_id, wf = self._sync()
        step_refs = [
            {
                "name": s.get("name") or s.get("step_name") or "",
                "method": s.get("method") or "",
                "path": s.get("path") or "",
                "feature_key": s.get("feature_key") or "",
                "url": s.get("url") or "",
            }
            for s in wf["steps"]
        ]
        # Top-level bypass/verdict honored despite base/mutated dicts present.
        base_ok = {"steps": [{"name": n, "status_code": 200} for n in ("post_orders", "post_approve", "post_pay")]}
        mut_ok = {"steps": [{"name": n, "status_code": 200} for n in ("post_orders", "post_approve", "post_pay")]}
        base_res, mut_res = _build_fixture_results(wf, step_refs, {
            "base": base_ok, "mutated": mut_ok,
            "bypass": False, "verdict": "REFUTED", "reason": "override says clean",
        })
        ev = evaluate_workflow_mutation("tamper_amount", base_res, mut_res, workflow=wf)
        self.assertEqual(ev["verdict"], "REFUTED")
        self.assertFalse(ev["bypass"])
        self.assertEqual(ev["reason"], "override says clean")

        base_fail = {"steps": [{"name": n, "status_code": 500} for n in ("post_orders", "post_approve", "post_pay")]}
        mut_fail = {"steps": [{"name": n, "status_code": 500} for n in ("post_orders", "post_approve", "post_pay")]}
        base_res2, mut_res2 = _build_fixture_results(wf, step_refs, {
            "base": base_fail, "mutated": mut_fail,
            "bypass": True, "verdict": "BYPASS_CONFIRMED", "reason": "override bypass",
        })
        ev2 = evaluate_workflow_mutation("tamper_amount", base_res2, mut_res2, workflow=wf)
        self.assertEqual(ev2["verdict"], "BYPASS_CONFIRMED")
        self.assertTrue(ev2["bypass"])

        # mutated_steps entries missing status fields default to status_code 200; base missing steps default from workflow.
        base_res3, mut_res3 = _build_fixture_results(wf, step_refs, {
            "base": {},
            "mutated_steps": [{"name": "post_orders"}, {"name": "post_approve"}, {"name": "post_pay"}],
        })
        self.assertEqual([s.get("status_code") for s in base_res3["steps"]], [200, 200, 200])
        self.assertEqual([s.get("name") for s in base_res3["steps"]], ["post_orders", "post_approve", "post_pay"])
        self.assertEqual([s.get("status_code") for s in mut_res3["steps"]], [200, 200, 200])
        ev3 = evaluate_workflow_mutation("tamper_amount", base_res3, mut_res3, workflow=wf)
        self.assertEqual(ev3["verdict"], "BYPASS_CONFIRMED")

        # End-to-end via run_workflow_audit with base/mutated + top-level override.
        res = asyncio.run(run_workflow_audit(
            self.project, wf_id, "skip_verification",
            fixture={
                "base": {"steps": [{"name": n, "status_code": 200} for n in ("post_orders", "post_approve", "post_pay")]},
                "mutated": {"steps": [
                    {"name": "post_orders", "status_code": 200},
                    {"name": "post_approve", "status": "SKIPPED_BY_MUTATION"},
                    {"name": "post_pay", "status_code": 200},
                ]},
                "bypass": False, "verdict": "REFUTED", "reason": "top-level refuted override",
            },
        ))
        self.assertEqual(res["status"], "DONE")
        self.assertEqual(res["verdict"], "REFUTED")
        self.assertIsNone(res["finding_id"])

    def test_swap_empty_session_returns_no_session_credentials_inconclusive(self):
        wf_id, _ = self._sync()
        session = ActiveSession(
            project=self.project, domain=self.host, identity_role="victim", is_active=True,
        )
        session.set_encrypted_state({"cookies": [], "bearer_token": ""})
        self.db.add(session)
        self.db.commit()
        captured = []
        fake = self._make_runner_recorder(captured=captured)
        old_env = os.environ.get("PROXSYNTH_AUTO_APPROVE_HIGH_RISK")
        os.environ["PROXSYNTH_AUTO_APPROVE_HIGH_RISK"] = "1"
        try:
            with patch("backend.workflow_engine.run_workflow_sequence", side_effect=fake):
                res = asyncio.run(run_workflow_audit(self.project, wf_id, "swap_identity"))
        finally:
            if old_env is None:
                os.environ.pop("PROXSYNTH_AUTO_APPROVE_HIGH_RISK", None)
            else:
                os.environ["PROXSYNTH_AUTO_APPROVE_HIGH_RISK"] = old_env
        self.assertEqual(res["status"], "DONE")
        self.assertEqual(res["verdict"], "INCONCLUSIVE")
        self.assertFalse(res["bypass"])
        self.assertEqual(res["reason"], "NO_SESSION_CREDENTIALS")
        self.assertIsNone(res["finding_id"])
        # Only the base sequence ran; no swapped/anonymous mutation call was made.
        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0]["mutations"].get("skip_steps"), None)
        wf = get_workflow(self.project, wf_id)
        cand = next(c for c in wf["candidates"] if c["mutation"] == "swap_identity")
        self.assertEqual(cand["status"], "NEEDS_REVIEW")
        self.assertEqual(cand["verdict"], "INCONCLUSIVE")

    def test_live_scope_denial_without_auto_approve_zero_hitl_no_runner(self):
        wf_id, _ = self._sync()
        upsert_scope(self.project, allowed_cidrs=["10.0.0.0/24"])
        old_env = os.environ.get("PROXSYNTH_AUTO_APPROVE_HIGH_RISK")
        os.environ.pop("PROXSYNTH_AUTO_APPROVE_HIGH_RISK", None)
        try:
            with patch(
                "backend.workflow_engine.run_workflow_sequence",
                new=AsyncMock(side_effect=AssertionError("out-of-scope live run must not execute")),
            ) as fake_runner, patch(
                "backend.hitl.gate",
                side_effect=AssertionError("scope denial must precede HITL gate"),
            ) as fake_gate:
                res = asyncio.run(run_workflow_audit(self.project, wf_id, "skip_verification"))
        finally:
            if old_env is None:
                os.environ.pop("PROXSYNTH_AUTO_APPROVE_HIGH_RISK", None)
            else:
                os.environ["PROXSYNTH_AUTO_APPROVE_HIGH_RISK"] = old_env
        fake_runner.assert_not_called()
        fake_gate.assert_not_called()
        self.assertEqual(res["status"], "DONE")
        self.assertEqual(res["verdict"], "SKIPPED_OUT_OF_SCOPE")
        self.assertFalse(res["observation_recorded"])
        self.assertEqual(res["evidence_id"], "")
        self.assertIsNone(res["finding_id"])
        self.db.expire_all()
        self.assertEqual(self.db.query(HitlApproval).filter(HitlApproval.project == self.project).count(), 0)
        self.assertEqual(self.db.query(EvidenceRecord).filter(EvidenceRecord.project == self.project).count(), 0)
        wf = get_workflow(self.project, wf_id)
        self.assertEqual(wf["observations"], [])

    def test_feature_audit_task_includes_compact_business_logic_hint(self):
        from backend.engagement_orchestrator import _execute_task
        wf_id, _ = self._sync()
        task = {
            "task_id": "t_feature_audit_hint",
            "campaign_id": "camp_feature_hint",
            "role": "feature_audit",
            "project": self.project,
            "inputs": {
                "kind": "feature",
                "feature_key": "POST:/api/orders",
                "feature_kind": "WORKFLOW",
                "url": f"https://{self.host}/api/orders",
            },
        }
        with patch(
            "backend.cognitive_hexagon.audit_intent_router",
            new=AsyncMock(return_value={"status": "success", "engine": "mock", "vulnerable": False}),
        ):
            res = asyncio.run(_execute_task(task, self.project))
        self.assertEqual(res["status"], "DONE")
        self.assertIn("business_logic", res)
        bl = res["business_logic"]
        self.assertEqual(bl["status"], "success")
        self.assertEqual(bl["budget"]["limit_tokens"], 400)
        self.assertEqual(bl["selected_workflow"]["workflow_id"], wf_id)

        with patch(
            "backend.cognitive_hexagon.audit_intent_router",
            new=AsyncMock(return_value={"status": "success", "engine": "mock"}),
        ), patch(
            "backend.business_logic_context.build_business_logic_context",
            side_effect=RuntimeError("hint unavailable"),
        ):
            res2 = asyncio.run(_execute_task(task, self.project))
        self.assertEqual(res2["status"], "DONE")
        self.assertNotIn("business_logic", res2)

    # ------------------------------------------------------------------ 9. engagement orchestrator surface/report
    def test_engagement_pipeline_populates_business_logic_surface_and_summary(self):
        from backend.engagement_orchestrator import ENGAGEMENT_REGISTRY, run_engagement

        cid = f"wfexec_eng_{uuid.uuid4().hex[:8]}"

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
                    target=f"http://{self.host}",
                    project=self.project,
                    concurrency=2,
                    max_pages=1,
                    max_cells=2,
                    budget_tasks=8,
                    wait_for_completion=True,
                    campaign_id=cid,
                )

        try:
            report = asyncio.run(run())
        finally:
            ENGAGEMENT_REGISTRY.pop(cid, None)
        self.assertEqual(report["status"], "COMPLETED")
        self.assertGreaterEqual(report["metrics"].get("workflows_mapped", 0), 1)
        self.assertGreaterEqual(report["metrics"].get("bizlogic_candidates", 0), 5)
        # surface artifact lives on the blackboard
        arts = self.db.query(AgentArtifact).filter(
            AgentArtifact.campaign_id == cid, AgentArtifact.kind == "surface_model"
        ).all()
        self.assertTrue(arts)
        surface_payload = json.loads(arts[0].payload_json)
        bl = surface_payload.get("business_logic")
        self.assertIsInstance(bl, dict)
        self.assertGreaterEqual(bl.get("workflow_count", 0), 1)
        self.assertGreaterEqual(bl.get("candidate_count", 0), 5)
        self.assertIn("pending_count", bl)
        self.assertTrue(bl.get("suggested_candidates"))
        self.assertLessEqual(len(bl.get("suggested_candidates")), 5)
        bl_summary = report.get("business_logic_summary")
        self.assertIsInstance(bl_summary, dict)
        self.assertGreaterEqual(bl_summary.get("workflow_count", 0), 1)
        self.assertIn("candidate_counts_by_status", bl_summary)
        self.assertIn("confirmed_candidates", bl_summary)


if __name__ == "__main__":
    unittest.main()
