"""Tests for workflow graph projection, business-logic context API and MCP surfaces."""

from __future__ import annotations

import asyncio
import json
import shutil
import unittest
import uuid
from unittest.mock import patch

from fastapi import HTTPException

from backend.database import (
    ADDomainInfo,
    ADEdge,
    ADObject,
    AgentArtifact,
    AgentTask,
    CampaignRecord,
    DomainCoverageCell,
    EngagementScope,
    EvidenceRecord,
    FeatureEdge,
    FeatureNode,
    Finding,
    GraphEdge,
    HttpLog,
    OTFlow,
    ProtocolExchange,
    SessionLocal,
    TargetAsset,
    TargetEndpoint,
    TargetService,
    WorkflowRecord,
    init_db,
)
from backend.evidence_store import EVIDENCE_ROOT, store_blob
from backend.finding_store import record_finding
from backend.feature_graph_builder import build_feature_graph
from backend.workflow_inferer import (
    sync_workflows,
    get_workflow,
    record_workflow_observation,
)
from backend.graph_builder import build_graph, get_topology
from backend.business_logic_context import build_business_logic_context


class TestWorkflowGraphContext(unittest.TestCase):
    def setUp(self):
        init_db()
        self.project = f"test_wfg_{uuid.uuid4().hex[:12]}"
        self.host = "api.wfg.local"
        self.db = SessionLocal()
        self._cleanup()
        self._seed_workflow()

    def tearDown(self):
        try:
            self._cleanup()
        finally:
            self.db.close()
            shutil.rmtree(EVIDENCE_ROOT / self.project, ignore_errors=True)

    def _cleanup(self):
        p = self.project
        self.db.expire_all()
        self.db.query(GraphEdge).filter(GraphEdge.project == p).delete(synchronize_session=False)
        self.db.query(WorkflowRecord).filter(WorkflowRecord.project == p).delete(synchronize_session=False)
        self.db.query(AgentTask).filter(AgentTask.project == p).delete(synchronize_session=False)
        self.db.query(AgentArtifact).filter(AgentArtifact.project == p).delete(synchronize_session=False)
        self.db.query(CampaignRecord).filter(CampaignRecord.project == p).delete(synchronize_session=False)
        ev_ids = [r[0] for r in self.db.query(EvidenceRecord.evidence_id).filter(EvidenceRecord.project == p).all()]
        if ev_ids:
            self.db.query(Finding).filter(Finding.evidence_id.in_(ev_ids)).delete(synchronize_session=False)
        self.db.query(Finding).filter(Finding.project == p).delete(synchronize_session=False)
        for model in (
            ProtocolExchange, OTFlow, FeatureEdge, FeatureNode, ADEdge, ADObject,
            ADDomainInfo, DomainCoverageCell, EngagementScope, EvidenceRecord, HttpLog,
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
                 response_body="", request_headers="{}", status_code=200, host=None):
        host = host or self.host
        url = f"https://{host}{path}"
        if query:
            url = f"{url}?{query}"
        log = HttpLog(
            project=self.project,
            agent_id=agent_id,
            method=method,
            url=url,
            host=host,
            path=path,
            status_code=status_code,
            request_body=request_body,
            response_body=response_body,
            request_headers=request_headers,
            response_headers="{}",
        )
        self.db.add(log)
        return log

    def _seed_workflow(self):
        self._add_log(
            "POST", "/api/orders", agent_id="admin_agent",
            request_body='{"amount": 50, "status": "new", "owner_id": 1}',
            request_headers='{"Authorization": "Bearer admin-token"}', status_code=201,
        )
        self._add_log(
            "POST", "/api/orders/1/approve", agent_id="admin_agent",
            request_body='{"status": "approved", "owner_id": 1}',
            request_headers='{"Authorization": "Bearer admin-token"}',
        )
        self._add_log(
            "POST", "/api/orders/1/pay", agent_id="admin_agent",
            request_body='{"amount": 50, "status": "paid"}',
            request_headers='{"Authorization": "Bearer admin-token"}',
        )
        # Mixed-traffic log from another agent (single-step root -> not a workflow by itself).
        self._add_log(
            "POST", "/api/refunds/1", agent_id="user_agent",
            request_body='{"amount": 10, "status": "requested"}',
        )
        self.db.commit()

    def _prepare_features_and_workflows(self):
        fg = build_feature_graph(self.project, db=self.db)
        self.assertEqual(fg["status"], "success")
        res = sync_workflows(self.project)
        self.assertEqual(res["status"], "success")
        self.assertEqual(res["workflow_count"], 1)
        return res["workflows"][0]

    # ------------------------------------------------------------------ 1. graph projection
    def test_graph_projection_workflow_nodes_and_edges(self):
        wf = self._prepare_features_and_workflows()
        wf_id = wf["workflow_id"]
        g = build_graph(self.project)
        self.assertEqual(g["status"], "success")
        nodes = {n["id"]: n for n in g["nodes"]}
        self.assertIn(f"workflow:{wf_id}", nodes)
        wf_node = nodes[f"workflow:{wf_id}"]
        self.assertEqual(wf_node["type"], "workflow")
        self.assertEqual(wf_node["label"], "Workflow: /api/orders")
        attrs = wf_node["attrs"]
        for key in (
            "workflow_id", "host", "root_path", "confidence", "score", "source",
            "state_fields", "numeric_fields", "owner_fields", "roles", "entities",
            "invariants", "step_count", "candidate_count", "observations_count",
        ):
            self.assertIn(key, attrs)
        self.assertEqual(attrs["step_count"], 3)
        self.assertEqual(attrs["candidate_count"], len(wf["candidates"]))
        self.assertEqual(attrs["observations_count"], 0)
        self.assertIn("admin_agent", attrs["roles"])
        self.assertIn("authenticated", attrs["roles"])

        # Feature nodes + roles/entities/candidates.
        cand_nodes = [n for n in g["nodes"] if n["type"] == "candidate"]
        self.assertEqual(len(cand_nodes), len(wf["candidates"]))
        for step in wf["steps"]:
            self.assertIn(f"feature:{step['feature_key']}", nodes)
        self.assertIn("role:admin_agent", nodes)
        self.assertEqual(nodes["role:admin_agent"]["type"], "role")
        self.assertIn("role:authenticated", nodes)
        self.assertIn("entity:order", nodes)
        self.assertEqual(nodes["entity:order"]["type"], "entity")
        cand = cand_nodes[0]
        for key in (
            "candidate_id", "workflow_id", "mutation", "title", "reason", "severity",
            "priority", "status", "verdict", "bypass", "invariant", "target_url",
            "feature_key", "evidence_id", "finding_id", "last_tested_at", "attempts",
        ):
            self.assertIn(key, cand["attrs"])

        rels = {}
        for e in g["edges"]:
            rels.setdefault(e["relation"], []).append(e)
        for rel in (
            "CONTAINS", "TRANSITIONS_TO", "HAS_CANDIDATE", "REQUIRES_ROLE",
            "OPERATES_ON", "TARGETS",
        ):
            self.assertIn(rel, rels, f"missing relation {rel}")

        contains = [e for e in rels["CONTAINS"] if e["source"] == f"workflow:{wf_id}"]
        self.assertEqual(len(contains), 3)
        self.assertEqual([e["metadata"].get("step_index") for e in contains], [0, 1, 2])
        self.assertTrue(all(e["source_tool"] == "workflow_inferer" for e in contains))
        self.assertTrue(all(e["metadata"].get("workflow_id") == wf_id for e in contains))

        trans = [
            e for e in rels["TRANSITIONS_TO"]
            if e["source"].startswith("feature:") and e["target"].startswith("feature:")
        ]
        self.assertGreaterEqual(len(trans), 2)
        step_features = [f"feature:{s['feature_key']}" for s in wf["steps"]]
        pairs = {(e["source"], e["target"]) for e in trans}
        self.assertIn((step_features[0], step_features[1]), pairs)
        self.assertIn((step_features[1], step_features[2]), pairs)

        has_cand = [e for e in rels["HAS_CANDIDATE"] if e["source"] == f"workflow:{wf_id}"]
        self.assertEqual(len(has_cand), len(wf["candidates"]))
        role_edges = [e for e in rels["REQUIRES_ROLE"] if e["source"] == f"workflow:{wf_id}"]
        role_by_dst = {e["dst_key"]: e for e in role_edges}
        self.assertTrue(role_by_dst["role:admin_agent"]["metadata"]["observed_actor"])
        self.assertFalse(role_by_dst["role:authenticated"]["metadata"]["observed_actor"])
        self.assertTrue([e for e in rels["OPERATES_ON"] if e["source"] == f"workflow:{wf_id}"])
        self.assertTrue(rels["TARGETS"])
        for e in rels["TARGETS"]:
            self.assertEqual(e["source_tool"], "workflow_inferer")
            self.assertIn(e["dst_key"], step_features)

        # Topology node_types filter keeps only selected node types and both-endpoint edges.
        topo = get_topology(self.project, node_types="workflow,candidate,feature")
        self.assertEqual(topo["status"], "success")
        self.assertTrue(topo["nodes"])
        self.assertTrue(all(n["type"] in ("workflow", "candidate", "feature") for n in topo["nodes"]))
        keep = {n["id"] for n in topo["nodes"]}
        for e in topo["edges"]:
            self.assertIn(e["source"], keep)
            self.assertIn(e["target"], keep)
        self.assertLess(topo["node_count"], g["node_count"])

        # Combined node_types + node_key filters are applied before neighborhood BFS.
        combined = get_topology(
            self.project, node_types="workflow,candidate",
            node_key=f"workflow:{wf_id}", depth=1,
        )
        self.assertEqual(combined["status"], "success")
        combined_ids = {n["id"] for n in combined["nodes"]}
        self.assertIn(f"workflow:{wf_id}", combined_ids)
        self.assertTrue(any(n["type"] == "candidate" for n in combined["nodes"]))
        self.assertTrue(all(
            n["type"] in ("workflow", "candidate") for n in combined["nodes"]
        ))
        self.assertTrue(all(
            e["source"] in combined_ids and e["target"] in combined_ids
            for e in combined["edges"]
        ))
        self.assertTrue(all(
            e["relation"] == "HAS_CANDIDATE" for e in combined["edges"]
        ))

        # Combined asset_id + relation filters: relation restriction lives on the
        # already-filtered subgraph, so a root absent from it yields nothing.
        asset = TargetAsset(project=self.project, host=self.host)
        self.db.add(asset)
        self.db.commit()
        self.db.refresh(asset)
        asset_topo = get_topology(
            self.project, asset_id=asset.id, relation="HAS_FEATURE", depth=1,
        )
        self.assertEqual(asset_topo["status"], "success")
        asset_ids = {n["id"] for n in asset_topo["nodes"]}
        self.assertIn(f"host:{self.host}", asset_ids)
        self.assertTrue(all(n["type"] in ("host", "feature") for n in asset_topo["nodes"]))
        self.assertTrue(all(e["relation"] == "HAS_FEATURE" for e in asset_topo["edges"]))
        self.assertTrue(all(
            e["source"] in asset_ids and e["target"] in asset_ids
            for e in asset_topo["edges"]
        ))
        disjoint = get_topology(
            self.project, asset_id=asset.id, relation="CONTAINS", depth=1,
        )
        self.assertEqual(disjoint["status"], "success")
        self.assertEqual(disjoint["node_count"], 0)
        self.assertEqual(disjoint["edge_count"], 0)

    # ------------------------------------------------------------------ 2. observations
    def test_observation_projects_confirmed_by_and_observed_transition(self):
        wf = self._prepare_features_and_workflows()
        wf_id = wf["workflow_id"]

        ev = store_blob(
            self.project, "TOOL_OUTPUT", json.dumps({"bypass": True, "mutation": "skip_verification"}),
            filename="workflow_bypass.json", platform="WEB", target_ref=self.host,
            summary={"verified": True, "bypass": True},
        )
        rec = record_finding(
            self.project, "Workflow approval bypass", "HIGH", "BUSINESS_LOGIC", "WEB",
            ev["evidence_id"], evidence_text="approval step skipped", verification_status="CONFIRMED",
        )
        self.assertEqual(rec["status"], "created")
        finding_id = rec["finding"]["id"]

        obs = record_workflow_observation(self.project, wf_id, "skip_verification", {
            "verdict": "BYPASS_CONFIRMED",
            "bypass": True,
            "reason": "called final transition directly",
            "evidence_id": ev["evidence_id"],
            "finding_id": finding_id,
            "campaign_id": "cmp_wfg",
            "invariants_checked": ["approval_requires_approver"],
            "details": {"delta": 1},
        })
        self.assertIsNotNone(obs)

        # Attach observed step feature keys to the stored observation.
        self.db.expire_all()
        rec_row = (
            self.db.query(WorkflowRecord)
            .filter(WorkflowRecord.project == self.project, WorkflowRecord.workflow_id == wf_id)
            .first()
        )
        self.assertIsNotNone(rec_row)
        observations = json.loads(rec_row.observations_json)
        observations[-1]["steps"] = [
            {"feature_key": wf["steps"][0]["feature_key"]},
            {"feature_key": wf["steps"][2]["feature_key"]},
        ]
        rec_row.observations_json = json.dumps(observations)
        self.db.commit()

        g = build_graph(self.project)
        nodes = {n["id"]: n for n in g["nodes"]}
        self.assertIn(f"finding:{finding_id}", nodes)
        cand_id = f"{wf_id}:skip_verification"
        cand_key = f"candidate:{cand_id}"
        self.assertIn(cand_key, nodes)
        self.assertEqual(nodes[cand_key]["attrs"]["status"], "CONFIRMED")
        self.assertEqual(nodes[cand_key]["attrs"]["verdict"], "BYPASS_CONFIRMED")
        self.assertEqual(nodes[cand_key]["attrs"]["finding_id"], finding_id)
        self.assertEqual(nodes[cand_key]["attrs"]["evidence_id"], ev["evidence_id"])

        cby = [
            e for e in g["edges"]
            if e["relation"] == "CONFIRMED_BY" and e["source"] == cand_key
            and e["target"] == f"finding:{finding_id}"
        ]
        self.assertEqual(len(cby), 1)
        self.assertEqual(cby[0]["source_tool"], "workflow_executor")
        self.assertEqual(cby[0]["evidence_id"], ev["evidence_id"])
        self.assertEqual(cby[0]["metadata"]["workflow_id"], wf_id)
        self.assertEqual(cby[0]["metadata"]["mutation"], "skip_verification")

        obs_edges = [e for e in g["edges"] if e["relation"] == "OBSERVED_TRANSITION"]
        self.assertEqual(len(obs_edges), 1)
        self.assertEqual(obs_edges[0]["source"], f"feature:{wf['steps'][0]['feature_key']}")
        self.assertEqual(obs_edges[0]["target"], f"feature:{wf['steps'][2]['feature_key']}")
        self.assertEqual(obs_edges[0]["source_tool"], "workflow_executor")
        self.assertEqual(obs_edges[0]["evidence_id"], ev["evidence_id"])
        self.assertEqual(obs_edges[0]["metadata"]["verdict"], "BYPASS_CONFIRMED")

        # Graph still builds cleanly for a project with zero workflows.
        empty_proj = f"{self.project}_empty"
        empty = build_graph(empty_proj)
        self.assertEqual(empty["status"], "success")
        self.assertEqual(empty["node_count"], 0)
        self.assertEqual(empty["edge_count"], 0)

    # ------------------------------------------------------------------ 3. context builder
    def test_business_logic_context_selection_sorting_and_budget(self):
        wf = self._prepare_features_and_workflows()
        wf_id = wf["workflow_id"]

        record_workflow_observation(self.project, wf_id, "skip_verification", {
            "verdict": "BYPASS_CONFIRMED", "bypass": True,
            "reason": "bypass", "evidence_id": "ev-conf", "finding_id": 321,
        })
        record_workflow_observation(self.project, wf_id, "tamper_amount", {
            "verdict": "REFUTED", "bypass": False, "reason": "rejected",
        })

        ctx = build_business_logic_context(self.project, budget_tokens=4000)
        self.assertEqual(ctx["status"], "success")
        self.assertEqual(ctx["project"], self.project)
        self.assertEqual(ctx["mode"], "ranked")
        summary = ctx["summary"]
        self.assertEqual(summary["workflow_count"], 1)
        self.assertEqual(summary["candidate_count"], 5)
        self.assertEqual(summary["confirmed_count"], 1)
        self.assertEqual(summary["refuted_count"], 1)
        self.assertEqual(summary["pending_count"], 3)
        self.assertEqual(summary["selected_workflow_id"], wf_id)
        self.assertEqual(summary["selected_score"], wf["score"])

        suggested = ctx["suggested_candidates"]
        self.assertEqual(len(suggested), 3)
        for sc in suggested:
            self.assertNotIn(sc["status"], ("CONFIRMED", "REFUTED"))
            self.assertEqual(sc["next_action"]["tool"], "proxsynth_audit")
            self.assertEqual(sc["next_action"]["arguments"]["vuln_focus"], "business_logic")
            self.assertEqual(sc["target_url"], wf["steps"][-1]["url"])
            self.assertEqual(sc["next_action"]["arguments"]["target_url"], sc["target_url"])
            self.assertEqual(sc["workflow_id"], wf_id)
        # PENDING candidates sorted by priority desc then workflow score desc.
        priorities = [sc["priority"] for sc in suggested]
        self.assertEqual(priorities, sorted(priorities, reverse=True))
        self.assertEqual(
            {sc["mutation"] for sc in suggested},
            {"replay_final_step", "swap_identity", "parallel_state_change"},
        )
        self.assertTrue(any(ko["status"] == "CONFIRMED" for ko in ctx["known_outcomes"]))
        self.assertTrue(any(ko["status"] == "REFUTED" for ko in ctx["known_outcomes"]))

        # next_actions derived from top-3 suggested + workflow resource hint.
        self.assertGreaterEqual(len(ctx["next_actions"]), 3)
        self.assertEqual(ctx["next_actions"][0]["tool"], "proxsynth_audit")
        self.assertEqual(
            ctx["next_actions"][0]["arguments"]["target_url"], wf["steps"][-1]["url"]
        )
        self.assertTrue(any(
            a.get("resource") == f"resource://workflow/{wf_id}" for a in ctx["next_actions"]
        ))

        self.assertIsNotNone(ctx["selected_workflow"])
        self.assertEqual(ctx["selected_workflow"]["workflow_id"], wf_id)
        self.assertEqual(len(ctx["selected_workflow"]["steps"]), 3)
        self.assertEqual(ctx["selected_workflow"]["steps"][0]["index"], 0)
        self.assertEqual(len(ctx["selected_workflow"]["observations"]), 2)
        self.assertEqual(ctx["selected_workflow"]["observations"][-1]["mutation"], "tamper_amount")
        nb = ctx["feature_neighborhood"]
        self.assertIsNotNone(nb)
        self.assertEqual(nb["node_key"], f"feature:{wf['steps'][-1]['feature_key']}")
        self.assertTrue(nb["nodes"])
        self.assertIn("edges", nb)

        # Selection by workflow_id, feature_key, and url.
        by_id = build_business_logic_context(self.project, workflow_id=wf_id)
        self.assertEqual(by_id["mode"], "workflow")
        self.assertEqual(by_id["selected_workflow"]["workflow_id"], wf_id)

        by_fk = build_business_logic_context(self.project, feature_key="POST:/api/orders/{id}/approve")
        self.assertEqual(by_fk["mode"], "feature")
        self.assertEqual(by_fk["selected_workflow"]["workflow_id"], wf_id)

        by_url = build_business_logic_context(
            self.project, url=f"https://{self.host}/api/orders/1/pay?x=1"
        )
        self.assertEqual(by_url["mode"], "feature")
        self.assertEqual(by_url["selected_workflow"]["workflow_id"], wf_id)

        # feature:-prefixed keys normalize and match the same workflow.
        by_prefixed = build_business_logic_context(
            self.project, feature_key="feature:POST:/api/orders/{id}/approve"
        )
        self.assertEqual(by_prefixed["mode"], "feature")
        self.assertEqual(by_prefixed["selected_workflow"]["workflow_id"], wf_id)

        # include_graph=False omits neighborhood.
        no_graph = build_business_logic_context(self.project, include_graph=False)
        self.assertIsNone(no_graph["feature_neighborhood"])

        # Small budget truncates and honors estimated token budget.
        small = build_business_logic_context(self.project, budget_tokens=250)
        self.assertEqual(small["status"], "success")
        self.assertTrue(small["budget"]["truncated"])
        self.assertEqual(small["budget"]["limit_tokens"], 250)
        self.assertLessEqual(small["budget"]["estimated_tokens"], 250)
        self.assertEqual(
            small["budget"]["estimated_tokens"],
            len(json.dumps(small, separators=(",", ":"), default=str)) // 4,
        )
        self.assertEqual(small["summary"]["selected_workflow_id"], wf_id)

        # Budget lower clamp to 200.
        clamped = build_business_logic_context(self.project, budget_tokens=50, include_graph=False)
        self.assertEqual(clamped["budget"]["limit_tokens"], 200)

        # Default budget still returns ranked suggested candidates.
        default_ctx = build_business_logic_context(self.project)
        self.assertEqual(default_ctx["status"], "success")
        self.assertEqual(
            {c["mutation"] for c in default_ctx["suggested_candidates"]},
            {"replay_final_step", "swap_identity", "parallel_state_change"},
        )
        self.assertEqual(default_ctx["next_actions"][0]["tool"], "proxsynth_audit")

    # ------------------------------------------------------------------ 4. API endpoints
    def test_api_endpoints_workflows_and_business_logic_context(self):
        from backend.app import (
            WorkflowInferRequest,
            workflow_infer_endpoint,
            workflow_list_endpoint,
            workflow_detail_endpoint,
            business_logic_context_endpoint,
            graph_topology_endpoint,
        )

        # POST /api/workflows/infer persists + returns inference-compatible shape.
        inferred = workflow_infer_endpoint(WorkflowInferRequest(project=self.project))
        self.assertEqual(inferred["status"], "success")
        self.assertEqual(inferred["project"], self.project)
        self.assertTrue(inferred["persisted"])
        self.assertEqual(inferred["workflow_count"], 1)
        self.assertEqual(len(inferred["workflows"]), 1)
        self.assertGreaterEqual(len(inferred["test_candidates"]), 5)
        wf_id = inferred["workflows"][0]["workflow_id"]
        self.assertIn("workflow_id", inferred["test_candidates"][0])
        self.assertIn("mutation", inferred["test_candidates"][0])

        # GET /api/workflows
        listed = workflow_list_endpoint(project=self.project)
        self.assertEqual(listed["status"], "success")
        self.assertEqual(listed["project"], self.project)
        self.assertEqual(listed["workflow_count"], 1)
        self.assertEqual(listed["workflows"][0]["workflow_id"], wf_id)
        rebuilt = workflow_list_endpoint(project=self.project, rebuild=True)
        self.assertEqual(rebuilt["status"], "success")
        self.assertEqual(rebuilt["workflow_count"], 1)

        # GET /api/workflows/{workflow_id}
        detail = workflow_detail_endpoint(wf_id, project=self.project)
        self.assertEqual(detail["workflow_id"], wf_id)
        self.assertEqual(len(detail["steps"]), 3)
        with self.assertRaises(HTTPException) as cm:
            workflow_detail_endpoint("wf_missing", project=self.project)
        self.assertEqual(cm.exception.status_code, 404)

        # GET /api/business-logic/context
        ctx = business_logic_context_endpoint(
            project=self.project, workflow_id=wf_id, budget_tokens=800
        )
        self.assertEqual(ctx["status"], "success")
        self.assertEqual(ctx["mode"], "workflow")
        self.assertEqual(ctx["selected_workflow"]["workflow_id"], wf_id)
        self.assertEqual(ctx["budget"]["limit_tokens"], 800)
        self.assertLessEqual(ctx["budget"]["estimated_tokens"], 800)

        # Topology endpoint passes node_types through.
        topo = graph_topology_endpoint(project=self.project, node_types="workflow,candidate")
        self.assertEqual(topo["status"], "success")
        self.assertTrue(all(n["type"] in ("workflow", "candidate") for n in topo["nodes"]))
        self.assertTrue(any(n["type"] == "workflow" for n in topo["nodes"]))

    # ------------------------------------------------------------------ 5. MCP tools
    def test_mcp_tools_business_logic_focus_and_features(self):
        wf = self._prepare_features_and_workflows()
        wf_id = wf["workflow_id"]
        from mcp_core.tools.enhancements import get_feature_graph_tool
        from mcp_core.tools.context import proxsynth_context

        raw = asyncio.run(get_feature_graph_tool(
            project=self.project, workflow_id=wf_id, focus="business_logic", budget_tokens=800
        ))
        self.assertNotIn("\n", raw)
        data = json.loads(raw)
        self.assertEqual(data["status"], "success")
        self.assertEqual(data["mode"], "workflow")
        self.assertEqual(data["selected_workflow"]["workflow_id"], wf_id)
        self.assertIn("suggested_candidates", data)
        self.assertIn("next_actions", data)
        self.assertEqual(data["budget"]["limit_tokens"], 800)

        raw_focus = asyncio.run(get_feature_graph_tool(project=self.project, focus="workflow"))
        self.assertNotIn("\n", raw_focus)
        focused = json.loads(raw_focus)
        self.assertEqual(focused["status"], "success")
        self.assertEqual(focused["mode"], "ranked")

        # Focused proxsynth_context features call.
        raw_ctx_focus = asyncio.run(proxsynth_context(
            action="features", project=self.project, focus="business_logic",
            workflow_id=wf_id, token_budget=800,
        ))
        self.assertNotIn("\n", raw_ctx_focus)
        ctx_focus = json.loads(raw_ctx_focus)
        self.assertEqual(ctx_focus["status"], "success")
        self.assertEqual(ctx_focus["mode"], "workflow")
        self.assertEqual(ctx_focus["selected_workflow"]["workflow_id"], wf_id)
        self.assertEqual(ctx_focus["budget"]["limit_tokens"], 800)

        raw_ctx_fk = asyncio.run(proxsynth_context(
            action="features", project=self.project, focus="business_logic",
            feature_key="POST:/api/orders/{id}/approve", token_budget=800,
        ))
        self.assertNotIn("\n", raw_ctx_fk)
        ctx_fk = json.loads(raw_ctx_fk)
        self.assertEqual(ctx_fk["mode"], "feature")
        self.assertEqual(ctx_fk["selected_workflow"]["workflow_id"], wf_id)

        # Normal features response keeps legacy keys + adds business_logic + persisted count.
        raw_norm = asyncio.run(proxsynth_context(action="features", project=self.project))
        self.assertNotIn("\n", raw_norm)
        norm = json.loads(raw_norm)
        self.assertEqual(norm["status"], "success")
        for key in (
            "feature_count", "edge_count", "features", "edges", "workflow_count",
            "workflows", "workflow_test_candidates", "attack_path_nodes",
            "attack_path_edges", "attack_path_chains", "business_logic",
            "persisted_workflow_count",
        ):
            self.assertIn(key, norm)
        self.assertGreaterEqual(norm["feature_count"], 1)
        self.assertGreaterEqual(norm["persisted_workflow_count"], 1)
        self.assertEqual(norm["business_logic"]["status"], "success")
        self.assertIn("suggested_candidates", norm["business_logic"])

        # Manifest advertises new resources.
        manifest = json.loads(asyncio.run(proxsynth_context(action="manifest")))
        for uri in (
            "resource://surface/workflows",
            "resource://surface/business_logic",
            "resource://workflow/{workflow_id}",
        ):
            self.assertIn(uri, manifest["resources"])

    # ------------------------------------------------------------------ 7. read-only / all-view / budget regressions
    def test_read_paths_do_not_write_workflows_or_graph_edges(self):
        def _counts():
            self.db.expire_all()
            return (
                self.db.query(WorkflowRecord).filter(WorkflowRecord.project == self.project).count(),
                self.db.query(GraphEdge).filter(GraphEdge.project == self.project).count(),
            )

        self.assertEqual(_counts(), (0, 0))

        # Context builder read path (inferred in memory, zero persisted rows).
        ctx = build_business_logic_context(self.project)
        self.assertEqual(ctx["status"], "success")
        self.assertGreaterEqual(ctx["summary"]["workflow_count"], 1)
        self.assertTrue(ctx["suggested_candidates"])
        self.assertEqual(_counts(), (0, 0))

        # API endpoint read path.
        from backend.app import business_logic_context_endpoint
        api_ctx = business_logic_context_endpoint(project=self.project)
        self.assertEqual(api_ctx["status"], "success")
        self.assertEqual(_counts(), (0, 0))

        # MCP focus tool + context focus/normal features read paths.
        from mcp_core.tools.enhancements import get_feature_graph_tool
        from mcp_core.tools.context import proxsynth_context
        self.assertEqual(
            json.loads(asyncio.run(get_feature_graph_tool(project=self.project, focus="business_logic")))["status"],
            "success",
        )
        self.assertEqual(_counts(), (0, 0))
        self.assertEqual(
            json.loads(asyncio.run(proxsynth_context(
                action="features", project=self.project, focus="business_logic"
            )))["status"],
            "success",
        )
        self.assertEqual(_counts(), (0, 0))
        self.assertEqual(
            json.loads(asyncio.run(proxsynth_context(action="features", project=self.project)))["status"],
            "success",
        )
        self.assertEqual(_counts(), (0, 0))

        # Resource read paths on the concrete active project.
        from mcp_core.server import build_mcp
        import mcp_core.gateway as gateway
        old_active = gateway._active_project
        old_write = gateway._active_write_project
        gateway._active_project = self.project
        gateway._active_write_project = self.project
        try:
            rm = build_mcp()._resource_manager
            for uri in (
                "resource://surface/business_logic",
                "resource://surface/features",
                "resource://surface/workflows",
            ):
                parsed = json.loads(rm._resources[uri].fn())
                self.assertIn("project", parsed)
                self.assertEqual(_counts(), (0, 0), f"{uri} wrote persisted state")
        finally:
            gateway._active_project = old_active
            gateway._active_write_project = old_write

        # Feature neighborhood is read-only: after workflows exist it uses workflow
        # records / existing GraphEdge rows without writing GraphEdge rows.
        self._prepare_features_and_workflows()
        self.db.expire_all()
        self.db.query(GraphEdge).filter(GraphEdge.project == self.project).delete(synchronize_session=False)
        self.db.commit()
        full = build_business_logic_context(self.project, budget_tokens=4000)
        self.assertEqual(full["status"], "success")
        nb = full["feature_neighborhood"]
        self.assertIsNotNone(nb)
        self.assertTrue(nb["nodes"])
        self.assertTrue(nb["edges"])
        self.assertEqual(_counts()[1], 0)

    def test_read_only_fallback_infers_workflows_on_fresh_project_without_writes(self):
        def _counts():
            self.db.expire_all()
            return (
                self.db.query(WorkflowRecord).filter(WorkflowRecord.project == self.project).count(),
                self.db.query(GraphEdge).filter(GraphEdge.project == self.project).count(),
            )

        self.assertEqual(_counts(), (0, 0))

        # Context builder read-only fallback (no prior sync/infer/build_graph).
        ctx = build_business_logic_context(self.project, budget_tokens=4000)
        self.assertEqual(ctx["status"], "success")
        self.assertEqual(ctx["summary"]["workflow_count"], 1)
        self.assertGreaterEqual(ctx["summary"]["candidate_count"], 5)
        self.assertTrue(ctx["suggested_candidates"])
        sc = ctx["suggested_candidates"][0]
        for key in ("candidate_id", "priority", "status", "target_url", "next_action"):
            self.assertIn(key, sc)
        self.assertEqual(sc["status"], "PENDING")
        self.assertEqual(sc["next_action"]["arguments"]["target_url"], sc["target_url"])
        self.assertIsNotNone(ctx["selected_workflow"])
        self.assertEqual(len(ctx["selected_workflow"]["candidates"]), 5)
        self.assertEqual(ctx["selected_workflow"]["candidates"][0]["status"], "PENDING")
        self.assertEqual(_counts(), (0, 0))

        # GET /api/business-logic/context read-only fallback.
        from backend.app import (
            business_logic_context_endpoint,
            workflow_list_endpoint,
        )
        api_ctx = business_logic_context_endpoint(project=self.project, budget_tokens=1500)
        self.assertEqual(api_ctx["summary"]["workflow_count"], 1)
        self.assertTrue(api_ctx["suggested_candidates"])
        self.assertEqual(_counts(), (0, 0))

        # GET /api/workflows read path returns inferred read-only workflows, no writes.
        listed = workflow_list_endpoint(project=self.project)
        self.assertEqual(listed["status"], "success")
        self.assertFalse(listed["persisted"])
        self.assertEqual(listed["source"], "inferred_read_only")
        self.assertEqual(listed["workflow_count"], 1)
        self.assertEqual(len(listed["workflows"]), 1)
        self.assertGreaterEqual(len(listed["workflows"][0]["candidates"]), 5)
        self.assertEqual(listed["workflows"][0]["candidates"][0]["status"], "PENDING")
        self.assertEqual(_counts(), (0, 0))

        # MCP focus + normal features read paths.
        from mcp_core.tools.context import proxsynth_context
        focus = json.loads(asyncio.run(proxsynth_context(
            action="features", project=self.project, focus="business_logic"
        )))
        self.assertEqual(focus["status"], "success")
        self.assertEqual(focus["budget"]["limit_tokens"], 1500)
        self.assertEqual(focus["summary"]["workflow_count"], 1)
        self.assertTrue(focus["suggested_candidates"])
        self.assertEqual(
            focus["selected_workflow"]["workflow_id"], listed["workflows"][0]["workflow_id"]
        )
        self.assertEqual(_counts(), (0, 0))
        norm = json.loads(asyncio.run(proxsynth_context(action="features", project=self.project)))
        self.assertEqual(norm["status"], "success")
        self.assertGreaterEqual(norm["workflow_count"], 1)
        self.assertEqual(norm["persisted_workflow_count"], 0)
        self.assertEqual(norm["business_logic"]["summary"]["workflow_count"], 1)
        self.assertTrue(norm["business_logic"]["suggested_candidates"])
        self.assertEqual(_counts(), (0, 0))

        # Resource read paths return inferred workflow data with zero writes.
        from mcp_core.server import build_mcp
        import mcp_core.gateway as gateway
        old_active = gateway._active_project
        old_write = gateway._active_write_project
        gateway._active_project = self.project
        gateway._active_write_project = self.project
        try:
            rm = build_mcp()._resource_manager
            wf_res = json.loads(rm._resources["resource://surface/workflows"].fn())
            self.assertEqual(wf_res["project"], self.project)
            self.assertFalse(wf_res["persisted"])
            self.assertEqual(wf_res["workflow_count"], 1)
            self.assertTrue(wf_res["workflows"][0]["candidates"])
            bl_res = json.loads(rm._resources["resource://surface/business_logic"].fn())
            self.assertEqual(bl_res["summary"]["workflow_count"], 1)
            self.assertTrue(bl_res["suggested_candidates"])
            feat_res = json.loads(rm._resources["resource://surface/features"].fn())
            self.assertGreaterEqual(feat_res["workflow_count"], 1)
            self.assertTrue(feat_res["workflows"])
            self.assertTrue(feat_res["business_logic"]["suggested_candidates"])
            self.assertEqual(_counts(), (0, 0))
        finally:
            gateway._active_project = old_active
            gateway._active_write_project = old_write

        # Explicit rebuild/sync still persists via sync_workflows.
        rebuilt = workflow_list_endpoint(project=self.project, rebuild=True)
        self.assertEqual(rebuilt["status"], "success")
        self.assertTrue(rebuilt["persisted"])
        self.assertEqual(rebuilt["source"], "persisted")
        self.assertEqual(rebuilt["workflow_count"], 1)
        self.assertEqual(_counts(), (1, 0))
        after = workflow_list_endpoint(project=self.project)
        self.assertTrue(after["persisted"])
        self.assertEqual(after["source"], "persisted")
        self.assertEqual(after["workflow_count"], 1)

    def test_fresh_inferred_workflow_detail_lookup_and_resource_template_fallback(self):
        def _counts():
            self.db.expire_all()
            return (
                self.db.query(WorkflowRecord).filter(WorkflowRecord.project == self.project).count(),
                self.db.query(GraphEdge).filter(GraphEdge.project == self.project).count(),
            )

        from backend.app import workflow_list_endpoint, workflow_detail_endpoint
        self.assertEqual(_counts(), (0, 0))
        listed = workflow_list_endpoint(project=self.project)
        self.assertFalse(listed["persisted"])
        self.assertEqual(listed["source"], "inferred_read_only")
        wf0 = listed["workflows"][0]
        wf_id = wf0["workflow_id"]
        # Inferred workflow dicts carry persisted-shape defaults.
        self.assertEqual(wf0["project"], self.project)
        self.assertEqual(wf0["observations"], [])
        self.assertTrue(wf0["candidates"])
        self.assertEqual(wf0["candidates"][0]["status"], "PENDING")

        # GET /api/workflows/{id} resolves freshly inferred ids without writing.
        detail = workflow_detail_endpoint(wf_id, project=self.project)
        self.assertEqual(detail["status"], "success")
        self.assertEqual(detail["workflow_id"], wf_id)
        self.assertEqual(detail["project"], self.project)
        self.assertEqual(detail["observations"], [])
        self.assertGreaterEqual(len(detail["candidates"]), 5)
        self.assertEqual(_counts(), (0, 0))

        # resource://workflow/{id} + resource://surface/workflows resolve inferred ids read-only.
        from mcp_core.server import build_mcp
        import mcp_core.gateway as gateway
        old_active = gateway._active_project
        old_write = gateway._active_write_project
        gateway._active_project = self.project
        gateway._active_write_project = self.project
        try:
            rm = build_mcp()._resource_manager
            wf_res = json.loads(rm._resources["resource://surface/workflows"].fn())
            self.assertFalse(wf_res["persisted"])
            self.assertEqual(wf_res["workflow_count"], 1)
            compact0 = wf_res["workflows"][0]
            self.assertEqual(compact0["project"], self.project)
            self.assertEqual(compact0["observations"], [])
            self.assertTrue(compact0["candidates"])

            tmpl = rm._templates["resource://workflow/{workflow_id}"]
            detail_res = json.loads(tmpl.fn(wf_id))
            self.assertEqual(detail_res["status"], "success")
            self.assertEqual(detail_res["workflow_id"], wf_id)
            self.assertEqual(detail_res["project"], self.project)
            self.assertEqual(detail_res["observations"], [])
            self.assertTrue(detail_res["candidates"])
            missing = json.loads(tmpl.fn("wf_missing"))
            self.assertEqual(missing["status"], "not_found")
            self.assertEqual(_counts(), (0, 0))
        finally:
            gateway._active_project = old_active
            gateway._active_write_project = old_write

        # Explicit rebuild still persists; detail/list still resolve consistently.
        rebuilt = workflow_list_endpoint(project=self.project, rebuild=True)
        self.assertTrue(rebuilt["persisted"])
        self.assertEqual(rebuilt["source"], "persisted")
        self.assertEqual(rebuilt["workflow_count"], 1)
        self.assertEqual(_counts(), (1, 0))
        detail2 = workflow_detail_endpoint(wf_id, project=self.project)
        self.assertEqual(detail2["status"], "success")
        self.assertEqual(detail2["workflow_id"], wf_id)

    def test_all_view_context_reads_concrete_project_without_cross_project_writes(self):
        from mcp_core.tools.context import proxsynth_context
        import mcp_core.gateway as gateway

        old_active = gateway._active_project
        old_write = gateway._active_write_project
        gateway._active_project = "all"
        gateway._active_write_project = "default"
        try:
            focus_data = json.loads(asyncio.run(proxsynth_context(
                action="features", project="all", focus="business_logic"
            )))
            self.assertEqual(focus_data["status"], "success")
            self.assertNotEqual(str(focus_data["project"]).lower(), "all")
            self.db.expire_all()
            self.assertEqual(
                self.db.query(WorkflowRecord).filter(WorkflowRecord.project == "all").count(), 0
            )
            self.assertEqual(
                self.db.query(WorkflowRecord).filter(WorkflowRecord.project == self.project).count(), 0
            )
            self.assertEqual(self.db.query(GraphEdge).filter(GraphEdge.project == "all").count(), 0)
            self.assertEqual(
                self.db.query(GraphEdge).filter(GraphEdge.project == self.project).count(), 0
            )

            norm_data = json.loads(asyncio.run(proxsynth_context(action="features", project="all")))
            self.assertEqual(norm_data["status"], "success")
            self.assertEqual(norm_data["project"], "all")
            self.assertEqual(norm_data["persisted_workflow_count"], 0)
            self.assertEqual(norm_data["business_logic"]["project"], focus_data["project"])
            self.db.expire_all()
            self.assertEqual(
                self.db.query(WorkflowRecord).filter(WorkflowRecord.project == "all").count(), 0
            )
            self.assertEqual(
                self.db.query(WorkflowRecord).filter(WorkflowRecord.project == self.project).count(), 0
            )
            self.assertEqual(self.db.query(GraphEdge).filter(GraphEdge.project == "all").count(), 0)
            self.assertEqual(
                self.db.query(GraphEdge).filter(GraphEdge.project == self.project).count(), 0
            )
        finally:
            gateway._active_project = old_active
            gateway._active_write_project = old_write

    def test_focus_mode_default_budget_1500_and_explicit_override(self):
        wf = self._prepare_features_and_workflows()
        from mcp_core.tools.context import proxsynth_context

        by_focus = json.loads(asyncio.run(proxsynth_context(
            action="features", project=self.project, focus="business_logic"
        )))
        self.assertEqual(by_focus["budget"]["limit_tokens"], 1500)
        by_wid = json.loads(asyncio.run(proxsynth_context(
            action="features", project=self.project, workflow_id=wf["workflow_id"]
        )))
        self.assertEqual(by_wid["budget"]["limit_tokens"], 1500)
        self.assertEqual(by_wid["selected_workflow"]["workflow_id"], wf["workflow_id"])

        for kwargs, expected in (
            ({"token_budget": 500}, 500),
            ({"token_budget": 800}, 800),
            ({"token_budget": 650}, 650),
        ):
            data = json.loads(asyncio.run(proxsynth_context(
                action="features", project=self.project, focus="business_logic", **kwargs
            )))
            self.assertEqual(data["budget"]["limit_tokens"], expected)

        norm = json.loads(asyncio.run(proxsynth_context(action="features", project=self.project)))
        self.assertEqual(norm["business_logic"]["budget"]["limit_tokens"], 500)
        norm_explicit = json.loads(asyncio.run(proxsynth_context(
            action="features", project=self.project, token_budget=700
        )))
        self.assertEqual(norm_explicit["business_logic"]["budget"]["limit_tokens"], 700)

    # ------------------------------------------------------------------ 6. MCP resources
    def test_mcp_resources_workflows_business_logic_and_graph(self):
        wf = self._prepare_features_and_workflows()
        wf_id = wf["workflow_id"]
        from mcp_core.server import build_mcp
        import mcp_core.gateway as gateway

        old_active = gateway._active_project
        old_write = gateway._active_write_project
        gateway._active_project = self.project
        gateway._active_write_project = self.project
        try:
            mcp = build_mcp()
            rm = mcp._resource_manager
            uris = {str(r.uri) for r in rm.list_resources()}
            self.assertIn("resource://surface/workflows", uris)
            self.assertIn("resource://surface/business_logic", uris)
            templates = {t.uri_template for t in rm.list_templates()}
            self.assertIn("resource://workflow/{workflow_id}", templates)

            wf_res = json.loads(rm._resources["resource://surface/workflows"].fn())
            self.assertEqual(wf_res["project"], self.project)
            self.assertEqual(wf_res["workflow_count"], 1)
            compact = wf_res["workflows"][0]
            self.assertEqual(compact["workflow_id"], wf_id)
            for key in (
                "host", "root_path", "score", "confidence", "roles", "entities",
                "state_fields", "numeric_fields", "owner_fields", "invariants",
                "steps", "candidates",
            ):
                self.assertIn(key, compact)
            self.assertLessEqual(len(compact["candidates"]), 8)

            bl_res = json.loads(rm._resources["resource://surface/business_logic"].fn())
            self.assertEqual(bl_res["status"], "success")
            self.assertEqual(bl_res["project"], self.project)
            self.assertEqual(bl_res["budget"]["limit_tokens"], 1800)
            self.assertIn("suggested_candidates", bl_res)
            self.assertIn("selected_workflow", bl_res)

            feat_res = json.loads(rm._resources["resource://surface/features"].fn())
            self.assertEqual(feat_res["status"] if "status" in feat_res else "success", "success")
            self.assertIn("features", feat_res)
            self.assertIn("feature_count", feat_res)
            self.assertIn("persisted_workflow_count", feat_res)
            self.assertGreaterEqual(feat_res["persisted_workflow_count"], 1)
            self.assertIn("business_logic", feat_res)
            self.assertEqual(feat_res["business_logic"]["status"], "success")

            asg = json.loads(rm._resources["resource://attack_surface/graph"].fn())
            self.assertIn("edges", asg)
            self.assertIn("graph_summary", asg)
            self.assertIn("node_count", asg)
            self.assertIn("edge_count", asg)
            self.assertGreaterEqual(asg["edge_count"], 1)
            self.assertTrue(any(e["relation"] == "HAS_CANDIDATE" for e in asg["edges"]))

            tmpl = rm._templates["resource://workflow/{workflow_id}"]
            wf_detail = json.loads(tmpl.fn(wf_id))
            self.assertEqual(wf_detail["workflow_id"], wf_id)
            self.assertEqual(len(wf_detail["steps"]), 3)
            self.assertIn("candidates", wf_detail)
            missing = json.loads(tmpl.fn("wf_missing"))
            self.assertEqual(missing["status"], "not_found")
            self.assertEqual(missing["workflow_id"], "wf_missing")
        finally:
            gateway._active_project = old_active
            gateway._active_write_project = old_write


    # ------------------------------------------------------------------ 8. deferred cleanup regressions
    def test_budget_defaults_and_zero_negative_clamp(self):
        wf = self._prepare_features_and_workflows()
        default_ctx = build_business_logic_context(self.project, include_graph=False)
        self.assertEqual(default_ctx["budget"]["limit_tokens"], 1500)
        none_ctx = build_business_logic_context(self.project, budget_tokens=None, include_graph=False)
        self.assertEqual(none_ctx["budget"]["limit_tokens"], 1500)
        self.assertEqual(none_ctx["selected_workflow"]["workflow_id"], wf["workflow_id"])
        zero_ctx = build_business_logic_context(self.project, budget_tokens=0, include_graph=False)
        self.assertEqual(zero_ctx["budget"]["limit_tokens"], 200)
        neg_ctx = build_business_logic_context(self.project, budget_tokens=-50, include_graph=False)
        self.assertEqual(neg_ctx["budget"]["limit_tokens"], 200)

    def test_unknown_workflow_id_returns_not_found_without_other_candidates(self):
        wf = self._prepare_features_and_workflows()
        ctx = build_business_logic_context(self.project, workflow_id="wf_unknown_xyz", budget_tokens=800)
        self.assertEqual(ctx["status"], "not_found")
        self.assertIsNone(ctx["selected_workflow"])
        self.assertEqual(ctx["suggested_candidates"], [])
        self.assertEqual(ctx["next_actions"], [])
        self.assertEqual(ctx["budget"]["limit_tokens"], 800)
        # Matched feature_key/url selects feature mode; unmatched never falls back to ranked.
        by_fk = build_business_logic_context(self.project, feature_key="POST:/api/orders/{id}/approve")
        self.assertEqual(by_fk["status"], "success")
        self.assertEqual(by_fk["selected_workflow"]["workflow_id"], wf["workflow_id"])
        for label, kwargs in (
            ("feature_key", {"feature_key": "POST:/api/nope"}),
            ("url", {"url": f"https://{self.host}/api/does-not-exist"}),
        ):
            with self.subTest(unmatched=label):
                unknown = build_business_logic_context(
                    self.project, include_graph=False, **kwargs
                )
                self.assertEqual(unknown["status"], "success")
                self.assertEqual(unknown["mode"], "feature")
                self.assertIsNone(unknown["selected_workflow"])
                self.assertEqual(unknown["suggested_candidates"], [])
                self.assertEqual(unknown["known_outcomes"], [])
                self.assertEqual(unknown["next_actions"], [])
                self.assertEqual(unknown["summary"]["candidate_count"], 0)
                self.assertIsNone(unknown["summary"]["selected_workflow_id"])

    def test_trim_one_refreshes_neighborhood_counts_and_keeps_zero_shape(self):
        from backend.business_logic_context import _trim_one
        nodes = [{"id": f"feature:/api/n{i}", "type": "feature", "label": f"n{i}"} for i in range(12)]
        edges = [
            {"source": f"feature:/api/n{i % 12}", "target": f"feature:/api/n{(i + 1) % 12}",
             "relation": "TRANSITIONS_TO", "confidence": 0.75, "metadata": {}}
            for i in range(25)
        ]
        out = {
            "selected_workflow": None,
            "feature_neighborhood": {
                "node_key": "feature:/api/n0",
                "nodes": list(nodes),
                "edges": list(edges),
                "node_count": len(nodes),
                "edge_count": len(edges),
            },
        }
        def _assert_shape(nb):
            self.assertIsInstance(nb, dict)
            self.assertIsInstance(nb.get("nodes"), list)
            self.assertIsInstance(nb.get("edges"), list)
            self.assertEqual(nb["node_count"], len(nb["nodes"]))
            self.assertEqual(nb["edge_count"], len(nb["edges"]))
            node_ids = {n.get("id") for n in nb["nodes"] if isinstance(n, dict)}
            for edge in nb["edges"]:
                self.assertIn(edge.get("source"), node_ids)
                self.assertIn(edge.get("target"), node_ids)

        self.assertTrue(_trim_one(out))
        nb = out["feature_neighborhood"]
        self.assertEqual(len(nb["edges"]), 10)
        self.assertEqual(nb["edge_count"], 10)
        self.assertEqual(nb["node_count"], len(nb["nodes"]))
        _assert_shape(nb)
        guard = 0
        while _trim_one(out) and guard < 100:
            nb = out["feature_neighborhood"]
            _assert_shape(nb)
            guard += 1
        self.assertLess(guard, 100)
        nb = out["feature_neighborhood"]
        _assert_shape(nb)
        self.assertEqual(nb["nodes"], [])
        self.assertEqual(nb["edges"], [])
        self.assertEqual(nb["node_count"], 0)
        self.assertEqual(nb["edge_count"], 0)

    def test_trim_one_node_trim_drops_dangling_edges(self):
        from backend.business_logic_context import _trim_one
        nodes = [{"id": f"feature:/api/n{i}", "type": "feature", "label": f"n{i}"} for i in range(12)]
        # Edges touch only late nodes so trimming nodes 8..11 must drop dangling edges.
        edges = [
            {"source": "feature:/api/n8", "target": "feature:/api/n9",
             "relation": "TRANSITIONS_TO", "confidence": 0.75, "metadata": {}},
            {"source": "feature:/api/n9", "target": "feature:/api/n10",
             "relation": "TRANSITIONS_TO", "confidence": 0.75, "metadata": {}},
            {"source": "feature:/api/n0", "target": "feature:/api/n1",
             "relation": "TRANSITIONS_TO", "confidence": 0.75, "metadata": {}},
            {"source": "feature:/api/n1", "target": "feature:/api/n2",
             "relation": "TRANSITIONS_TO", "confidence": 0.75, "metadata": {}},
        ]
        out = {
            "selected_workflow": None,
            "feature_neighborhood": {
                "node_key": "feature:/api/n0",
                "nodes": list(nodes),
                "edges": list(edges),
                "node_count": len(nodes),
                "edge_count": len(edges),
            },
        }
        self.assertTrue(_trim_one(out))
        nb = out["feature_neighborhood"]
        self.assertEqual(len(nb["nodes"]), 8)
        node_ids = {n["id"] for n in nb["nodes"]}
        self.assertEqual(
            {(e["source"], e["target"]) for e in nb["edges"]},
            {
                ("feature:/api/n0", "feature:/api/n1"),
                ("feature:/api/n1", "feature:/api/n2"),
            },
        )
        self.assertEqual(nb["node_count"], 8)
        self.assertEqual(nb["edge_count"], 2)
        for edge in nb["edges"]:
            self.assertIn(edge["source"], node_ids)
            self.assertIn(edge["target"], node_ids)

    def test_feature_neighborhood_error_and_empty_keep_stable_shape(self):
        from backend.business_logic_context import _feature_neighborhood

        empty = _feature_neighborhood(self.project, "")
        self.assertEqual(empty.get("nodes"), [])
        self.assertEqual(empty.get("edges"), [])
        self.assertEqual(empty.get("node_count"), 0)
        self.assertEqual(empty.get("edge_count"), 0)

        wf = self._prepare_features_and_workflows()
        with patch(
            "backend.business_logic_context.graph_store.workflow_key",
            side_effect=RuntimeError("neighborhood boom"),
        ):
            failed = _feature_neighborhood(
                self.project, "POST:/api/orders/{id}/approve", workflows=[wf],
            )
        self.assertEqual(failed.get("status"), "error")
        self.assertIn("neighborhood boom", failed.get("error", ""))
        self.assertEqual(failed.get("node_key"), "feature:POST:/api/orders/{id}/approve")
        self.assertEqual(failed.get("nodes"), [])
        self.assertEqual(failed.get("edges"), [])
        self.assertEqual(failed.get("node_count"), 0)
        self.assertEqual(failed.get("edge_count"), 0)

    def test_workflow_list_rebuild_sync_error_returns_explicit_error(self):
        from backend.app import workflow_list_endpoint

        with patch(
            "backend.workflow_inferer.sync_workflows",
            return_value={"status": "error", "project": self.project, "error": "sync exploded"},
        ):
            res = workflow_list_endpoint(project=self.project, rebuild=True)
        self.assertEqual(res["status"], "error")
        self.assertEqual(res["project"], self.project)
        self.assertEqual(res["error"], "sync exploded")
        self.assertEqual(res["source"], "error")
        self.assertFalse(res["persisted"])
        self.assertEqual(res["workflow_count"], 0)
        self.assertEqual(res["workflows"], [])

        with patch(
            "backend.workflow_inferer.sync_workflows",
            return_value={"status": "error", "project": self.project},
        ):
            res_no_msg = workflow_list_endpoint(project=self.project, rebuild=False)
            res_fallback = workflow_list_endpoint(project=self.project, rebuild=True)
        self.assertEqual(res_no_msg["status"], "success")
        self.assertEqual(res_fallback["status"], "error")
        self.assertEqual(res_fallback["error"], "WORKFLOW_SYNC_FAILED")
        self.assertEqual(res_fallback["workflows"], [])

        # Graceful: normal read path still works after a failed rebuild.
        after = workflow_list_endpoint(project=self.project)
        self.assertEqual(after["status"], "success")

    def test_surface_workflows_resource_caps_top_workflows_steps_candidates_observations(self):
        steps = [
            {"name": f"step{j}", "method": "POST", "path": f"/api/cap/{j}",
             "feature_key": f"POST:/api/cap/{j}", "status_code": 200}
            for j in range(12)
        ]
        observations = [
            {"mutation": "m0", "verdict": "REFUTED", "bypass": False,
             "reason": f"obs{i}", "evidence_id": f"ev{i}", "finding_id": None,
             "tested_at": "2026-01-01T00:00:00",
             "details": {"blob": "CAP_DETAILS_MARKER" + ("x" * 500)}}
            for i in range(5)
        ]
        for i in range(30):
            candidates = [
                {"candidate_id": f"wf_cap_{i:02d}:m{j}", "workflow_id": f"wf_cap_{i:02d}",
                 "mutation": f"m{j}", "title": f"m{j}", "severity": "MEDIUM",
                 "priority": 50, "status": "PENDING", "invariant": "inv"}
                for j in range(12)
            ]
            self.db.add(WorkflowRecord(
                project=self.project,
                workflow_id=f"wf_cap_{i:02d}",
                host=self.host,
                root_path=f"/api/cap{i}",
                name=f"Cap {i}",
                steps_json=json.dumps(steps),
                roles_json=json.dumps(["admin_agent"]),
                entities_json=json.dumps(["cap"]),
                state_fields_json="[]",
                numeric_fields_json="[]",
                owner_fields_json="[]",
                invariants_json=json.dumps([
                    {"id": "inv", "check": "amount >= 0", "mutation_hint": "tamper_amount"}
                ]),
                candidates_json=json.dumps(candidates),
                observations_json=json.dumps(observations),
                confidence="MEDIUM",
                source="TRAFFIC",
                score=100 + i,
            ))
        self.db.commit()

        from mcp_core.server import build_mcp
        import mcp_core.gateway as gateway
        old_active = gateway._active_project
        old_write = gateway._active_write_project
        gateway._active_project = self.project
        gateway._active_write_project = self.project
        try:
            rm = build_mcp()._resource_manager
            raw = rm._resources["resource://surface/workflows"].fn()
            self.assertNotIn("CAP_DETAILS_MARKER", raw)
            res = json.loads(raw)
        finally:
            gateway._active_project = old_active
            gateway._active_write_project = old_write

        self.assertEqual(res["project"], self.project)
        self.assertTrue(res["persisted"])
        self.assertEqual(res["workflow_count"], 30)
        self.assertEqual(len(res["workflows"]), 25)
        scores = [w["score"] for w in res["workflows"]]
        self.assertEqual(scores, sorted(scores, reverse=True))
        self.assertEqual(res["workflows"][0]["workflow_id"], "wf_cap_29")
        self.assertEqual(res["workflows"][-1]["workflow_id"], "wf_cap_05")
        for wf in res["workflows"]:
            self.assertLessEqual(len(wf["steps"]), 10)
            self.assertLessEqual(len(wf["candidates"]), 8)
            self.assertLessEqual(len(wf["observations"]), 3)
            self.assertTrue(wf["observations"])
            for obs in wf["observations"]:
                self.assertNotIn("details", obs)
                self.assertIn("evidence_id", obs)

    def test_mixed_persisted_and_inferred_lookup_read_only(self):
        from backend.business_logic_context import get_workflow_read_only
        from backend.workflow_inferer import infer_workflow_state_machine
        self._prepare_features_and_workflows()
        self._add_log(
            "POST", "/api/refunds", agent_id="admin_agent",
            request_body='{"amount": 5, "status": "requested"}',
        )
        self._add_log(
            "POST", "/api/refunds/1/refund", agent_id="admin_agent",
            request_body='{"amount": 5, "status": "refunded"}',
        )
        self.db.commit()
        inferred = infer_workflow_state_machine(project=self.project)
        refund_ids = [w["workflow_id"] for w in inferred["workflows"] if "refund" in w["workflow_id"]]
        self.assertEqual(len(refund_ids), 1)
        refund_id = refund_ids[0]

        def _counts():
            self.db.expire_all()
            return (
                self.db.query(WorkflowRecord).filter(WorkflowRecord.project == self.project).count(),
                self.db.query(GraphEdge).filter(GraphEdge.project == self.project).count(),
            )

        before = _counts()
        self.assertEqual(before[0], 1)
        # Only persisted workflows are in list_workflows; inferred id still resolves.
        from backend.workflow_inferer import list_workflows
        self.assertEqual([w["workflow_id"] for w in list_workflows(self.project)],
                         [f"wf_{self.host}_api_orders"])
        resolved = get_workflow_read_only(self.project, refund_id)
        self.assertIsNotNone(resolved)
        self.assertEqual(resolved["workflow_id"], refund_id)
        self.assertTrue(resolved["candidates"])
        ctx = build_business_logic_context(self.project, workflow_id=refund_id, budget_tokens=1500)
        self.assertEqual(ctx["status"], "success")
        self.assertEqual(ctx["selected_workflow"]["workflow_id"], refund_id)
        self.assertEqual(_counts(), before)

    def test_host_and_feature_key_selection_in_context_and_mcp_tools(self):
        from mcp_core.tools.enhancements import get_feature_graph_tool
        from mcp_core.tools.context import proxsynth_context
        self._prepare_features_and_workflows()
        alt_host = "alt.wfg.local"
        self._add_log(
            "POST", "/api/cart", agent_id="alt_agent", host=alt_host,
            request_body='{"amount": 20, "status": "open"}',
        )
        self._add_log(
            "POST", "/api/cart/1/checkout", agent_id="alt_agent", host=alt_host,
            request_body='{"amount": 20, "status": "paid"}',
        )
        self.db.commit()
        synced = sync_workflows(self.project)
        self.assertEqual(synced["workflow_count"], 2)
        alt_id = f"wf_{alt_host}_api_cart"
        orders_id = f"wf_{self.host}_api_orders"
        alt_fk = "POST:/api/cart/{id}/checkout"

        by_host = build_business_logic_context(self.project, host=alt_host, budget_tokens=2500)
        self.assertEqual(by_host["status"], "success")
        self.assertEqual(by_host["selected_workflow"]["workflow_id"], alt_id)
        self.assertTrue(all(c["workflow_id"] == alt_id for c in by_host["suggested_candidates"]))

        by_host_fk = build_business_logic_context(
            self.project, host=alt_host, feature_key=alt_fk, budget_tokens=2500
        )
        self.assertEqual(by_host_fk["mode"], "feature")
        self.assertEqual(by_host_fk["selected_workflow"]["workflow_id"], alt_id)
        # workflow_id takes precedence over host filtering.
        precedence = build_business_logic_context(
            self.project, workflow_id=orders_id, host=alt_host, budget_tokens=2500
        )
        self.assertEqual(precedence["selected_workflow"]["workflow_id"], orders_id)

        tool_fk = json.loads(asyncio.run(get_feature_graph_tool(
            project=self.project, focus="business_logic", feature_key=alt_fk, budget_tokens=800
        )))
        self.assertEqual(tool_fk["status"], "success")
        self.assertEqual(tool_fk["mode"], "feature")
        self.assertEqual(tool_fk["selected_workflow"]["workflow_id"], alt_id)
        tool_host = json.loads(asyncio.run(get_feature_graph_tool(
            project=self.project, focus="business_logic", host=alt_host, budget_tokens=800
        )))
        self.assertEqual(tool_host["selected_workflow"]["workflow_id"], alt_id)

        ctx_fk = json.loads(asyncio.run(proxsynth_context(
            action="features", project=self.project, focus="business_logic",
            feature_key=alt_fk, host=alt_host, token_budget=800,
        )))
        self.assertEqual(ctx_fk["mode"], "feature")
        self.assertEqual(ctx_fk["selected_workflow"]["workflow_id"], alt_id)
        # feature:-prefixed key matches the same workflow through MCP focus.
        ctx_prefixed = json.loads(asyncio.run(proxsynth_context(
            action="features", project=self.project, focus="business_logic",
            feature_key=f"feature:{alt_fk}", host=alt_host, token_budget=800,
        )))
        self.assertEqual(ctx_prefixed["mode"], "feature")
        self.assertEqual(ctx_prefixed["selected_workflow"]["workflow_id"], alt_id)

        # Unmatched feature_key through MCP focus tool returns explicit empty feature context.
        empty_ctx = json.loads(asyncio.run(proxsynth_context(
            action="features", project=self.project, focus="business_logic",
            feature_key="POST:/api/nope", token_budget=800,
        )))
        self.assertEqual(empty_ctx["status"], "success")
        self.assertEqual(empty_ctx["mode"], "feature")
        self.assertIsNone(empty_ctx["selected_workflow"])
        self.assertEqual(empty_ctx["suggested_candidates"], [])
        self.assertEqual(empty_ctx["known_outcomes"], [])
        self.assertEqual(empty_ctx["next_actions"], [])

        # Unmatched feature_key through get_feature_graph focus also returns empty.
        empty_tool = json.loads(asyncio.run(get_feature_graph_tool(
            project=self.project, focus="business_logic",
            feature_key="POST:/api/nope", budget_tokens=800,
        )))
        self.assertEqual(empty_tool["status"], "success")
        self.assertEqual(empty_tool["mode"], "feature")
        self.assertIsNone(empty_tool["selected_workflow"])
        self.assertEqual(empty_tool["suggested_candidates"], [])
        self.assertEqual(empty_tool["known_outcomes"], [])
        self.assertEqual(empty_tool["next_actions"], [])

        # Feature-audit worker hint uses the same empty feature-mode context.
        from backend.engagement_orchestrator import _execute_task

        async def _fake_audit_intent_router(*args, **kwargs):
            return {"status": "done", "engine": "stub", "findings": []}

        with patch("backend.cognitive_hexagon.audit_intent_router", new=_fake_audit_intent_router):
            hint = asyncio.run(_execute_task({
                "task_id": "t_feature_hint",
                "project": self.project,
                "role": "feature_audit",
                "inputs": {
                    "feature_key": "POST:/api/nope",
                    "url": f"https://{alt_host}/api/nope",
                },
            }, self.project))
        self.assertEqual(hint["status"], "DONE")
        bl_hint = hint.get("business_logic")
        self.assertIsInstance(bl_hint, dict)
        self.assertEqual(bl_hint["mode"], "feature")
        self.assertIsNone(bl_hint["selected_workflow"])
        self.assertEqual(bl_hint["suggested_candidates"], [])
        self.assertEqual(bl_hint["known_outcomes"], [])
        self.assertEqual(bl_hint["next_actions"], [])
        # Docstring documents focus/workflow_id/feature_key + budget default behavior.
        doc = proxsynth_context.__doc__ or ""
        for token in ("workflow_id", "focus", "feature_key", "1500", "200", "not_found"):
            self.assertIn(token, doc)

    def test_resource_payload_compaction_and_all_view_business_logic_project(self):
        from backend.business_logic_context import summarize_for_context
        wf = self._prepare_features_and_workflows()
        self.assertGreaterEqual(len(wf["candidates"]), 5)
        record_workflow_observation(self.project, wf["workflow_id"], "skip_verification", {
            "verdict": "BYPASS_CONFIRMED", "bypass": True, "reason": "detail test",
            "evidence_id": "ev-compact", "finding_id": 5,
            "details": {"blob": "BULK_DETAILS_MARKER_SINGLE", "steps": [{"feature_key": "POST:/x"}]},
        })
        self.db.commit()
        for i in range(11):
            steps = [
                {"step_name": f"s{j}", "name": f"s{j}", "method": "POST",
                 "path": f"/api/bulk{i}/{j}", "feature_key": f"POST:/api/bulk{i}/{j}",
                 "actor": "admin_agent", "status_code": 200}
                for j in range(12)
            ]
            cands = [
                {"candidate_id": f"wf_bulk_{i}:m{j}", "workflow_id": f"wf_bulk_{i}",
                 "mutation": f"m{j}", "title": f"m{j}", "severity": "MEDIUM",
                 "priority": 50, "status": "PENDING"}
                for j in range(12)
            ]
            obs = [{
                "mutation": "m0", "verdict": "REFUTED", "bypass": False,
                "evidence_id": "ev-bulk", "finding_id": None, "tested_at": "2026-01-01T00:00:00",
                "details": {"blob": "BULK_DETAILS_MARKER_" + ("x" * 1000)},
            }]
            self.db.add(WorkflowRecord(
                project=self.project,
                workflow_id=f"wf_bulk_{i}",
                host=self.host,
                root_path=f"/api/bulk{i}",
                name=f"Bulk {i}",
                steps_json=json.dumps(steps),
                roles_json=json.dumps(["admin_agent"]),
                entities_json=json.dumps(["bulk"]),
                state_fields_json="[]",
                numeric_fields_json="[]",
                owner_fields_json="[]",
                invariants_json="[]",
                candidates_json=json.dumps(cands),
                observations_json=json.dumps(obs),
                confidence="MEDIUM",
                source="TRAFFIC",
                score=10 + i,
            ))
        self.db.commit()

        from mcp_core.server import build_mcp
        import mcp_core.gateway as gateway
        old_active = gateway._active_project
        old_write = gateway._active_write_project
        gateway._active_project = self.project
        gateway._active_write_project = self.project
        try:
            rm = build_mcp()._resource_manager
            raw_feat = rm._resources["resource://surface/features"].fn()
            self.assertNotIn("BULK_DETAILS_MARKER", raw_feat)
            feat_res = json.loads(raw_feat)
            self.assertIn("business_logic_project", feat_res)
            self.assertEqual(feat_res["business_logic_project"], self.project)
            self.assertGreaterEqual(feat_res["persisted_workflow_count"], 12)
            self.assertLessEqual(len(feat_res["persisted_workflows"]), 10)
            for pw in feat_res["persisted_workflows"]:
                self.assertLessEqual(len(pw.get("steps") or []), 10)
                self.assertLessEqual(len(pw.get("candidates") or []), 5)
                for obs in pw.get("observations") or []:
                    self.assertNotIn("details", obs)
            # Non-bulk workflow observation is projected compactly with key fields.
            orders_compact = next(
                (pw for pw in feat_res["persisted_workflows"]
                 if pw["workflow_id"] == wf["workflow_id"]),
                None,
            )
            self.assertIsNotNone(orders_compact)
            obs0 = orders_compact["observations"][-1]
            for key in ("mutation", "verdict", "evidence_id", "finding_id", "tested_at"):
                self.assertIn(key, obs0)
            self.assertNotIn("details", obs0)

            raw_wf = rm._resources["resource://surface/workflows"].fn()
            self.assertNotIn("BULK_DETAILS_MARKER", raw_wf)
            summarized = summarize_for_context(
                {"workflow_id": "wf_x", "observations": [{
                    "mutation": "m", "verdict": "REFUTED", "evidence_id": "e",
                    "finding_id": 1, "tested_at": "t", "details": {"secret_blob": "x" * 500},
                }]},
                max_candidates=8,
            )
            self.assertNotIn("details", summarized["observations"][0])
            self.assertEqual(summarized["observations"][0]["evidence_id"], "e")

            # All-view: top-level project stays "all" while concrete project is surfaced explicitly.
            self.db.add(WorkflowRecord(
                project=self.project, workflow_id="wf_ctx_dummy", host=self.host,
                root_path="/api/dummy", name="Dummy", score=1,
            ))
            self.db.commit()
            gateway._active_project = "all"
            gateway._active_write_project = self.project
            raw_all = rm._resources["resource://surface/features"].fn()
            all_res = json.loads(raw_all)
            self.assertEqual(all_res["project"], "all")
            self.assertEqual(all_res["business_logic_project"], self.project)
            self.assertIn("persisted_workflows", all_res)
            self.assertEqual(all_res["business_logic"]["project"], self.project)
            self.db.expire_all()
            self.assertEqual(
                self.db.query(WorkflowRecord).filter(WorkflowRecord.project == "all").count(), 0
            )
        finally:
            gateway._active_project = old_active
            gateway._active_write_project = old_write

    def test_rebuild_with_no_workflows_uses_consistent_none_label(self):
        from backend.app import workflow_list_endpoint
        empty_proj = f"test_wfg_empty_{uuid.uuid4().hex[:8]}"
        try:
            res = workflow_list_endpoint(project=empty_proj, rebuild=True)
            self.assertEqual(res["status"], "success")
            self.assertFalse(res["persisted"])
            self.assertEqual(res["source"], "none")
            self.assertEqual(res["workflow_count"], 0)
            self.assertEqual(res["workflows"], [])
        finally:
            self.db.query(WorkflowRecord).filter(WorkflowRecord.project == empty_proj).delete(
                synchronize_session=False
            )
            self.db.query(HttpLog).filter(HttpLog.project == empty_proj).delete(
                synchronize_session=False
            )
            self.db.query(GraphEdge).filter(GraphEdge.project == empty_proj).delete(
                synchronize_session=False
            )
            self.db.commit()


if __name__ == "__main__":
    unittest.main()
