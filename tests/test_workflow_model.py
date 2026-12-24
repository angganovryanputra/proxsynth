import json
import unittest
import uuid
from datetime import datetime

from backend.database import (
    SessionLocal,
    init_db,
    WorkflowRecord,
    FeatureNode,
    FeatureEdge,
    HttpLog,
    TargetAsset,
    TargetEndpoint,
    Finding,
    EvidenceRecord,
)
from backend.feature_graph_builder import build_feature_graph
from backend.workflow_inferer import (
    infer_workflow_from_logs,
    infer_workflow_state_machine,
    sync_workflows,
    list_workflows,
    get_workflow,
    ensure_workflows,
    record_workflow_observation,
    _classify_field_name,
    _classify_fields,
)


class _DummyLog:
    def __init__(self, method, url, path, host="dummy.wfmodel.local", status_code=200, **extra):
        self.method = method
        self.url = url
        self.path = path
        self.host = host
        self.status_code = status_code
        for key, value in extra.items():
            setattr(self, key, value)


class TestWorkflowModel(unittest.TestCase):
    def setUp(self):
        init_db()
        self.db = SessionLocal()
        self.project = f"test_wf_model_{uuid.uuid4().hex[:12]}"
        self.host = "api.wfmodel.local"
        self._cleanup()

    def tearDown(self):
        self._cleanup()
        self.db.close()

    def _cleanup(self):
        log_ids = [r[0] for r in self.db.query(HttpLog.id).filter(HttpLog.project == self.project).all()]
        if log_ids:
            self.db.query(Finding).filter(Finding.log_id.in_(log_ids)).delete(synchronize_session=False)
        self.db.query(Finding).filter(Finding.project == self.project).delete(synchronize_session=False)
        self.db.query(EvidenceRecord).filter(EvidenceRecord.project == self.project).delete(synchronize_session=False)
        self.db.query(WorkflowRecord).filter(WorkflowRecord.project == self.project).delete(synchronize_session=False)
        self.db.query(FeatureEdge).filter(FeatureEdge.project == self.project).delete(synchronize_session=False)
        self.db.query(FeatureNode).filter(FeatureNode.project == self.project).delete(synchronize_session=False)
        self.db.query(HttpLog).filter(HttpLog.project == self.project).delete(synchronize_session=False)
        asset_ids = [a.id for a in self.db.query(TargetAsset).filter(TargetAsset.project == self.project).all()]
        if asset_ids:
            self.db.query(TargetEndpoint).filter(TargetEndpoint.asset_id.in_(asset_ids)).delete(synchronize_session=False)
            self.db.query(TargetAsset).filter(TargetAsset.id.in_(asset_ids)).delete(synchronize_session=False)
        self.db.commit()
        self.db.expire_all()

    def _add_log(self, method, path, agent_id="primary_agent", query="", request_body="",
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
        )
        self.db.add(log)
        return log

    def _seed_basic_workflow(self):
        self._add_log("POST", "/api/orders", request_body='{"amount": 50, "status": "new"}')
        self._add_log("POST", "/api/orders/1/approve", request_body='{"status": "approved", "owner_id": 3}')
        self.db.commit()

    def test_sync_workflows_from_logs_enriches_model(self):
        self._add_log(
            "POST", "/api/orders", query="amount=100&status=approved",
            request_body='{"owner_id": 7, "amount": 100, "status": "approved"}',
            response_body='{"id": 42, "status": "approved", "total": 100}',
            request_headers='{"Authorization": "Bearer tok"}', status_code=201,
        )
        self._add_log(
            "POST", "/api/orders/1/approve",
            request_body="amount=100&status=approved&owner_id=5",
            response_body='{"id": 1, "status": "approved"}',
        )
        self._add_log(
            "POST", "/api/orders/1/pay",
            request_body='{"amount": 100, "owner_id": 5}',
            response_body='{"status": "paid", "amount": 100}',
        )
        self.db.commit()

        res = sync_workflows(project=self.project)
        self.assertEqual(res["status"], "success")
        self.assertEqual(res["project"], self.project)
        self.assertEqual(res["created"], 1)
        self.assertEqual(res["updated"], 0)
        self.assertEqual(res["removed"], 0)
        self.assertEqual(res["workflow_count"], 1)
        self.assertGreaterEqual(res["candidate_count"], 5)

        wf = res["workflows"][0]
        self.assertEqual(wf["workflow_id"], f"wf_{self.host}_api_orders")
        self.assertEqual(wf["source"], "TRAFFIC")
        self.assertGreater(wf["score"], 0)
        self.assertLessEqual(wf["score"], 100)
        self.assertEqual(wf["actors"], ["primary_agent"])
        self.assertIn("primary_agent", wf["roles"])
        self.assertIn("authenticated", wf["roles"])
        self.assertIn("order", wf["entities"])
        self.assertIn("status", wf["state_fields"])
        self.assertIn("amount", wf["numeric_fields"])
        self.assertIn("owner_id", wf["owner_fields"])

        step_keys = [s["feature_key"] for s in wf["steps"]]
        self.assertEqual(step_keys, [
            "POST:/api/orders",
            "POST:/api/orders/{id}/approve",
            "POST:/api/orders/{id}/pay",
        ])
        for step in wf["steps"]:
            self.assertIn("actor", step)
            self.assertIn("status_code", step)
            self.assertIn("state_fields", step)
            self.assertIn("numeric_fields", step)
            self.assertIn("owner_fields", step)
        self.assertIn("status", wf["steps"][0]["state_fields"])
        self.assertIn("amount", wf["steps"][0]["numeric_fields"])
        self.assertIn("owner_id", wf["steps"][0]["owner_fields"])

        inv_ids = {i["id"] for i in wf["invariants"]}
        self.assertTrue({
            "approval_requires_approver",
            "non_negative_amount",
            "owner_isolation",
            "transition_order",
            "terminal_idempotency",
        } <= inv_ids)
        for inv in wf["invariants"]:
            self.assertTrue({"id", "check", "description", "mutation_hint"} <= set(inv.keys()))
            self.assertIn(inv["mutation_hint"], {
                "skip_verification", "tamper_amount", "swap_identity",
                "parallel_state_change", "replay_final_step",
            })

        cands = wf["candidates"]
        self.assertEqual(len(cands), 5)
        self.assertEqual({c["mutation"] for c in cands}, {
            "skip_verification", "tamper_amount", "replay_final_step",
            "swap_identity", "parallel_state_change",
        })
        expected_invariants = {
            "skip_verification": "approval_requires_approver",
            "tamper_amount": "non_negative_amount",
            "swap_identity": "owner_isolation",
            "parallel_state_change": "transition_order",
            "replay_final_step": "terminal_idempotency",
        }
        for cand in cands:
            self.assertEqual(cand["candidate_id"], f"{wf['workflow_id']}:{cand['mutation']}")
            self.assertIn(cand["severity"], {"LOW", "MEDIUM", "HIGH", "CRITICAL"})
            self.assertGreaterEqual(cand["priority"], 0)
            self.assertLessEqual(cand["priority"], 100)
            self.assertEqual(cand["status"], "PENDING")
            self.assertEqual(cand["target_url"], wf["steps"][-1]["url"])
            self.assertEqual(cand["feature_key"], wf["steps"][-1]["feature_key"])
            self.assertEqual(cand["invariant"], expected_invariants[cand["mutation"]])

        stored = list_workflows(self.project)
        self.assertEqual(len(stored), 1)
        self.assertEqual(stored[0]["workflow_id"], wf["workflow_id"])
        fetched = get_workflow(self.project, wf["workflow_id"])
        self.assertIsNotNone(fetched)
        self.assertEqual(fetched["steps"][0]["feature_key"], "POST:/api/orders")
        self.assertEqual(fetched["observations"], [])
        self.assertIsNone(get_workflow(self.project, "wf_missing"))

    def test_sync_is_idempotent_and_preserves_observations(self):
        self._seed_basic_workflow()

        first = sync_workflows(self.project)
        self.assertEqual(first["created"], 1)
        self.assertEqual(first["updated"], 0)
        wf_id = first["workflows"][0]["workflow_id"]

        second = sync_workflows(self.project)
        self.assertEqual(second["created"], 0)
        self.assertEqual(second["updated"], 1)
        self.assertEqual(second["removed"], 0)
        self.assertEqual(second["workflow_count"], 1)
        self.assertEqual(
            self.db.query(WorkflowRecord).filter(WorkflowRecord.project == self.project).count(), 1
        )

        updated = record_workflow_observation(self.project, wf_id, "skip_verification", {
            "verdict": "BYPASS_CONFIRMED",
            "bypass": True,
            "reason": "called final transition directly",
            "evidence_id": "ev-100",
            "finding_id": 77,
            "campaign_id": "cmp-1",
        })
        self.assertIsNotNone(updated)
        self.assertEqual(len(updated["observations"]), 1)

        third = sync_workflows(self.project)
        self.assertEqual(third["created"], 0)
        self.assertEqual(third["updated"], 1)
        self.assertEqual(third["removed"], 0)
        wf = third["workflows"][0]
        cand = next(c for c in wf["candidates"] if c["mutation"] == "skip_verification")
        self.assertEqual(cand["status"], "CONFIRMED")
        self.assertEqual(cand["attempts"], 1)
        self.assertEqual(cand["evidence_id"], "ev-100")
        self.assertEqual(cand["finding_id"], 77)
        self.assertEqual(cand["verdict"], "BYPASS_CONFIRMED")
        self.assertTrue(cand["bypass"])
        self.assertTrue(cand["last_tested_at"])
        other = next(c for c in wf["candidates"] if c["mutation"] == "tamper_amount")
        self.assertEqual(other["status"], "PENDING")
        self.assertEqual(other["attempts"], 0)
        self.assertEqual(len(wf["observations"]), 1)
        self.assertEqual(wf["observations"][0]["mutation"], "skip_verification")

        # Explicit refuted bypass=False also survives a re-sync merge.
        record_workflow_observation(self.project, wf_id, "tamper_amount", {
            "verdict": "FALSE_POSITIVE",
            "bypass": False,
            "reason": "server validated amount",
            "evidence_id": "ev-101",
        })
        fourth = sync_workflows(self.project)
        wf4 = fourth["workflows"][0]
        tampered = next(c for c in wf4["candidates"] if c["mutation"] == "tamper_amount")
        self.assertEqual(tampered["status"], "REFUTED")
        self.assertEqual(tampered["verdict"], "FALSE_POSITIVE")
        self.assertFalse(tampered["bypass"])
        self.assertEqual(tampered["evidence_id"], "ev-101")

    def test_record_workflow_observation_updates_candidates_and_observations(self):
        self._seed_basic_workflow()
        wf_id = sync_workflows(self.project)["workflows"][0]["workflow_id"]

        res = record_workflow_observation(self.project, wf_id, "tamper_amount", {
            "verdict": "BYPASS_CONFIRMED",
            "bypass": True,
            "reason": "negative amount accepted",
            "evidence_id": "ev-9",
            "finding_id": 11,
            "campaign_id": "c-2",
            "invariants_checked": ["non_negative_amount"],
            "details": {"delta": -50},
        })
        self.assertIsNotNone(res)
        self.assertEqual(res["workflow_id"], wf_id)
        cand = next(c for c in res["candidates"] if c["mutation"] == "tamper_amount")
        self.assertEqual(cand["status"], "CONFIRMED")
        self.assertEqual(cand["verdict"], "BYPASS_CONFIRMED")
        self.assertTrue(cand["bypass"])
        self.assertEqual(cand["evidence_id"], "ev-9")
        self.assertEqual(cand["finding_id"], 11)
        self.assertEqual(cand["attempts"], 1)
        self.assertTrue(cand["last_tested_at"])
        datetime.fromisoformat(cand["last_tested_at"])
        self.assertEqual(len(res["observations"]), 1)
        obs = res["observations"][-1]
        self.assertTrue({
            "mutation", "verdict", "bypass", "reason", "evidence_id", "finding_id",
            "campaign_id", "tested_at", "invariants_checked", "details",
        } <= set(obs.keys()))
        self.assertEqual(obs["mutation"], "tamper_amount")
        self.assertEqual(obs["verdict"], "BYPASS_CONFIRMED")
        self.assertTrue(obs["bypass"])
        self.assertEqual(obs["reason"], "negative amount accepted")
        self.assertEqual(obs["campaign_id"], "c-2")
        self.assertEqual(obs["invariants_checked"], ["non_negative_amount"])
        self.assertEqual(obs["details"], {"delta": -50})
        datetime.fromisoformat(obs["tested_at"])

        # Candidate addressed by candidate_id, refuted via NOT_VULNERABLE + bypass False
        res2 = record_workflow_observation(self.project, wf_id, f"{wf_id}:swap_identity", {
            "verdict": "NOT_VULNERABLE",
            "bypass": False,
            "reason": "owner check enforced",
        })
        self.assertIsNotNone(res2)
        cand2 = next(c for c in res2["candidates"] if c["mutation"] == "swap_identity")
        self.assertEqual(cand2["status"], "REFUTED")
        self.assertEqual(cand2["attempts"], 1)
        self.assertFalse(cand2["bypass"])
        self.assertEqual(len(res2["observations"]), 2)

        # Refuted via explicit verdict
        res3 = record_workflow_observation(self.project, wf_id, "replay_final_step", {
            "verdict": "REFUTED",
            "bypass": False,
        })
        cand3 = next(c for c in res3["candidates"] if c["mutation"] == "replay_final_step")
        self.assertEqual(cand3["status"], "REFUTED")
        self.assertEqual(cand3["attempts"], 1)

        # Pending approval and needs review
        res4 = record_workflow_observation(self.project, wf_id, "parallel_state_change", {
            "verdict": "PENDING_APPROVAL",
        })
        cand4 = next(c for c in res4["candidates"] if c["mutation"] == "parallel_state_change")
        self.assertEqual(cand4["status"], "PENDING_APPROVAL")

        res5 = record_workflow_observation(self.project, wf_id, "skip_verification", {
            "verdict": "INCONCLUSIVE",
            "bypass": False,
        })
        cand5 = next(c for c in res5["candidates"] if c["mutation"] == "skip_verification")
        self.assertEqual(cand5["status"], "NEEDS_REVIEW")
        self.assertEqual(len(res5["observations"]), 5)
        self.assertEqual(cand5["attempts"], 1)

        self.assertIsNone(record_workflow_observation(
            self.project, "wf_missing", "skip_verification", {"verdict": "REFUTED"}
        ))

    def test_sync_enriches_feature_node_metadata(self):
        asset = TargetAsset(project=self.project, host=self.host)
        self.db.add(asset)
        self.db.commit()
        self.db.refresh(asset)
        self.db.add_all([
            TargetEndpoint(
                asset_id=asset.id, method="POST", path="/api/orders",
                url=f"https://{self.host}/api/orders", auth_required=True,
            ),
            TargetEndpoint(
                asset_id=asset.id, method="POST", path="/api/orders/1/approve",
                url=f"https://{self.host}/api/orders/1/approve", auth_required=True,
                parameters='["approver_id","amount"]',
            ),
        ])
        self.db.commit()
        self._add_log(
            "POST", "/api/orders",
            request_body='{"amount": 10, "status": "new", "owner_id": 1}',
            request_headers='{"Authorization": "Bearer x"}',
        )
        self._add_log(
            "POST", "/api/orders/1/approve",
            request_body='{"status": "approved", "approver_id": 2}',
        )
        self.db.commit()

        built = build_feature_graph(self.project, db=self.db)
        self.assertEqual(built["status"], "success")
        node = self.db.query(FeatureNode).filter(
            FeatureNode.project == self.project,
            FeatureNode.feature_key == "POST:/api/orders/{id}/approve",
        ).first()
        self.assertIsNotNone(node)
        meta = json.loads(node.metadata_json)
        meta["custom_note"] = "keep-me"
        node.metadata_json = json.dumps(meta)
        self.db.commit()

        res = sync_workflows(self.project)
        self.assertEqual(res["status"], "success")
        self.assertGreaterEqual(res["workflow_count"], 1)
        wf_id = res["workflows"][0]["workflow_id"]

        self.db.expire_all()
        node = self.db.query(FeatureNode).filter(
            FeatureNode.project == self.project,
            FeatureNode.feature_key == "POST:/api/orders/{id}/approve",
        ).first()
        enriched = json.loads(node.metadata_json)
        self.assertEqual(enriched.get("custom_note"), "keep-me")
        self.assertIn("occurrences", enriched)
        self.assertIn("auth_required", enriched)
        self.assertIn(wf_id, enriched["workflows"])
        self.assertIn("primary_agent", enriched["roles"])
        self.assertIn("authenticated", enriched["roles"])
        self.assertIn("status", enriched["state_fields"])
        self.assertIn("amount", enriched["numeric_fields"])
        self.assertIn("owner_id", enriched["owner_fields"])
        self.assertIn("order", enriched["business_entities"])
        self.assertIn("approval_requires_approver", enriched["invariants"])
        self.assertIn("non_negative_amount", enriched["invariants"])

        other = self.db.query(FeatureNode).filter(
            FeatureNode.project == self.project,
            FeatureNode.feature_key == "POST:/api/orders",
        ).first()
        self.assertIsNotNone(other)
        other_meta = json.loads(other.metadata_json)
        self.assertIn("occurrences", other_meta)
        self.assertIn(wf_id, other_meta["workflows"])

    def test_endpoint_derived_workflow_skips_multi_actor_duplicates(self):
        asset = TargetAsset(project=self.project, host=self.host)
        self.db.add(asset)
        self.db.commit()
        self.db.refresh(asset)
        self.db.add_all([
            TargetEndpoint(
                asset_id=asset.id, method="POST", path="/api/orders",
                url=f"https://{self.host}/api/orders", auth_required=True,
            ),
            TargetEndpoint(
                asset_id=asset.id, method="POST", path="/api/orders/1/approve",
                url=f"https://{self.host}/api/orders/1/approve", auth_required=True,
            ),
        ])
        self.db.commit()
        self._add_log("POST", "/api/orders", agent_id="agent_alpha",
                      request_body='{"amount": 10, "status": "new"}')
        self._add_log("POST", "/api/orders/1/approve", agent_id="agent_alpha",
                      request_body='{"status": "approved"}')
        # Second actor under same host/root produces the base__actor id family.
        self._add_log("POST", "/api/orders/1/cancel", agent_id="agent_beta",
                      request_body='{"status": "cancelled"}')
        self.db.commit()

        res = infer_workflow_state_machine(project=self.project)
        self.assertEqual(res["status"], "success")
        base_id = f"wf_{self.host}_api_orders"
        ids = [w["workflow_id"] for w in res["workflows"]]
        self.assertEqual(ids, [f"{base_id}__agent_alpha"])
        self.assertFalse(any(w.get("source") == "ENDPOINT" for w in res["workflows"]))
        self.assertNotIn(base_id, ids)

    def test_all_project_write_guard_never_persists_under_all_views(self):
        self._seed_basic_workflow()
        synced = sync_workflows(self.project)
        self.assertEqual(synced["created"], 1)
        wf_id = synced["workflows"][0]["workflow_id"]
        before_all = self.db.query(WorkflowRecord).filter(WorkflowRecord.project == "all").count()
        self.assertEqual(before_all, 0)
        try:
            for view in ("all", "*", "any", "global", ""):
                res = sync_workflows(project=view)
                self.assertEqual(res["project"], "default")
                self.assertNotEqual(res["project"], view)
                ensure_workflows(project=view)
                self.assertIsNone(record_workflow_observation(
                    project=view, workflow_id="wf_guard_missing", mutation="skip_verification",
                    outcome={"verdict": "REFUTED"},
                ))
                self.assertEqual(
                    self.db.query(WorkflowRecord).filter(WorkflowRecord.project == view).count(), 0
                )
            self.db.expire_all()
            self.assertEqual(
                self.db.query(WorkflowRecord).filter(WorkflowRecord.project == "all").count(), 0
            )
            self.assertEqual(list_workflows("all"), [])
            # Concrete project rows are untouched and still readable.
            self.assertEqual(len(list_workflows(self.project)), 1)
            self.assertIsNotNone(get_workflow(self.project, wf_id))
        finally:
            # Clean up any normalised rows written to "default" during this test.
            self.db.query(WorkflowRecord).filter(
                WorkflowRecord.project == "default",
                WorkflowRecord.workflow_id == wf_id,
            ).delete(synchronize_session=False)
            self.db.commit()

    def test_refuted_verdict_vocabulary_and_inconclusive_mapping(self):
        self._seed_basic_workflow()
        wf_id = sync_workflows(self.project)["workflows"][0]["workflow_id"]

        refuted_verdicts = (
            ("FALSE_POSITIVE", None),
            ("clean", False),
            ("SAFE", False),
            ("NEGATIVE", None),
            ("not_vulnerable", False),
            ("REFUTED", False),
        )
        for verdict, bypass in refuted_verdicts:
            outcome = {"verdict": verdict}
            if bypass is not None:
                outcome["bypass"] = bypass
            res = record_workflow_observation(self.project, wf_id, "skip_verification", outcome)
            cand = next(c for c in res["candidates"] if c["mutation"] == "skip_verification")
            self.assertEqual(cand["status"], "REFUTED", verdict)

        inconclusive_verdicts = (
            "INCONCLUSIVE", "NEEDS_REVIEW", "SKIPPED_OUT_OF_SCOPE", "SKIPPED",
            "ERROR", "", None,
        )
        for verdict in inconclusive_verdicts:
            res = record_workflow_observation(
                self.project, wf_id, "skip_verification", {"verdict": verdict, "bypass": False}
            )
            cand = next(c for c in res["candidates"] if c["mutation"] == "skip_verification")
            self.assertEqual(cand["status"], "NEEDS_REVIEW", str(verdict))

        # Confirmed / pending-approval precedence stays intact.
        res = record_workflow_observation(
            self.project, wf_id, "skip_verification", {"verdict": "CONFIRMED"}
        )
        cand = next(c for c in res["candidates"] if c["mutation"] == "skip_verification")
        self.assertEqual(cand["status"], "CONFIRMED")
        res = record_workflow_observation(
            self.project, wf_id, "skip_verification", {"verdict": "PENDING_APPROVAL"}
        )
        cand = next(c for c in res["candidates"] if c["mutation"] == "skip_verification")
        self.assertEqual(cand["status"], "PENDING_APPROVAL")

    def test_field_classification_id_keys_owner_before_state_and_generic_ids_excluded(self):
        fields = _classify_fields([
            "role_id", "permission_id", "status_id", "order_id", "owner_id",
            "trace_id", "request_id", "span_id", "correlation_id",
            "role", "status", "amount", "permission",
        ])
        self.assertEqual(
            fields["owner_fields"],
            sorted(["role_id", "permission_id", "status_id", "order_id", "owner_id"]),
        )
        self.assertEqual(fields["state_fields"], sorted(["role", "status", "permission"]))
        self.assertEqual(fields["numeric_fields"], ["amount"])
        for gid in ("trace_id", "request_id", "span_id", "correlation_id"):
            self.assertIsNone(_classify_field_name(gid))
        # Non-id tokens keep legacy semantics.
        self.assertEqual(_classify_field_name("role"), "state")
        self.assertEqual(_classify_field_name("owner_id"), "owner")

    def test_resync_does_not_churn_unchanged_feature_node_metadata(self):
        asset = TargetAsset(project=self.project, host=self.host)
        self.db.add(asset)
        self.db.commit()
        self.db.refresh(asset)
        self.db.add(TargetEndpoint(
            asset_id=asset.id, method="POST", path="/api/orders",
            url=f"https://{self.host}/api/orders", auth_required=True,
        ))
        self.db.commit()
        self._seed_basic_workflow()
        built = build_feature_graph(self.project, db=self.db)
        self.assertEqual(built["status"], "success")

        first = sync_workflows(self.project)
        self.assertEqual(first["status"], "success")
        self.db.expire_all()
        node_meta_before = {}
        frozen = datetime(2020, 1, 1, 0, 0, 0)
        for node in self.db.query(FeatureNode).filter(FeatureNode.project == self.project).all():
            node_meta_before[node.feature_key] = node.metadata_json
            node.updated_at = frozen
        self.db.commit()

        second = sync_workflows(self.project)
        self.assertEqual(second["status"], "success")
        self.db.expire_all()
        nodes = self.db.query(FeatureNode).filter(FeatureNode.project == self.project).all()
        self.assertTrue(nodes)
        for node in nodes:
            self.assertEqual(node.metadata_json, node_meta_before.get(node.feature_key))
            self.assertEqual(node.updated_at, frozen, f"{node.feature_key} updated_at churned")

    def test_multi_actor_grouping_yields_distinct_actors_and_unique_ids(self):
        self._add_log(
            "POST", "/api/orders/10/approve", agent_id="agent_alpha",
            request_body="amount=10&status=approved",
        )
        self._add_log(
            "POST", "/api/orders/10/pay", agent_id="agent_alpha",
            request_body='{"amount": 10}',
        )
        self._add_log(
            "POST", "/api/orders/11/approve", agent_id="agent_beta",
            request_body='{"amount": 12, "status": "approved"}',
        )
        self._add_log(
            "POST", "/api/orders/11/cancel", agent_id="agent_beta",
            request_body='{"status": "cancelled"}',
        )
        self.db.commit()

        logs = self.db.query(HttpLog).filter(
            HttpLog.project == self.project
        ).order_by(HttpLog.id.asc()).all()
        inferred = infer_workflow_from_logs(logs)
        self.assertEqual(inferred["workflow_count"], 2)
        base = f"wf_{self.host}_api_orders"
        expected_ids = [f"{base}__agent_alpha", f"{base}__agent_beta"]
        self.assertEqual(sorted(w["workflow_id"] for w in inferred["workflows"]), expected_ids)
        by_id = {w["workflow_id"]: w for w in inferred["workflows"]}
        self.assertEqual(by_id[f"{base}__agent_alpha"]["actors"], ["agent_alpha"])
        self.assertEqual(by_id[f"{base}__agent_beta"]["actors"], ["agent_beta"])
        for cand in inferred["test_candidates"]:
            self.assertTrue(cand["candidate_id"].startswith(cand["workflow_id"] + ":"))

        synced = sync_workflows(self.project)
        self.assertEqual(synced["status"], "success")
        self.assertEqual(synced["created"], 2)
        self.assertEqual(synced["workflow_count"], 2)
        stored = list_workflows(self.project)
        self.assertEqual({w["workflow_id"] for w in stored}, set(expected_ids))

        # Single-actor dummy logs keep the legacy workflow id (no suffix)
        single_host = "single.wfmodel.local"
        single = infer_workflow_from_logs([
            _DummyLog("POST", f"https://{single_host}/api/orders", "/api/orders", host=single_host),
            _DummyLog("POST", f"https://{single_host}/api/orders/1/approve", "/api/orders/1/approve", host=single_host),
        ])
        self.assertEqual(single["workflow_count"], 1)
        single_wf = single["workflows"][0]
        self.assertEqual(single_wf["workflow_id"], f"wf_{single_host}_api_orders")
        self.assertEqual(single_wf["actors"], ["primary_agent"])
        self.assertNotIn("__", single_wf["workflow_id"])

    def test_ensure_workflows_and_stale_cleanup(self):
        self.assertEqual(ensure_workflows(self.project), 0)
        self._seed_basic_workflow()
        self.assertEqual(ensure_workflows(self.project), 1)
        self.assertEqual(len(list_workflows(self.project)), 1)

        # Stale workflow with no observations is removed on re-sync with no traffic
        wf_id = list_workflows(self.project)[0]["workflow_id"]
        record_workflow_observation(self.project, wf_id, "skip_verification", {"verdict": "REFUTED"})
        self.db.query(HttpLog).filter(HttpLog.project == self.project).delete(synchronize_session=False)
        self.db.commit()
        kept = sync_workflows(self.project)
        self.assertEqual(kept["removed"], 0)
        self.assertEqual(kept["workflow_count"], 0)
        self.assertIsNotNone(get_workflow(self.project, wf_id))
        self.assertEqual(len(list_workflows(self.project)[0]["observations"]), 1)

        # Fresh project with unobserved workflow: stale record is removed
        self.db.query(WorkflowRecord).filter(WorkflowRecord.project == self.project).delete(synchronize_session=False)
        self.db.commit()
        self._seed_basic_workflow()
        fresh = sync_workflows(self.project)
        self.assertEqual(fresh["created"], 1)
        self.db.query(HttpLog).filter(HttpLog.project == self.project).delete(synchronize_session=False)
        self.db.commit()
        stale = sync_workflows(self.project)
        self.assertEqual(stale["removed"], 1)
        self.assertEqual(list_workflows(self.project), [])


if __name__ == "__main__":
    unittest.main()
