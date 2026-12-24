"""Regression tests for engine/worker hardening and the unified multi-target graph.

Covers:
- evidence-only domain findings in attack path + lateral movement chains
- task deferral for NEEDS_DELEGATION / unknown roles (host delegation queue)
- operator steering note consumption (priority boost)
- scope_policy CIDR checks + network CIDR build_plan (no network-address audits)
- host/IP alias canonicalization in upsert_target_asset
- unified GraphEdge store + graph_builder topology (assets/services/endpoints,
  ProtocolExchange, OTFlow, AD graph/trusts, feature graph, findings)
- nmap trace + alias edges from net:discover
- SMB relations / neighbor discovery roles (fixtures, scope-guarded shadow edges)
- discovery-driven replanning (plan_discovered_targets)
- BloodHound Sessions/LocalAdmins import
- graph API endpoints + static UI wiring
"""

from __future__ import annotations

import asyncio
import io
import json
import os
import shutil
import unittest
import uuid
import zipfile
from unittest.mock import patch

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
    init_db,
)
from backend.evidence_store import EVIDENCE_ROOT, store_blob
from backend.finding_store import record_finding
from backend import graph_store, scope_policy
from backend.graph_builder import build_graph, export_graph, get_topology, neighbors
from backend.target_manager import (
    add_or_update_endpoint,
    add_or_update_service,
    clear_target_graph,
    upsert_target_asset,
)


class TestEngineWorkerGraph(unittest.TestCase):
    def setUp(self):
        init_db()
        self.project = f"test_gw_{uuid.uuid4().hex[:8]}"
        self.db = SessionLocal()
        self._cleanup()
        self.cids = []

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

    def _cid(self, prefix="gw"):
        cid = f"{prefix}_{uuid.uuid4().hex[:8]}"
        self.cids.append(cid)
        return cid

    # ------------------------------------------------------------------ identity
    def test_upsert_asset_alias_merge_by_ip(self):
        a1 = upsert_target_asset(project=self.project, host="10.9.9.9", tags=["NETWORK"])
        a2 = upsert_target_asset(project=self.project, host="dc01.corp.test", ip="10.9.9.9")
        self.assertEqual(a1["id"], a2["id"], "hostname+ip must resolve to the existing IP asset")
        self.assertEqual(a2["host"], "10.9.9.9")
        edges = graph_store.list_edges(self.project, relation="ALIAS_OF")
        pairs = {(e["src_key"], e["dst_key"]) for e in edges}
        self.assertIn(("host:dc01.corp.test", "host:10.9.9.9"), pairs)

        # reverse direction: existing FQDN asset with ip, new IP-only upsert maps to it
        b1 = upsert_target_asset(project=self.project, host="web.corp.test", ip="10.9.9.10")
        b2 = upsert_target_asset(project=self.project, host="10.9.9.10")
        self.assertEqual(b1["id"], b2["id"])
        edges = graph_store.list_edges(self.project, relation="ALIAS_OF")
        pairs = {(e["src_key"], e["dst_key"]) for e in edges}
        self.assertIn(("host:10.9.9.10", "host:web.corp.test"), pairs)

    # ------------------------------------------------------------------ graph builder
    def test_graph_builder_unified_topology(self):
        p = self.project
        a = upsert_target_asset(project=p, host="lab-web.local", ip="10.10.0.5", tags=["NETWORK"])
        add_or_update_service(project=p, host="lab-web.local", port=445, protocol="tcp", service_name="smb")
        add_or_update_endpoint(project=p, host="lab-web.local", url="http://lab-web.local/login", method="GET")

        self.db.add(ProtocolExchange(project=p, src="10.10.0.5", dst="10.10.0.9", protocol="smb", dst_port=445, tool="smb"))
        self.db.add(OTFlow(project=p, src="10.20.0.5", dst="10.20.0.6", protocol="modbus",
                           packet_count=4, function_codes=json.dumps([3])))
        self.db.add(ADObject(project=p, domain="corp.test", object_type="computer",
                             name="DC01@corp.test", samaccountname="DC01"))
        self.db.add(ADObject(project=p, domain="corp.test", object_type="user",
                             name="alice@corp.test", samaccountname="alice"))
        self.db.add(ADEdge(project=p, src="alice@corp.test", dst="DC01@corp.test",
                           relation="GenericAll", metadata_json="{}"))
        self.db.add(ADDomainInfo(project=p, domain="corp.test", trusts_json=json.dumps(["child.corp.test"])))
        self.db.add(FeatureNode(project=p, host="lab-web.local", feature_key="GET:/login",
                                name="Login", kind="AUTH", method="GET", route="/login"))
        self.db.add(FeatureEdge(project=p, src_key="GET:/login", dst_key="POST:/login",
                                relation="TRIGGERS", evidence="form"))
        self.db.commit()

        ev = store_blob(p, "TOOL_OUTPUT", json.dumps({"verified": True}), filename="smb_domain.json",
                        platform="NETWORK", target_ref="lab-web.local:445",
                        summary={"verified": True, "smb_signing": "disabled"})
        rec = record_finding(p, "SMB signing disabled", "HIGH", "SMB_SIGNING", "NETWORK",
                             ev["evidence_id"], evidence_text="signing disabled")
        self.assertEqual(rec["status"], "created")

        g = build_graph(p)
        self.assertEqual(g["status"], "success")
        by_rel = g["summary"]["by_relation"]
        for rel in ("HAS_SERVICE", "HAS_ENDPOINT", "CONNECTS_TO", "TALKS_TO", "GENERICALL",
                    "TRUSTS", "HAS_FEATURE", "HAS_FINDING", "TRIGGERS"):
            self.assertIn(rel, by_rel, f"missing relation {rel}: {by_rel}")
        node_ids = {n["id"] for n in g["nodes"]}
        self.assertIn("host:lab-web.local", node_ids)
        self.assertIn("service:lab-web.local:445/tcp", node_ids)
        self.assertIn("host:10.10.0.9", node_ids)
        self.assertIn("host:10.20.0.6", node_ids)
        self.assertIn("domain:corp.test", node_ids)
        self.assertIn("domain:child.corp.test", node_ids)
        self.assertIn("feature:GET:/login", node_ids)
        self.assertIn(f"finding:{rec['finding']['id']}", node_ids)
        # evidence-only finding connects to its host asset
        finding_edges = [e for e in g["edges"] if e["relation"] == "HAS_FINDING"]
        self.assertEqual(len(finding_edges), 1)
        self.assertEqual(finding_edges[0]["source"], "host:lab-web.local")
        self.assertTrue(finding_edges[0]["evidence_id"])

        sub = get_topology(p, asset_id=a["id"], depth=1)
        self.assertEqual(sub["status"], "success")
        sub_ids = {n["id"] for n in sub["nodes"]}
        self.assertIn("host:lab-web.local", sub_ids)
        self.assertIn("service:lab-web.local:445/tcp", sub_ids)
        self.assertTrue(any(k.startswith("endpoint:") for k in sub_ids))
        nb = neighbors(p, "host:lab-web.local", depth=1)
        self.assertEqual(nb["status"], "success")
        self.assertGreater(nb["node_count"], 2)
        missing = get_topology(p, node_key="host:does-not-exist")
        self.assertEqual(missing["status"], "not_found")

        graphml = export_graph(p, "graphml")
        dot = export_graph(p, "dot")
        self.assertIn("<graphml", graphml)
        self.assertIn("HAS_SERVICE", graphml)
        self.assertIn("digraph proxsynth", dot)

        # rebuild is idempotent (derived edges are replaced, not duplicated)
        g2 = build_graph(p)
        self.assertEqual(g["edge_count"], g2["edge_count"])

    # ------------------------------------------------------------------ web links
    def test_graph_builder_web_traffic_links_and_redirects(self):
        from backend.database import HttpLog
        p = self.project
        self.db.add(HttpLog(
            project=p, method="GET", url="http://app.example.test/landing",
            host="app.example.test", path="/landing", status_code=200,
            request_headers=json.dumps({"Referer": "http://portal.example.test/home"}),
            response_headers="{}",
        ))
        self.db.add(HttpLog(
            project=p, method="GET", url="http://app.example.test/old",
            host="app.example.test", path="/old", status_code=302,
            request_headers="{}",
            response_headers=json.dumps({"Location": "https://new.example.test/welcome"}),
        ))
        self.db.commit()
        g = build_graph(p)
        rels = {(e["src_key"], e["dst_key"], e["relation"]) for e in g["edges"]}
        self.assertIn(("host:portal.example.test", "host:app.example.test", "LINKS_TO"), rels)
        self.assertIn(("host:app.example.test", "host:new.example.test", "REDIRECTS_TO"), rels)

    # ------------------------------------------------------------------ attack path
    def test_attack_path_includes_domain_finding_and_lateral_chain(self):
        from backend.attack_path import build_attack_path_graph

        p = self.project
        upsert_target_asset(project=p, host="10.0.0.1")
        upsert_target_asset(project=p, host="10.0.0.2")
        ev = store_blob(p, "TOOL_OUTPUT", json.dumps({"verified": True}), filename="smb_sign.json",
                        platform="NETWORK", target_ref="10.0.0.1:445",
                        summary={"verified": True, "smb_signing": "disabled"})
        rec = record_finding(p, "SMB signing disabled", "HIGH", "SMB_SIGNING", "NETWORK",
                             ev["evidence_id"], evidence_text="signing disabled")
        fid = rec["finding"]["id"]
        graph_store.upsert_edge(
            p, "host:10.0.0.1", "host:10.0.0.2", graph_store.REL_CONNECTS_TO,
            source_tool="smb_relations", confidence=0.85,
            metadata={"protocol": "smb", "dst_port": 445},
        )
        ap = build_attack_path_graph(p)
        node_ids = {n["id"] for n in ap["nodes"]}
        self.assertIn(f"vuln_{fid}", node_ids, "evidence-only domain finding missing from attack graph")
        finding_node = [n for n in ap["nodes"] if n["id"] == f"vuln_{fid}"][0]
        self.assertEqual(finding_node.get("host"), "10.0.0.1")
        asset_node = [n for n in ap["nodes"] if n.get("label", "").startswith("Host: 10.0.0.1")][0]
        self.assertTrue(any(
            e["from"] == asset_node["id"] and e["to"] == f"vuln_{fid}" and e["relationship"] == "EXPLOITS"
            for e in ap["edges"]
        ), "finding must link to its domain host asset")
        self.assertTrue(any(e["relationship"] == "CONNECTS_TO" for e in ap["edges"]))
        lateral = [c for c in ap["chains"] if c.get("type") == "LATERAL_MOVEMENT"]
        self.assertTrue(lateral, "expected lateral movement chain from CONNECTS_TO edge")
        self.assertIn("10.0.0.1 -> 10.0.0.2", lateral[0]["target_impact"])
        self.assertIn("SMB signing disabled", ap["mermaid"])

    # ------------------------------------------------------------------ worker deferral + steer
    def test_worker_defers_needs_delegation_to_host(self):
        from backend.agent_runtime import (
            claim_next_task,
            create_task,
            delegation_block,
            list_tasks,
        )
        from backend.engagement_orchestrator import (
            _execute_task,
            _run_worker_pool,
            complete_delegated_task,
        )

        cid = self._cid("defer")
        res = asyncio.run(_run_worker_pool(cid, self.project, concurrency=2, budget_tasks=10))
        self.assertEqual(res["processed"], 0)

        # Unknown role + feature_audit without URL must be deferred, not marked DONE.
        create_task(cid, self.project, role="unknown_custom_role", objective="needs host subagent")
        create_task(cid, self.project, role="feature_audit", objective="feature without url", inputs={})
        res = asyncio.run(_run_worker_pool(cid, self.project, concurrency=2, budget_tasks=10))
        self.assertEqual(res["processed"], 2)
        self.assertEqual(res["failed"], 0)
        rows = list_tasks(cid)
        self.assertEqual(len(rows), 2)
        for t in rows:
            self.assertEqual(t["status"], "PENDING")
            self.assertTrue(t["role"].startswith("delegate:"), t["role"])
            self.assertEqual(t["attempts"], 0)
        blocks = delegation_block(cid)
        self.assertEqual(len(blocks), 2)
        self.assertTrue(any("proxsynth_recon" in b["allowed_tools"] for b in blocks))
        # In-process pool does not claim delegate tasks again.
        self.assertIsNone(claim_next_task(campaign_id=cid, owner="worker-x"))
        tid = rows[0]["task_id"]
        done = asyncio.run(complete_delegated_task(tid, {"summary": "host did it"}))
        self.assertEqual(done["status"], "success")
        self.assertEqual(done["task"]["status"], "DONE")

        # Unknown role _execute_task returns NEEDS_DELEGATION status explicitly
        tid2 = create_task(cid, self.project, role="mystery_role", objective="x")["task_id"]
        claimed = claim_next_task(campaign_id=cid, owner="w")
        self.assertEqual(claimed["task_id"], tid2)
        r = asyncio.run(_execute_task(claimed, self.project))
        self.assertEqual(r["status"], "NEEDS_DELEGATION")
        self.assertIn("NO_IN_PROCESS_EXECUTOR", r["reason"])

    def test_operator_steer_prioritizes_matching_tasks(self):
        from backend.agent_runtime import add_artifact, create_task, list_tasks
        from backend.engagement_orchestrator import apply_operator_steer

        cid = self._cid("steer")
        t_admin = create_task(cid, self.project, role="vuln:XSS", objective="Audit /admin console",
                              inputs={"path": "/admin"}, priority=50)
        t_public = create_task(cid, self.project, role="vuln:XSS", objective="Audit /public page",
                               inputs={"path": "/public"}, priority=50)
        self.assertEqual(t_admin["priority"], 50)
        add_artifact(cid, "operator_note", {"note": "focus on /admin please", "actor": "operator"},
                     project=self.project)
        res = apply_operator_steer(cid, self.project)
        self.assertEqual(res["tasks_boosted"], 1)
        rows = {t["task_id"]: t for t in list_tasks(cid)}
        self.assertEqual(rows[t_admin["task_id"]]["priority"], 75)
        self.assertEqual(rows[t_public["task_id"]]["priority"], 50)
        # idempotent: same note is not applied twice
        self.assertEqual(apply_operator_steer(cid, self.project)["tasks_boosted"], 0)
        self.assertEqual({t["task_id"]: t for t in list_tasks(cid)}[t_admin["task_id"]]["priority"], 75)

    # ------------------------------------------------------------------ scope + CIDR
    def test_scope_cidr_and_cidr_build_plan(self):
        from backend.domain_network import build_plan

        scope_policy.upsert_scope(self.project, allowed_cidrs=["10.10.0.0/24"])
        self.assertTrue(scope_policy.check(self.project, "10.10.0.0/24", "network_discover")["allowed"])
        self.assertFalse(scope_policy.check(self.project, "10.20.0.0/24", "network_discover")["allowed"])
        self.assertFalse(scope_policy.check(self.project, "10.10.0.0/8", "network_discover")["allowed"])

        scope_policy.upsert_scope(self.project, denied_cidrs=["10.10.0.128/25"])
        denied = scope_policy.check(self.project, "10.10.0.0/24", "network_discover")
        self.assertFalse(denied["allowed"])
        self.assertIn("denied_cidr", denied["reason"])

        # reset to allowed without denied for build_plan check
        scope_policy.upsert_scope(self.project, denied_cidrs=[], allowed_cidrs=["10.10.0.0/24"])
        specs = build_plan(self.project, "camp_cidr", "10.10.0.0/24")
        self.assertEqual(len(specs), 1)
        self.assertEqual(specs[0]["role"], "net:discover")
        self.assertTrue(specs[0]["inputs"].get("cidr"))
        self.assertEqual(specs[0]["dedupe_key"], f"net:discover:{self.project}:10.10.0.0/24")
        self.assertIsNone(
            self.db.query(TargetAsset).filter(
                TargetAsset.project == self.project, TargetAsset.host == "10.10.0.0"
            ).first(),
            "CIDR network address must not be ingested as a target asset",
        )

    # ------------------------------------------------------------------ nmap trace
    def test_net_discover_trace_and_alias_edges(self):
        from backend.domain_network import execute_role

        xml = """<?xml version="1.0"?>
        <nmaprun>
          <host>
            <status state="up"/>
            <address addr="10.10.0.5" addrtype="ipv4"/>
            <hostnames><hostname name="lab-web.local" type="PTR"/></hostnames>
            <ports>
              <port protocol="tcp" portid="445">
                <state state="open"/>
                <service name="smb" product="Samba" version="4.15"/>
              </port>
            </ports>
            <trace>
              <hop ttl="1" ipaddr="10.10.0.1" rtt="1.0"/>
              <hop ttl="2" ipaddr="10.10.0.9" rtt="2.0"/>
            </trace>
          </host>
        </nmaprun>"""
        cid = self._cid("trace")
        res = asyncio.run(execute_role("net:discover", {"nmap_xml": xml}, self.project, cid))
        self.assertEqual(res["status"], "DONE")
        self.assertGreaterEqual(res.get("edges_added", 0), 2)
        edges = graph_store.list_edges(self.project)
        rels = {(e["src_key"], e["dst_key"], e["relation"]) for e in edges}
        self.assertIn(("host:lab-web.local", "host:10.10.0.9", "ROUTES_VIA"), rels)
        self.assertIn(("host:lab-web.local", "host:10.10.0.1", "ROUTES_VIA"), rels)
        self.assertIn(("host:10.10.0.5", "host:lab-web.local", "ALIAS_OF"), rels)
        trace_edge = [e for e in edges if e["relation"] == "ROUTES_VIA" and "10.10.0.9" in e["dst_key"]][0]
        self.assertEqual(trace_edge["metadata"].get("hop_index"), 1)
        self.assertEqual(trace_edge["source_tool"], "nmap_trace")
        self.assertTrue(trace_edge["evidence_id"])

    # ------------------------------------------------------------------ SMB/neighbor collectors
    def test_smb_relations_and_neighbors_fixture_roles(self):
        from backend.domain_network import execute_role

        scope_policy.upsert_scope(self.project, allowed_cidrs=["10.10.0.0/24"])
        cid = self._cid("smb")
        res = asyncio.run(execute_role(
            "net:smb_relations",
            {
                "host": "10.10.0.5",
                "fixture": {
                    "shares": [{"name": "ADMIN$", "access": "read"}, "Public"],
                    "sessions": [{"user": "CORP\\alice", "host": "10.10.0.5"}],
                },
            },
            self.project, cid,
        ))
        self.assertEqual(res["status"], "DONE")
        self.assertEqual(res["edges_added"], 3)
        edges = graph_store.list_edges(self.project)
        rels = {(e["src_key"], e["dst_key"], e["relation"]) for e in edges}
        self.assertIn(("host:10.10.0.5", "share:10.10.0.5:admin$", "HAS_SHARE"), rels)
        self.assertIn(("host:10.10.0.5", "share:10.10.0.5:public", "HAS_SHARE"), rels)
        self.assertIn(("identity:corp\\alice", "host:10.10.0.5", "HAS_SESSION"), rels)
        self.assertTrue(res["evidence_id"])
        ev = self.db.query(EvidenceRecord).filter(EvidenceRecord.evidence_id == res["evidence_id"]).first()
        self.assertIsNotNone(ev)
        self.assertEqual(ev.platform, "NETWORK")

        nb = asyncio.run(execute_role(
            "net:neighbors",
            {
                "host": "10.10.0.5",
                "fixture": {"neighbors": [
                    {"host": "10.10.0.9", "protocol": "snmp_arp", "confidence": 0.55},
                    {"host": "192.168.1.50", "protocol": "snmp_arp"},
                ]},
            },
            self.project, cid,
        ))
        self.assertEqual(nb["status"], "DONE")
        self.assertEqual(nb["edges_added"], 2)
        edges = graph_store.list_edges(self.project, relation="ADJACENT_TO")
        by_dst = {e["dst_key"]: e for e in edges}
        self.assertTrue(by_dst["host:10.10.0.9"]["metadata"].get("in_scope"))
        self.assertFalse(by_dst["host:192.168.1.50"]["metadata"].get("in_scope"))
        self.assertEqual(by_dst["host:192.168.1.50"]["dst_key"], "host:192.168.1.50")

        # Out-of-scope target host is blocked before any enumeration.
        blocked = asyncio.run(execute_role(
            "net:smb_relations",
            {"host": "192.168.1.5", "fixture": {"shares": ["Secret"]}},
            self.project, cid,
        ))
        self.assertEqual(blocked["status"], "SKIPPED_OUT_OF_SCOPE")

    # ------------------------------------------------------------------ replanning
    def test_plan_discovered_targets_fanout_and_scope(self):
        from backend.agent_runtime import list_tasks
        from backend.agent_runtime import plan_discovered_targets

        p = self.project
        scope_policy.upsert_scope(p, allowed_cidrs=["10.10.0.0/24"])
        # Original target + discovered host + out-of-scope host
        upsert_target_asset(project=p, host="10.10.0.5", tags=["NETWORK"])
        add_or_update_service(project=p, host="10.10.0.5", port=443, service_name="https")
        upsert_target_asset(project=p, host="10.10.0.9", tags=["NETWORK"])
        add_or_update_service(project=p, host="10.10.0.9", port=445, service_name="smb")
        add_or_update_service(project=p, host="10.10.0.9", port=443, service_name="https")
        add_or_update_service(project=p, host="10.10.0.9", port=22, service_name="ssh")
        upsert_target_asset(project=p, host="192.168.1.50", tags=["NETWORK"])
        add_or_update_service(project=p, host="192.168.1.50", port=443, service_name="https")
        # Graph-discovered neighbors: one in scope, one out of scope shadow edge.
        graph_store.upsert_edge(p, "host:10.10.0.9", "host:10.10.0.20", "CONNECTS_TO",
                                source_tool="smb_relations", metadata={"protocol": "smb"})
        graph_store.upsert_edge(p, "host:10.10.0.9", "host:192.168.1.77", "ADJACENT_TO",
                                source_tool="net_neighbors", metadata={"in_scope": False})

        cid = self._cid("replan")
        res = plan_discovered_targets(cid, p, platform="network", target="10.10.0.5", max_tasks=40)
        self.assertGreater(res["created"], 0)
        rows = list_tasks(cid, include_inputs=True)
        hosts = {(t.get("inputs") or {}).get("host") for t in rows}
        self.assertNotIn("10.10.0.5", hosts, "original target must not be re-planned as discovered")
        self.assertNotIn("192.168.1.50", hosts, "out-of-scope asset must be skipped")
        self.assertIn("10.10.0.9", hosts)
        self.assertIn("10.10.0.20", hosts)
        roles = {(t["role"], (t.get("inputs") or {}).get("host")) for t in rows}
        cats = {
            (t.get("inputs") or {}).get("category")
            for t in rows if t["role"] in ("net:service_audit", "net:tls_audit", "net:zone_audit")
        }
        self.assertIn("SMB_SIGNING", cats)
        self.assertIn("NULL_SESSION", cats)
        self.assertIn("TLS_WEAK", cats)
        self.assertIn("MANAGEMENT_PORT", cats)
        self.assertIn(("net:smb_relations", "10.10.0.9"), roles)
        self.assertIn(("net:neighbors", "10.10.0.9"), roles)
        self.assertIn(("net:discover", "10.10.0.20"), roles)
        # in-scope neighbor was registered as an asset; shadow edge stayed out
        db = SessionLocal()
        try:
            nb_asset = db.query(TargetAsset).filter(
                TargetAsset.project == p, TargetAsset.host == "10.10.0.20"
            ).first()
            self.assertIsNotNone(nb_asset)
            shadow_asset = db.query(TargetAsset).filter(
                TargetAsset.project == p, TargetAsset.host == "192.168.1.77"
            ).first()
            self.assertIsNone(shadow_asset)
        finally:
            db.close()
        # converges: newly registered neighbor may receive its follow-up neighbors task once
        res2 = plan_discovered_targets(cid, p, platform="network", target="10.10.0.5", max_tasks=40)
        if res2["created"]:
            rows2 = list_tasks(cid, include_inputs=True)
            new_hosts = {(t.get("inputs") or {}).get("host") for t in rows2 if t["role"] == "net:neighbors"}
            self.assertIn("10.10.0.20", new_hosts)
        res3 = plan_discovered_targets(cid, p, platform="network", target="10.10.0.5", max_tasks=40)
        self.assertEqual(res3["created"], 0)

    def test_auto_ingest_url_respects_scope(self):
        from backend.target_manager import auto_ingest_url_to_target_graph

        scope_policy.upsert_scope(self.project, allowed_domains=["allowed.test"])
        auto_ingest_url_to_target_graph(self.project, "http://evil.test/steal", "GET")
        self.assertIsNone(self.db.query(TargetAsset).filter(
            TargetAsset.project == self.project, TargetAsset.host == "evil.test").first())
        auto_ingest_url_to_target_graph(self.project, "http://allowed.test/login", "GET")
        self.assertIsNotNone(self.db.query(TargetAsset).filter(
            TargetAsset.project == self.project, TargetAsset.host == "allowed.test").first())

    # ------------------------------------------------------------------ scope recon
    def test_scope_recon_tags_and_cname_alias(self):
        from backend import scope_recon

        fake_dns = {
            "is_alive": True, "primary_ip": "10.10.0.7",
            "cname": "edge.example.test.", "a_records": ["10.10.0.7"], "aaaa_records": [], "cname_target": "edge.example.test",
        }
        with patch.object(scope_recon, "resolve_domain_dns", return_value=fake_dns):
            res = scope_recon.auto_ingest_scope_targets(
                "example.test", project=self.project,
                auto_probe_takeover=False, custom_subdomains=["app.example.test"],
            )
        self.assertEqual(res["status"], "success")
        self.assertEqual(res["alive_assets_count"], 1)
        asset = self.db.query(TargetAsset).filter(
            TargetAsset.project == self.project, TargetAsset.host == "app.example.test"
        ).first()
        self.assertIsNotNone(asset)
        self.assertEqual(set(t.strip() for t in asset.tags.split(",") if t.strip()),
                         {"recon", "subdomain", "crtsh"})
        self.assertEqual(asset.tags, "recon,subdomain,crtsh")
        edges = graph_store.list_edges(self.project)
        rels = {(e["src_key"], e["dst_key"], e["relation"]) for e in edges}
        self.assertIn(("host:app.example.test", "host:edge.example.test", "ALIAS_OF"), rels)
        self.assertIn(("host:10.10.0.7", "host:app.example.test", "ALIAS_OF"), rels)

    # ------------------------------------------------------------------ AD sessions import
    def test_bloodhound_sessions_and_local_admins(self):
        from backend.ad_graph import import_bloodhound_zip

        users = [{
            "ObjectIdentifier": "S-1-5-21-7-1-1001",
            "Properties": {"name": "ALICE@CORP.TEST", "samaccountname": "alice"},
        }]
        computers = [{
            "ObjectIdentifier": "S-1-5-21-7-1-3001",
            "Properties": {"name": "DC01.CORP.TEST", "samaccountname": "DC01$"},
            "Sessions": [{"UserSID": "S-1-5-21-7-1-1001", "UserName": "ALICE@CORP.TEST"}],
            "LocalAdmins": [{"PrincipalSID": "S-1-5-21-7-1-1001", "PrincipalName": "ALICE@CORP.TEST"}],
        }]
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("20240101_users.json", json.dumps(users))
            zf.writestr("20240101_computers.json", json.dumps(computers))
        counts = import_bloodhound_zip(buf.getvalue(), self.project, "camp_bh", db=self.db)
        self.assertEqual(counts["computers"], 1)
        self.db.expire_all()
        edges = self.db.query(ADEdge).filter(ADEdge.project == self.project).all()
        rels = {(e.src.lower(), e.dst.lower(), e.relation.lower()) for e in edges}
        self.assertIn(("alice@corp.test", "dc01.corp.test", "has_session"), rels)
        self.assertIn(("alice@corp.test", "dc01.corp.test", "admin_to"), rels)

    # ------------------------------------------------------------------ API
    def test_graph_api_endpoints(self):
        from backend.app import (
            get_targets_graph_endpoint,
            graph_export_endpoint,
            graph_neighbors_endpoint,
            graph_topology_endpoint,
        )

        p = self.project
        a = upsert_target_asset(project=p, host="api-host.local", ip="10.30.0.5")
        add_or_update_service(project=p, host="api-host.local", port=445, service_name="smb")
        graph_store.upsert_edge(p, "host:api-host.local", "host:10.30.0.9", "CONNECTS_TO",
                                source_tool="smb_relations")
        data = get_targets_graph_endpoint(project=p)
        self.assertIn("edges", data)
        self.assertIn("graph_summary", data)
        self.assertGreaterEqual(data["edge_count"], 2)
        topo = graph_topology_endpoint(project=p)
        self.assertEqual(topo["status"], "success")
        self.assertGreaterEqual(topo["node_count"], 2)
        filtered = graph_topology_endpoint(project=p, relation="CONNECTS_TO")
        self.assertTrue(all(e["relation"] == "CONNECTS_TO" for e in filtered["edges"]))
        nb = graph_neighbors_endpoint(project=p, node_key="host:api-host.local", depth=1)
        self.assertEqual(nb["status"], "success")
        exp = graph_export_endpoint(project=p, format="graphml")
        self.assertIn("<graphml", exp.body.decode("utf-8") if isinstance(exp.body, (bytes, bytearray)) else str(exp.body))

    # ------------------------------------------------------------------ static UI wiring
    def test_frontend_topology_wiring(self):
        from pathlib import Path
        root = Path(__file__).resolve().parents[1]
        html = (root / "frontend" / "index.html").read_text(encoding="utf-8")
        attack_js = (root / "frontend" / "js" / "attack_surface.js").read_text(encoding="utf-8")
        domains_js = (root / "frontend" / "js" / "domains.js").read_text(encoding="utf-8")
        graph_js = (root / "frontend" / "js" / "graph_view.js").read_text(encoding="utf-8")
        self.assertIn("/static/js/graph_view.js", html)
        self.assertIn("openTopology()", html)
        self.assertIn("attackGraphSvgMount", html)
        self.assertIn("openTopology", attack_js)
        self.assertIn("renderAttackGraphSvg", attack_js)
        self.assertIn("proxsynthGraph.openModal", domains_js)
        self.assertIn("proxsynthGraph", graph_js)
        self.assertNotIn("innerHTML", graph_js.split("window.proxsynthGraph")[0])


if __name__ == "__main__":
    unittest.main()
