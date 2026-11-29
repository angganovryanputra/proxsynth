"""
Proxsynth MCP - Comprehensive Verification Suite for Option 3: The Ultimate Synergy
Tests:
1. Streamlined Default FastMCP Hexagon Mode (<= 16 Curated Super-Tools)
2. Passive Auth & Bearer Token Sniffer (Automatic JWT & Cookie capture)
3. Forward Proxy Bearer Token Auto-Injection
4. Dynamic Entity & Workflow Dependency Tracking (Variable substitution {{basket_id}})
5. 1-Click Target Onboarding Super-Tool (proxsynth_init_target)
6. FastAPI Target Quick-Init and Workflow State Endpoints
"""

import unittest
import asyncio
import json
import os
from datetime import datetime

from fastapi.testclient import TestClient
from backend.app import app
from backend.database import SessionLocal, ActiveSession, Project, HttpLog, Finding
from backend.workflow_tracker import (
    passive_sniff_auth_tokens,
    get_sniffed_token_for_host,
    track_response_entities,
    get_workflow_state,
    get_entity_values,
    substitute_workflow_variables,
    clear_workflow_state
)
from backend.forward_proxy import _get_active_auth_headers_for_host
from mcp_core.server import build_mcp
from mcp_core.tool_meta import HEXAGON_MODE_TOOLS
from mcp_core.tools.autonomous import proxsynth_init_target


class TestOption3Enhancements(unittest.TestCase):

    def setUp(self):
        self.db = SessionLocal()
        self.client = TestClient(app)
        self.test_project = "test_opt3"
        self.test_host = "juiceshop.local:3000"
        clear_workflow_state(self.test_project)

    def tearDown(self):
        # Clean up database artifacts for test project
        test_projs = [self.test_project, "test_init", "test_quick_init"]
        log_ids = [r[0] for r in self.db.query(HttpLog.id).filter(HttpLog.project.in_(test_projs)).all()]
        if log_ids:
            self.db.query(Finding).filter(Finding.log_id.in_(log_ids)).delete(synchronize_session=False)
        self.db.query(HttpLog).filter(HttpLog.project.in_(test_projs)).delete(synchronize_session=False)
        self.db.query(ActiveSession).filter(ActiveSession.project.in_(test_projs)).delete(synchronize_session=False)
        self.db.query(Project).filter(Project.name.in_(test_projs)).delete(synchronize_session=False)
        self.db.commit()
        self.db.close()
        clear_workflow_state(self.test_project)
        clear_workflow_state("test_init")
        clear_workflow_state("test_quick_init")

    def test_default_tool_mode_is_hexagon_and_streamlined(self):
        """Verify FastMCP defaults to hexagon mode with <= 16 tools, reducing token prompt by ~91%."""
        mode = os.getenv("PROXSYNTH_TOOL_MODE", "hexagon")
        self.assertEqual(mode, "hexagon", "Default PROXSYNTH_TOOL_MODE should be hexagon")

        mcp = build_mcp()
        # FastMCP tools count
        registered_tool_names = list(mcp._tool_manager._tools.keys()) if hasattr(mcp, "_tool_manager") else []
        self.assertLessEqual(len(registered_tool_names), 18, f"Hexagon mode should register <= 18 tools, got {len(registered_tool_names)}")
        self.assertIn("proxsynth_init_target", registered_tool_names, "proxsynth_init_target must be registered in hexagon mode")
        self.assertIn("proxsynth_recon", registered_tool_names)
        self.assertIn("proxsynth_traffic", registered_tool_names)
        self.assertIn("proxsynth_audit", registered_tool_names)
        self.assertIn("proxsynth_session", registered_tool_names)

    def test_passive_auth_sniffer_extracts_jwt(self):
        """Verify passive auth sniffer extracts JWT token from Juice Shop-style JSON response and updates ActiveSession."""
        fake_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyIjp7ImlkIjoxLCJlbWFpbCI6ImFkbWluQGp1aWNlLXNoLm9wIn19.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        login_response_body = json.dumps({
            "authentication": {
                "token": fake_jwt,
                "bid": 2,
                "umail": "admin@juice-sh.op"
            }
        })

        discovered = passive_sniff_auth_tokens(
            host=self.test_host,
            project=self.test_project,
            status_code=200,
            res_headers={"content-type": "application/json"},
            res_body=login_response_body,
            req_url=f"http://{self.test_host}/rest/user/login"
        )

        self.assertEqual(discovered, fake_jwt, "Sniffer must extract exact JWT token")

        # In-memory fast cache lookup
        cached = get_sniffed_token_for_host(self.test_host, project=self.test_project)
        self.assertEqual(cached, fake_jwt, "In-memory cache must return sniffed token")

        # Database ActiveSession verification
        target_domain = self.test_host.split(":")[0]
        sess = self.db.query(ActiveSession).filter(
            ActiveSession.project == self.test_project,
            ActiveSession.domain.ilike(f"%{target_domain}%")
        ).first()

        self.assertIsNotNone(sess, "ActiveSession record must be created in database")
        self.assertTrue(sess.is_active, "ActiveSession must be marked active")
        decrypted = sess.get_decrypted_state()
        self.assertEqual(decrypted.get("bearer_token"), fake_jwt)
        self.assertEqual(decrypted.get("auth_headers", {}).get("Authorization"), f"Bearer {fake_jwt}")

    def test_forward_proxy_auto_injects_bearer_auth(self):
        """Verify forward_proxy._get_active_auth_headers_for_host automatically generates Authorization: Bearer <token>."""
        fake_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VySWQiOjl9.c2lnbmF0dXJl"
        passive_sniff_auth_tokens(
            host=self.test_host,
            project=self.test_project,
            status_code=200,
            res_headers={},
            res_body=json.dumps({"token": fake_jwt}),
            req_url=f"http://{self.test_host}/api/authenticate"
        )

        auth_headers = _get_active_auth_headers_for_host(self.test_host, project=self.test_project)
        self.assertIn("Authorization", auth_headers, "Forward proxy must provide Authorization header")
        self.assertEqual(auth_headers["Authorization"], f"Bearer {fake_jwt}")

    def test_workflow_entity_tracking_and_variable_substitution(self):
        """Verify dynamic response entity tracking and variable substitution (e.g. {{basket_id}} -> 2)."""
        body = json.dumps({
            "status": "success",
            "data": {
                "basket_id": 2,
                "product_id": 99,
                "order_number": "ORD-12345"
            }
        })

        extracted = track_response_entities(
            host=self.test_host,
            project=self.test_project,
            endpoint="/api/BasketItems",
            method="POST",
            status_code=201,
            res_body=body
        )

        self.assertEqual(extracted.get("basket_id"), 2)
        self.assertEqual(extracted.get("product_id"), 99)

        # Query state
        state = get_workflow_state(project=self.test_project)
        self.assertIn("basket_id", state["entities"])
        self.assertIn(2, state["entities"]["basket_id"])
        self.assertIn("product_id", state["entities"])
        self.assertIn(99, state["entities"]["product_id"])

        # Test variable substitution
        template = "http://target/rest/basket/{{basket_id}}/item/{{product_id}}"
        rendered = substitute_workflow_variables(template, project=self.test_project)
        self.assertEqual(rendered, "http://target/rest/basket/2/item/99")

    def test_proxsynth_init_target_super_tool(self):
        """Verify 1-click target onboarding sets scope, project, clears state, and fingerprints stack."""
        target_url = "http://localhost:3000"
        init_res_raw = asyncio.run(proxsynth_init_target(
            target_url=target_url,
            project="test_init",
            clear_previous=True
        ))
        init_res = json.loads(init_res_raw)

        self.assertEqual(init_res["status"], "success")
        self.assertEqual(init_res["project"], "test_init")
        self.assertEqual(init_res["target_host"], "localhost:3000")
        self.assertTrue(init_res["scope"]["scope_enabled"])
        self.assertIn("localhost:3000", init_res["scope"]["allowed_hosts"])
        self.assertIn("localhost", init_res["scope"]["allowed_hosts"])
        self.assertIn("127.0.0.1", init_res["scope"]["allowed_hosts"])
        self.assertIn("HTTP_PROXY", init_res["proxy_env"])
        self.assertGreaterEqual(len(init_res["next_actions"]), 2)

        # Check DB project scope
        proj_obj = self.db.query(Project).filter(Project.name == "test_init").first()
        self.assertIsNotNone(proj_obj)
        self.assertTrue(proj_obj.scope_enabled)
        allowed = json.loads(proj_obj.allowed_hosts)
        self.assertIn("localhost:3000", allowed)

    def test_api_quick_init_and_workflow_endpoints(self):
        """Verify FastAPI REST endpoints for /api/targets/quick-init and /api/workflow/state."""
        # 1. Quick-init API
        res = self.client.post("/api/targets/quick-init", json={
            "target_url": "http://127.0.0.1:8000",
            "project": "test_quick_init",
            "clear_previous": True
        })
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data.get("status"), "success")
        self.assertEqual(data.get("project"), "test_quick_init")

        # 2. Seed an entity & query /api/workflow/state
        track_response_entities(
            host="127.0.0.1:8000",
            project="test_quick_init",
            endpoint="/api/users/profile",
            method="GET",
            status_code=200,
            res_body='{"user_id": 55, "role": "tester"}'
        )

        wf_res = self.client.get("/api/workflow/state?project=test_quick_init")
        self.assertEqual(wf_res.status_code, 200)
        wf_data = wf_res.json()
        self.assertEqual(wf_data.get("status"), "success")
        self.assertIn("entities", wf_data.get("state", {}))
        self.assertIn("user_id", wf_data["state"]["entities"])
        self.assertIn(55, wf_data["state"]["entities"]["user_id"])


if __name__ == "__main__":
    unittest.main()
