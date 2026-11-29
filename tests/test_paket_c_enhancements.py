"""
Proxsynth MCP - Comprehensive Verification Suite for Paket C Enhancements
Tests:
1. Mock Response Interception & Synthesis
2. Feedback-Driven SQL Dialect Detection & WAF Evasion Mutators
3. FastMCP Native Resources (traffic, findings, attack_surface, payloads)
4. FastMCP Native Prompts (autonomous_pentest_plan, triage_finding)
5. Super-tool proxsynth_batch_audit Execution
6. Adaptive Context Clamping
7. Clean Database State (No mock data, intact Swissky payload vault)
"""

import unittest
import asyncio
import json
import os

from backend.database import SessionLocal, HttpLog, Finding, Project, InterceptionRule, FuzzerPayloadEntry
from backend.interception_engine import apply_request_rules, add_interception_rule
from backend.fuzzer import (
    detect_sql_dialect,
    generate_waf_evasion_variants,
    SQL_DIALECT_EXTRACTION_PAYLOADS,
    detect_anomalies
)
from mcp_core.server import build_mcp
from mcp_core.tools.autonomous import proxsynth_batch_audit


class TestPaketCEnhancements(unittest.TestCase):

    def setUp(self):
        self.db = SessionLocal()

    def tearDown(self):
        # Cleanup any test interception rules
        self.db.query(InterceptionRule).filter(InterceptionRule.project == "test_paket_c").delete()
        self.db.commit()
        self.db.close()

    def test_clean_database_state(self):
        """Verify database has no dummy mock findings or traffic leftovers, and vault is intact."""
        findings_count = self.db.query(Finding).count()
        logs_count = self.db.query(HttpLog).count()
        payloads_count = self.db.query(FuzzerPayloadEntry).count()

        self.assertEqual(findings_count, 0, "Database should contain 0 mock findings")
        self.assertEqual(logs_count, 0, "Database should contain 0 mock traffic logs")
        self.assertGreaterEqual(payloads_count, 266, "Payload vault must retain Swissky 266+ vectors")

    def test_mock_response_interception(self):
        """Verify MOCK_RESPONSE interception rules return synthetic responses immediately."""
        rule_res = add_interception_rule(
            name="Mock Juice Shop Profile",
            rule_type="MOCK",
            match_url="*juiceshop.local/rest/user/profile*",
            match_method="GET",
            action_type="MOCK_RESPONSE",
            action_target="200",
            action_value='{"status": "success", "username": "admin@juice-sh.op", "role": "admin"}',
            action_extra={"headers": {"X-Custom-Mock": "Active"}},
            project="test_paket_c"
        )
        self.assertIn("id", rule_res, "Rule should be created successfully")

        # Test rule matching and response mocking
        is_mocked, method, url, headers, body, mock_res = apply_request_rules(
            method="GET",
            url="http://juiceshop.local/rest/user/profile",
            headers={"Host": "juiceshop.local"},
            body="",
            project="test_paket_c"
        )

        self.assertTrue(is_mocked, "Request should be flagged as mocked")
        self.assertIsNotNone(mock_res, "Mock response dictionary must be returned")
        self.assertEqual(mock_res.get("status_code"), 200)
        self.assertEqual(mock_res.get("headers", {}).get("X-Proxsynth-Mocked"), "1")
        self.assertEqual(mock_res.get("headers", {}).get("X-Custom-Mock"), "Active")
        self.assertIn("admin@juice-sh.op", mock_res.get("body", ""))

    def test_sql_dialect_detection_and_mutators(self):
        """Verify SQL dialect error pattern recognition across PostgreSQL, MySQL, SQLite, Oracle, MSSQL."""
        dialects = {
            "POSTGRESQL": "ERROR: syntax error at or near 'admin'",
            "MYSQL": "Warning: mysql_fetch_array(): You have an error in your SQL syntax",
            "SQLITE": "sqlite3::sqlexception: near \"SELECT\": syntax error",
            "ORACLE": "ORA-00933: SQL command not properly ended",
            "MSSQL": "Unclosed quotation mark after the character string 'admin'"
        }

        for dialect, err_msg in dialects.items():
            detected = detect_sql_dialect(err_msg)
            self.assertEqual(detected, dialect, f"Should detect {dialect} dialect")
            self.assertIn(dialect, SQL_DIALECT_EXTRACTION_PAYLOADS, f"{dialect} must have extraction payloads")
            self.assertGreater(len(SQL_DIALECT_EXTRACTION_PAYLOADS[dialect]), 0)

    def test_waf_evasion_variants(self):
        """Verify WAF evasion mutator generates chunked, double URL encode, and whitespace variants."""
        payload = "' UNION SELECT 1,2,3--"
        variants = generate_waf_evasion_variants(payload)
        types = [v["type"] for v in variants]

        self.assertIn("DOUBLE_URL_ENCODE", types)
        self.assertIn("CHUNKED_TRANSFER_ENCODING", types)
        self.assertIn("WHITESPACE_TAB_ENCODE", types)
        self.assertIn("GATEWAY_HEADER_BYPASS", types)

        # Check chunked variant headers
        chunked = next(v for v in variants if v["type"] == "CHUNKED_TRANSFER_ENCODING")
        self.assertEqual(chunked.get("headers", {}).get("Transfer-Encoding"), "chunked")

    def test_mcp_native_resources(self):
        """Verify FastMCP native resources are registered and return valid JSON."""
        mcp = build_mcp()
        resources = mcp._resource_manager.list_resources()
        uris = [str(r.uri) for r in resources]

        expected_uris = [
            "resource://traffic/latest",
            "resource://findings/confirmed",
            "resource://attack_surface/graph",
            "resource://payloads/vault"
        ]

        for expected in expected_uris:
            self.assertIn(expected, uris, f"Resource {expected} must be registered on FastMCP")

    def test_mcp_native_prompts(self):
        """Verify FastMCP native prompts are registered and produce actionable plans."""
        mcp = build_mcp()
        prompts = mcp._prompt_manager.list_prompts()
        names = [p.name for p in prompts]

        self.assertIn("autonomous_pentest_plan", names)
        self.assertIn("triage_finding", names)

    def test_proxsynth_batch_audit_super_tool(self):
        """Verify proxsynth_batch_audit super-tool executes and returns structured JSON."""
        async def _run():
            res_str = await proxsynth_batch_audit(
                target_urls=["http://127.0.0.1:8080/rest/products/search?q=test"],
                max_payloads_per_param=2,
                concurrency=2
            )
            data = json.loads(res_str)
            self.assertIn("status", data)
            self.assertIn("total_endpoints_audited", data)
            self.assertIn("results", data)
            self.assertEqual(data["total_endpoints_audited"], 1)

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
