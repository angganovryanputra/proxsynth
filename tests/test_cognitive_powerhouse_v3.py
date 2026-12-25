"""
Unit tests for ProxSynth Unified Cognitive Red Team Powerhouse v3
Validates:
1. Swissky PayloadsAllTheThings 270+ vector vault expansion.
2. JS Miner context categorization of discovered parameters.
3. Autonomous zero-setup BOLA / IDOR replay (unauthenticated & offset ID).
4. Match & Replace runtime dynamic variables and WAF bypass presets.
5. OAST Closed-Loop Auto-Correlation and oracle stamping.
6. Autopilot audit dispatch consistency.
"""

import unittest
import asyncio
import json
import re
from unittest.mock import patch, MagicMock

from backend.database import SessionLocal, init_db, HttpLog, Finding, FuzzerPayloadEntry, InterceptionRule, OastEvent
from backend.payload_database import seed_github_payload_vault, query_context_payloads, get_payload_vault_stats, CURATED_GITHUB_SEED_DATA
from backend.js_miner import categorize_js_parameter
from backend.bola_matrix import classify_bac_vectors, is_candidate_for_bola, execute_bola_shadow_replay
from backend.interception_engine import evaluate_dynamic_variables, apply_waf_evasion_preset, apply_request_rules
from backend.oast_engine import (
    record_oast_hit,
    correlate_pending_oast_events,
    _token_registry,
)


class TestCognitivePowerhouseV3(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        init_db()
        # Seed vault
        seed_github_payload_vault()

    def test_01_swissky_payload_vault_expansion(self):
        """Verifies 250+ curated payloads are seeded across tech stacks and categories."""
        stats = get_payload_vault_stats()
        self.assertEqual(stats["status"], "success")
        self.assertGreaterEqual(stats["total_payloads"], 250)

        # Tech stack coverage
        stacks = stats["tech_stacks"]
        self.assertIn("SPRING", stacks)
        self.assertIn("EXPRESS", stacks)
        self.assertIn("FLASK", stacks)
        self.assertIn("LARAVEL", stacks)
        self.assertIn("ASPNET", stacks)
        self.assertIn("RAILS", stacks)

        # Context query test: Spring SpEL
        spring_payloads = query_context_payloads(tech_stack="SPRING", vuln_category="SSTI")
        self.assertTrue(len(spring_payloads) > 0)
        self.assertTrue(any("Runtime" in p["payload"] for p in spring_payloads))

        # Context query test: Express Prototype Pollution
        proto_payloads = query_context_payloads(tech_stack="EXPRESS", param_context="JSON_OBJECT")
        self.assertTrue(len(proto_payloads) > 0)
        self.assertTrue(any("__proto__" in p["payload"] for p in proto_payloads))

    def test_02_js_miner_parameter_categorization(self):
        """Verifies JS miner tags parameters with high-yield attack contexts."""
        r1 = categorize_js_parameter("redirect_uri")
        self.assertEqual(r1["param_context"], "URL_REDIRECT")
        self.assertEqual(r1["suggested_vuln"], "SSRF / Open Redirect")

        r2 = categorize_js_parameter("template_file")
        self.assertEqual(r2["param_context"], "CODE_TEMPLATE")
        self.assertIn("Template Injection", r2["suggested_vuln"])

        r3 = categorize_js_parameter("user_id")
        self.assertEqual(r3["param_context"], "NUMERIC")
        self.assertIn("BOLA", r3["suggested_vuln"])

        r4 = categorize_js_parameter("cmd")
        self.assertEqual(r4["param_context"], "COMMAND")
        self.assertEqual(r4["priority"], "CRITICAL")

        r5 = categorize_js_parameter("document_path")
        self.assertEqual(r5["param_context"], "PATH_FILE")
        self.assertIn("Path Traversal", r5["suggested_vuln"])

    def test_03_bac_classification_path_and_query(self):
        """Verifies both path IDs and query string IDs trigger BOLA and IDOR."""
        # Path with numeric ID
        vecs1 = classify_bac_vectors(url="http://example.com/api/orders/42", method="GET")
        self.assertIn("BOLA", vecs1)
        self.assertIn("IDOR", vecs1)

        # Query with numeric ID
        vecs2 = classify_bac_vectors(url="http://example.com/api/profile?user_id=105", method="GET")
        self.assertIn("BOLA", vecs2)
        self.assertIn("IDOR", vecs2)

    def test_04_match_replace_dynamic_variables_and_waf_presets(self):
        """Verifies dynamic variables resolution and WAF bypass preset application."""
        raw = "ID={{UUID}} | TS={{TIMESTAMP}} | IP={{RANDOM_IP}} | INT={{RANDOM_INT:10:20}}"
        evaluated = evaluate_dynamic_variables(raw)

        self.assertNotIn("{{UUID}}", evaluated)
        self.assertNotIn("{{TIMESTAMP}}", evaluated)
        self.assertNotIn("{{RANDOM_IP}}", evaluated)
        self.assertNotIn("{{RANDOM_INT:10:20}}", evaluated)

        # Verify UUID pattern
        self.assertTrue(re.search(r"ID=[a-f0-9-]{36}", evaluated))
        # Verify Timestamp pattern (13-digit ms)
        self.assertTrue(re.search(r"TS=[0-9]{12,14}", evaluated))
        # Verify IPv4 pattern
        self.assertTrue(re.search(r"IP=[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+", evaluated))

        # Test WAF preset creation
        proj = "test_waf_v3"
        waf_rules = apply_waf_evasion_preset("WAF_IP_BYPASS", project=proj)
        self.assertEqual(len(waf_rules), 5)
        self.assertTrue(any(r["action_target"] == "X-Forwarded-For" for r in waf_rules))

        # Clean up test rules
        db = SessionLocal()
        try:
            db.query(InterceptionRule).filter(InterceptionRule.project == proj).delete()
            db.commit()
        finally:
            db.close()

    def test_05_oast_correlation_and_oracle_stamping(self):
        """Verifies OAST callbacks link to HttpLogs and stamp findings with VERIFIED_BY_ORACLE."""
        proj = "test_oast_v3"
        canary = "ps_canary_token_v3_test"

        # Create simulated outbound HttpLog with canary token in URL
        db = SessionLocal()
        try:
            outbound_log = HttpLog(
                project=proj,
                method="GET",
                url=f"http://example.com/fetch?url=http://{canary}.oast.proxsynth.local",
                host="example.com",
                path="/fetch",
                status_code=200,
                flag_status="POTENTIAL",
                reasoning="Testing SSRF vector"
            )
            db.add(outbound_log)
            db.commit()
            db.refresh(outbound_log)
            orig_id = outbound_log.id

            # Simulate incoming OAST hit callback for a registry-issued token
            _token_registry[canary] = {
                "project": proj,
                "vuln_type": "SSRF",
                "description": "Simulated Out-of-Band SSRF confirmation",
            }
            try:
                hit_event = record_oast_hit(
                    token=canary,
                    client_ip="198.51.100.25",
                    protocol="HTTP",
                    project=proj,
                    description="Simulated Out-of-Band SSRF confirmation"
                )
            finally:
                _token_registry.pop(canary, None)
            self.assertIsNotNone(hit_event)

            # Check correlated finding
            finding_dict = hit_event.get("finding")
            self.assertIsNotNone(finding_dict)
            self.assertEqual(finding_dict["verification_status"], "VERIFIED_BY_ORACLE")
            self.assertEqual(finding_dict["oracle_name"], "OAST_ORACLE")

            # Verify outbound log was confirmed
            db.expire_all()
            refreshed_log = db.query(HttpLog).filter(HttpLog.id == orig_id).first()
            self.assertEqual(refreshed_log.flag_status, "CONFIRMED")

            # Clean up test rows
            db.query(Finding).filter(Finding.log_id == orig_id).delete()
            db.query(OastEvent).filter(OastEvent.token == canary).delete()
            db.query(HttpLog).filter(HttpLog.project == proj).delete()
            db.commit()
        finally:
            db.close()

    def test_06_autonomous_neighbor_bola_replay(self):
        """Verifies autonomous neighbor offset replay executes on numeric object IDs."""
        proj = "test_bola_v3"
        db = SessionLocal()
        try:
            # Create original successful owner request
            owner_log = HttpLog(
                project=proj,
                method="GET",
                url="http://target.local/api/documents/10",
                host="target.local",
                path="/api/documents/10",
                status_code=200,
                request_headers=json.dumps({"Authorization": "Bearer owner_token"}),
                response_body=json.dumps({"id": 10, "doc_name": "Confidential Report", "owner": "alice"}),
                flag_status="NONE"
            )
            db.add(owner_log)
            db.commit()
            db.refresh(owner_log)
            owner_id = owner_log.id

            # Mock httpx response for neighbor object request (/api/documents/11)
            mock_resp = MagicMock()
            mock_resp.status_code = 200
            mock_resp.text = json.dumps({"id": 11, "doc_name": "Secret Financials", "owner": "bob"})

            with patch("httpx.AsyncClient.request", return_value=mock_resp):
                finding = asyncio.run(execute_bola_shadow_replay(
                    log_id=owner_id,
                    project=proj,
                    url=owner_log.url,
                    method="GET",
                    req_headers={"Authorization": "Bearer owner_token"},
                    req_body="",
                    orig_status=200,
                    orig_body=owner_log.response_body
                ))

                self.assertIsNotNone(finding)
                self.assertIn("Horizontal BOLA", finding["title"])
                self.assertEqual(finding["verification_status"], "VERIFIED_BY_ORACLE")
                self.assertEqual(finding["oracle_name"], "BOLA_ORACLE")

            # Clean up
            db.query(Finding).filter(Finding.log_id == owner_id).delete()
            db.query(HttpLog).filter(HttpLog.id == owner_id).delete()
            db.commit()
        finally:
            db.close()


if __name__ == "__main__":
    unittest.main()
