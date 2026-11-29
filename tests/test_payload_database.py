"""
Unit tests for ProxSynth Curated GitHub Payload Vault in SQLite Database.
Verifies seeding, indexed querying by tech stack and parameter context, and custom imports.
"""

import unittest
from backend.database import SessionLocal, init_db, FuzzerPayloadEntry
from backend.payload_database import (
    seed_github_payload_vault,
    query_context_payloads,
    import_custom_payload,
    get_payload_vault_stats
)


class TestPayloadDatabase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        init_db()
        seed_github_payload_vault(force=True)

    def test_seeding_integrity(self):
        stats = get_payload_vault_stats()
        self.assertEqual(stats["status"], "success")
        self.assertGreaterEqual(stats["total_payloads"], 20)
        self.assertIn("SQLI", stats["categories"])
        self.assertIn("SSTI", stats["categories"])
        self.assertIn("LFI", stats["categories"])
        self.assertIn("SSRF", stats["categories"])
        self.assertIn("PROTOTYPE_POLLUTION", stats["categories"])

    def test_query_java_ssti(self):
        payloads = query_context_payloads(
            tech_stack="JAVA",
            vuln_category="SSTI",
            param_context="CODE_TEMPLATE"
        )
        self.assertGreater(len(payloads), 0)
        payload_texts = [p["payload"] for p in payloads]
        # Should include Spring SpEL or FreeMarker
        self.assertTrue(any("java.lang.Runtime" in t or "freemarker" in t for t in payload_texts))

    def test_query_php_lfi(self):
        payloads = query_context_payloads(
            tech_stack="PHP",
            vuln_category="LFI",
            param_context="PATH_FILE"
        )
        self.assertGreater(len(payloads), 0)
        payload_texts = [p["payload"] for p in payloads]
        # Should include PHP filter wrappers
        self.assertTrue(any("php://filter" in t or "../" in t for t in payload_texts))

    def test_query_node_prototype_pollution(self):
        payloads = query_context_payloads(
            tech_stack="NODE",
            vuln_category="PROTOTYPE_POLLUTION",
            param_context="JSON_OBJECT"
        )
        self.assertGreater(len(payloads), 0)
        payload_texts = [p["payload"] for p in payloads]
        self.assertTrue(any("__proto__" in t or "constructor" in t for t in payload_texts))

    def test_query_ssrf_cloud_metadata(self):
        payloads = query_context_payloads(
            tech_stack="ALL",
            vuln_category="SSRF",
            param_context="URL_REDIRECT"
        )
        self.assertGreater(len(payloads), 0)
        payload_texts = [p["payload"] for p in payloads]
        self.assertTrue(any("169.254.169.254" in t or "127.0.0.1" in t for t in payload_texts))

    def test_import_custom_payload(self):
        res = import_custom_payload(
            payload="<custom-exploit-poc>",
            vuln_category="XSS",
            tech_stack="REACT",
            param_context="STRING",
            description="Test custom react breakout",
            risk_level="CRITICAL"
        )
        self.assertEqual(res["status"], "success")
        self.assertEqual(res["entry"]["payload"], "<custom-exploit-poc>")
        self.assertEqual(res["entry"]["tech_stack"], "REACT")

        # Verify retrieval
        queried = query_context_payloads(tech_stack="REACT", vuln_category="XSS")
        self.assertTrue(any(p["payload"] == "<custom-exploit-poc>" for p in queried))


if __name__ == "__main__":
    unittest.main()
