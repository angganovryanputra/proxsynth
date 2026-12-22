import unittest
from backend.database import init_db, SessionLocal, WafProfile, FuzzerPayloadEntry
from backend.waf_mutator import (
    analyze_waf_response,
    mutate_payload,
    select_bypass_strategy,
    record_bypass_outcome,
    get_waf_profile,
    VENDOR_DEFAULT_STRATEGIES,
    ALL_STRATEGIES,
)
from backend.fuzzer import generate_waf_evasion_variants
from backend.payload_database import query_context_payloads, import_custom_payload


class TestWafAdaptive(unittest.TestCase):
    def setUp(self):
        init_db()
        self.project = "test_waf_adaptive_proj"
        self.host = "waf-adaptive.example.local"
        db = SessionLocal()
        try:
            db.query(WafProfile).filter(WafProfile.project == self.project).delete()
            db.query(FuzzerPayloadEntry).filter(FuzzerPayloadEntry.source == "WAF_ADAPTIVE_TEST").delete()
            db.commit()
        finally:
            db.close()

    def tearDown(self):
        db = SessionLocal()
        try:
            db.query(WafProfile).filter(WafProfile.project == self.project).delete()
            db.query(FuzzerPayloadEntry).filter(FuzzerPayloadEntry.source == "WAF_ADAPTIVE_TEST").delete()
            db.commit()
        finally:
            db.close()

    def test_analyze_waf_response_fingerprints_vendors_and_strategies(self):
        res = analyze_waf_response(
            status_code=403,
            headers={"CF-Ray": "abc123-SJC", "Server": "cloudflare"},
            body="Attention Required! | Cloudflare"
        )
        self.assertTrue(res["waf_detected"])
        self.assertTrue(res["is_blocked_response"])
        vendors = [v["vendor"] for v in res["vendors"]]
        self.assertIn("Cloudflare", vendors)
        cf = next(v for v in res["vendors"] if v["vendor"] == "Cloudflare")
        self.assertTrue(cf["default_strategies"])
        self.assertEqual(cf["default_strategies"], VENDOR_DEFAULT_STRATEGIES["Cloudflare"])

    def test_mutate_payload_emits_strategy_key_for_all_variants(self):
        res = mutate_payload("' UNION SELECT 1,2,3--", vuln_type="SQLI")
        self.assertGreater(res["mutation_count"], 10)
        strategies = {m["strategy"] for m in res["mutations"]}
        for expected in ("DOUBLE_URL_ENCODE", "CASE_ALTERNATE", "SQL_COMMENT_BREAK", "WHITESPACE_TWEAK", "NULL_BYTE"):
            self.assertIn(expected, strategies)
        for m in res["mutations"]:
            self.assertIn("strategy", m)
            self.assertIn("payload", m)
            self.assertIn("headers", m)

    def test_generate_waf_evasion_variants_legacy_shape_and_vendor_strategy(self):
        variants = generate_waf_evasion_variants("' OR 1=1--", vuln_type="SQLI")
        self.assertTrue(all("type" in v and "payload" in v for v in variants))
        types = [v["type"] for v in variants]
        self.assertIn("DOUBLE_URL_ENCODE", types)
        self.assertIn("GATEWAY_HEADER_BYPASS", types)
        self.assertIn("CHUNKED_TRANSFER_ENCODING", types)

        only_case = generate_waf_evasion_variants("SELECT * FROM users", strategy="CASE_ALTERNATE", vuln_type="SQLI")
        core = [v for v in only_case if v["strategy"] == "CASE_ALTERNATE"]
        self.assertGreaterEqual(len(core), 1)

    def test_bandit_feedback_updates_profile_and_strategy_selection(self):
        self.assertIsNone(get_waf_profile(self.project, self.host))
        # Reward CASE_ALTERNATE repeatedly and punish DOUBLE_URL_ENCODE
        for _ in range(4):
            record_bypass_outcome(self.project, self.host, "Cloudflare", "SQLI", "CASE_ALTERNATE", True)
            record_bypass_outcome(self.project, self.host, "Cloudflare", "SQLI", "DOUBLE_URL_ENCODE", False)

        profile = get_waf_profile(self.project, self.host)
        self.assertIsNotNone(profile)
        self.assertEqual(profile["vendor"], "Cloudflare")
        stats = profile["stats"]["SQLI"]
        self.assertEqual(stats["CASE_ALTERNATE"]["successes"], 4)
        self.assertEqual(stats["DOUBLE_URL_ENCODE"]["failures"], 4)

        top = select_bypass_strategy(profile, vuln_type="SQLI", top_k=2)
        self.assertEqual(top[0], "CASE_ALTERNATE")
        self.assertNotEqual(top[0], "DOUBLE_URL_ENCODE")

    def test_payload_vault_vendor_filter_and_dedup(self):
        p = "%2527%2520OR%25201%253D1--"
        r1 = import_custom_payload(
            payload=p,
            vuln_category="SQLI",
            description="vendor bound bypass",
            source="WAF_ADAPTIVE_TEST",
            tags="waf-bypass",
            waf_vendor="Cloudflare",
        )
        self.assertEqual(r1["status"], "success")
        self.assertEqual(r1["entry"]["waf_vendor"], "Cloudflare")

        r2 = import_custom_payload(
            payload=p,
            vuln_category="SQLI",
            description="vendor bound bypass duplicate",
            source="WAF_ADAPTIVE_TEST",
            waf_vendor="Cloudflare",
        )
        self.assertTrue(r2.get("deduplicated"))
        self.assertEqual(r2["id"], r1["id"])
        self.assertEqual(r2["entry"]["success_count"], 1)

        rows = query_context_payloads(vuln_category="SQLI", waf_vendor="Cloudflare", limit=200)
        self.assertTrue(any(row["payload"] == p for row in rows))
        # Vendor=Akamai must exclude a Cloudflare-only payload
        akamai_rows = query_context_payloads(vuln_category="SQLI", waf_vendor="Akamai", limit=500)
        self.assertFalse(any(row["id"] == r1["id"] for row in akamai_rows))


if __name__ == "__main__":
    unittest.main()
