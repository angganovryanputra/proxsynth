import unittest
from backend.database import SessionLocal, init_db, ChainRule, Finding, HttpLog
from backend.chain_engine import (
    extract_capabilities,
    load_rules,
    seed_default_chain_rules,
    synthesize_chains_from_rules,
    DEFAULT_CHAIN_RULES,
)


class _DummyFinding:
    def __init__(self, id, title, category="", description="", evidence="", severity="HIGH"):
        self.id = id
        self.title = title
        self.category = category
        self.description = description
        self.evidence = evidence
        self.severity = severity


class TestChainRules(unittest.TestCase):
    def setUp(self):
        init_db()
        self.db = SessionLocal()
        self.project = "test_chain_rules_proj"
        self._cleanup()

    def _cleanup(self):
        self.db.query(ChainRule).filter(ChainRule.project == self.project).delete()
        logs = self.db.query(HttpLog).filter(HttpLog.project == self.project).all()
        for l in logs:
            self.db.query(Finding).filter(Finding.log_id == l.id).delete()
            self.db.delete(l)
        self.db.commit()

    def tearDown(self):
        self._cleanup()
        self.db.close()

    def test_extract_capabilities_maps_findings(self):
        findings = [
            _DummyFinding(1, "SSRF in image fetch URL", category="SSRF", description="server-side request forgery"),
            _DummyFinding(2, "IDOR on /api/orders", category="BOLA", description="broken object level authorization"),
            _DummyFinding(3, "Reflected XSS in q", category="XSS", description="cross-site scripting"),
        ]
        caps = extract_capabilities(findings)
        self.assertIn("SSRF", caps)
        self.assertIn("BOLA_IDOR", caps)
        self.assertIn("XSS", caps)
        self.assertEqual(caps["SSRF"][0]["finding_id"], 1)

    def test_seed_default_rules_idempotent(self):
        seed_default_chain_rules()
        added2 = seed_default_chain_rules()
        self.assertEqual(added2, 0)
        rules = load_rules("default")
        names = {r["name"] for r in rules}
        self.assertIn("SSRF_TO_CLOUD_METADATA", names)
        self.assertIn("BOLA_TO_BFLA_ADMIN", names)

    def test_forward_chaining_ssrf_to_cloud_chain(self):
        findings = [
            _DummyFinding(11, "SSRF in URL parameter", category="SSRF",
                          description="server-side request forgery on url param"),
        ]
        res = synthesize_chains_from_rules(project=self.project, min_confidence=0.5, findings=findings)
        self.assertEqual(res["status"], "success")
        self.assertIn("SSRF", res["capabilities"])
        self.assertIn("CLOUD_METADATA", res["derived_capabilities"])
        names = {c["rule_name"] for c in res["chains"]}
        self.assertIn("SSRF_TO_CLOUD_METADATA", names)
        chain = next(c for c in res["chains"] if c["rule_name"] == "SSRF_TO_CLOUD_METADATA")
        self.assertEqual(chain["severity"], "CRITICAL")
        self.assertEqual(chain["total_hops"], 3)
        self.assertEqual(chain["hops"][0]["hop_index"], 1)
        self.assertEqual(chain["hops"][0]["finding_id"], 11)

    def test_forward_chaining_multi_rule_chain_progression(self):
        # LOGIC_FLAW produces BFLA, which together with BOLA produces ADMIN_ACCESS
        findings = [
            _DummyFinding(21, "Business logic negative amount", category="BUSINESS_LOGIC",
                          description="business logic flaw in checkout"),
            _DummyFinding(22, "BOLA on order id", category="BOLA",
                          description="broken object level authorization"),
            _DummyFinding(23, "Privilege escalation via verb tamper", category="BFLA",
                          description="broken function level authorization admin"),
        ]
        res = synthesize_chains_from_rules(project=self.project, min_confidence=0.4, findings=findings)
        rule_names = {c["rule_name"] for c in res["chains"]}
        self.assertIn("BOLA_TO_BFLA_ADMIN", rule_names)
        self.assertIn("LOGIC_FLAW_TO_BFLA", rule_names)
        self.assertIn("ADMIN_ACCESS", res["derived_capabilities"])

    def test_no_capabilities_yields_no_chains(self):
        res = synthesize_chains_from_rules(
            project=self.project, min_confidence=0.5,
            findings=[_DummyFinding(99, "Info banner", category="INFO", description="server header")]
        )
        self.assertEqual(res["synthesized_chains_count"], 0)
        self.assertEqual(res["chains"], [])


if __name__ == "__main__":
    unittest.main()
