"""Cross-domain reporting tests: multi-domain report, SARIF, Markdown, CycloneDX shape,
capability plan artifacts, and MCP platform routing (offline/mock)."""

import asyncio
import json
import os
import unittest
import uuid

from backend.database import SessionLocal, init_db, Finding, EvidenceRecord
from backend.evidence_store import store_blob
from backend.finding_store import record_finding
from backend.domain_report import build_domain_report, build_sarif_multidomain, build_markdown_multidomain
from backend.coverage_taxonomy import DOMAIN_CATEGORIES


class TestCrossDomainReporting(unittest.TestCase):
    def setUp(self):
        init_db()
        self.project = f"test_report_{uuid.uuid4().hex[:8]}"
        self.db = SessionLocal()
        self._old = os.environ.get("PROXSYNTH_TOOL_PROVIDER")
        os.environ["PROXSYNTH_TOOL_PROVIDER"] = "mock"
        from backend.tool_provisioner import reset_cache
        reset_cache()

    def tearDown(self):
        if self._old is None:
            os.environ.pop("PROXSYNTH_TOOL_PROVIDER", None)
        else:
            os.environ["PROXSYNTH_TOOL_PROVIDER"] = self._old
        try:
            ev_ids = [r[0] for r in self.db.query(EvidenceRecord.evidence_id).filter(EvidenceRecord.project == self.project).all()]
            if ev_ids:
                self.db.query(Finding).filter(Finding.evidence_id.in_(ev_ids)).delete(synchronize_session=False)
            self.db.query(EvidenceRecord).filter(EvidenceRecord.project == self.project).delete(synchronize_session=False)
            from backend.database import DomainCoverageCell, TargetAsset, TargetService
            self.db.query(DomainCoverageCell).filter(DomainCoverageCell.project == self.project).delete(synchronize_session=False)
            asset_ids = [a.id for a in self.db.query(TargetAsset).filter(TargetAsset.project == self.project).all()]
            if asset_ids:
                self.db.query(TargetService).filter(TargetService.asset_id.in_(asset_ids)).delete(synchronize_session=False)
            self.db.query(TargetAsset).filter(TargetAsset.project == self.project).delete(synchronize_session=False)
            self.db.commit()
        finally:
            self.db.close()

    def _mk_finding(self, platform, category, title, control="", mitre=""):
        ev = store_blob(self.project, "TOOL_OUTPUT", json.dumps({"verified": True, "title": title}),
                        filename=f"{platform.lower()}_{category}.json", platform=platform,
                        summary={"verified": True})
        r = record_finding(self.project, title, "HIGH", category, platform, ev["evidence_id"],
                           evidence_text="verified", control_ref=control, mitre_attack_id=mitre)
        self.assertEqual(r["status"], "created")
        return r["finding"]

    def test_multidomain_report_and_sarif(self):
        f1 = self._mk_finding("NETWORK", "SMB_SIGNING", "SMB signing disabled", control="CWE-757")
        f2 = self._mk_finding("AD", "KERBEROASTABLE", "Kerberoastable service account", control="T1558.003", mitre="T1558.003")
        f3 = self._mk_finding("OT", "PLAINTEXT_PROTOCOL", "Modbus plaintext", control="IEC62443-3-3/CR-4.1")
        rep = build_domain_report(self.project)
        self.assertEqual(rep["findings_total"], 3)
        self.assertIn("NETWORK", rep["by_platform"])
        self.assertIn("AD", rep["by_platform"])
        self.assertIn("OT", rep["by_platform"])
        self.assertEqual(rep["by_platform"]["AD"]["standards"], "MITRE ATT&CK")
        self.assertIn("IEC 62443", rep["by_platform"]["OT"]["standards"])
        sarif = build_sarif_multidomain(self.project)
        self.assertEqual(sarif["version"], "2.1.0")
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), 3)
        rule_ids = {r["ruleId"] for r in results}
        self.assertIn("NETWORK_SMB_SIGNING", rule_ids)
        self.assertIn("AD_KERBEROASTABLE", rule_ids)
        rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        ad_rule = [r for r in rules if r["id"] == "AD_KERBEROASTABLE"][0]
        self.assertIn("T1558.003", ad_rule["properties"]["tags"])
        md = build_markdown_multidomain(self.project)
        self.assertIn("NETWORK", md)
        self.assertIn("SMB signing disabled", md)

    def test_docker_artifacts_present(self):
        base = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docker")
        for name in ("kali-worker.Dockerfile", "docker-compose.yml", "versions.lock", "provision_entrypoint.sh"):
            self.assertTrue(os.path.exists(os.path.join(base, name)), f"missing docker/{name}")

    def test_mcp_platform_routing_recon_and_context(self):
        from mcp_core.tools.hexagon import proxsynth_recon, proxsynth_audit
        from mcp_core.tools.context import proxsynth_context
        raw = asyncio.run(proxsynth_recon(target="10.10.0.0/24", platform="network", project=self.project))
        data = json.loads(raw)
        self.assertEqual(data.get("platform"), "network")
        self.assertIn("classification", data)
        # context surface is available even when the domain module is absent
        ctx = json.loads(asyncio.run(proxsynth_context(action="features", platform="network", project=self.project)))
        self.assertEqual(ctx.get("status"), "success")
        self.assertEqual(ctx.get("platform"), "network")


if __name__ == "__main__":
    unittest.main()
