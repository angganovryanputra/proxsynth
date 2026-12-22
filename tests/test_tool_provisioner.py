"""Regression tests for the tool catalog + provisioner + capability preflight / MCP surfaces."""

import asyncio
import json
import os
import unittest
import uuid

from backend.database import SessionLocal, init_db, ToolCapability, AgentArtifact, CampaignRecord
from backend.tool_catalog import CAPABILITIES, get_capability, capabilities_for_platform, capability_plan
from backend import tool_provisioner as tp


class TestToolProvisioner(unittest.TestCase):
    def setUp(self):
        init_db()
        self.project = f"test_tools_{uuid.uuid4().hex[:8]}"
        self._old_provider = os.environ.get("PROXSYNTH_TOOL_PROVIDER")
        self._old_auto = os.environ.get("PROXSYNTH_TOOL_AUTOPROVISION")
        os.environ["PROXSYNTH_TOOL_PROVIDER"] = "mock"
        os.environ["PROXSYNTH_TOOL_AUTOPROVISION"] = "0"
        tp.reset_cache()

    def tearDown(self):
        if self._old_provider is None:
            os.environ.pop("PROXSYNTH_TOOL_PROVIDER", None)
        else:
            os.environ["PROXSYNTH_TOOL_PROVIDER"] = self._old_provider
        if self._old_auto is None:
            os.environ.pop("PROXSYNTH_TOOL_AUTOPROVISION", None)
        else:
            os.environ["PROXSYNTH_TOOL_AUTOPROVISION"] = self._old_auto
        tp.reset_cache()
        db = SessionLocal()
        try:
            db.query(ToolCapability).filter(ToolCapability.project == self.project).delete(synchronize_session=False)
            db.query(AgentArtifact).filter(AgentArtifact.project == self.project).delete(synchronize_session=False)
            db.commit()
        finally:
            db.close()

    def test_mock_probe_and_ensure_statuses(self):
        tp.set_mock_status("net.port_scan", "ready")
        r = tp.ensure("net.port_scan", project=self.project, provider="mock")
        self.assertEqual(r["status"], "ready")
        r2 = tp.ensure("net.smb", project=self.project, provider="mock")
        # missing binary but has fallback -> fallback
        self.assertEqual(r2["status"], "fallback")
        self.assertEqual(r2["fallback_py"], "backend.domain_network.smb_negotiate_fallback")
        r3 = tp.ensure("nope.unknown", project=self.project, provider="mock")
        self.assertEqual(r3["status"], "missing")

    def test_ensure_capabilities_reports_gaps_and_artifacts(self):
        tp.set_mock_status("net.port_scan", "ready")
        cid = f"eng_captest_{uuid.uuid4().hex[:6]}"
        res = tp.ensure_capabilities("network", project=self.project, campaign_id=cid, provider="mock")
        self.assertEqual(res["total"], len(capabilities_for_platform("network")))
        self.assertEqual(res["ready"], 1)
        self.assertIn("net.port_scan", res["capabilities"])
        self.assertNotIn("net.port_scan", res["gaps"])
        self.assertIn("net.smb", res["capabilities"])
        # capability_plan / capability_gap artifacts written
        db = SessionLocal()
        try:
            arts = db.query(AgentArtifact).filter(AgentArtifact.campaign_id == cid).all()
            kinds = {a.kind for a in arts}
            self.assertIn("capability_plan", kinds)
            self.assertIn("capability_gap", kinds)
            # ToolCapability rows persisted
            caps = db.query(ToolCapability).filter(ToolCapability.project == self.project).all()
            self.assertGreater(len(caps), 0)
        finally:
            db.close()

    def test_capability_plan_groups_packages(self):
        p = capability_plan("mobile")
        self.assertIn("apktool", p["apt_packages"])
        self.assertIn("frida-tools", p["apt_packages"])
        p2 = capability_plan("firmware")
        self.assertIn("cve-bin-tool", p2["pipx_packages"])
        self.assertIn("binwalk", p2["apt_packages"])

    def test_mcp_capabilities_and_provision_actions(self):
        from mcp_core.tools.hexagon import proxsynth_autonomous_step
        tp.set_mock_status("ad.discovery", "ready")
        raw = asyncio.run(proxsynth_autonomous_step(
            action="capabilities", platform="ad", project=self.project, campaign_id="eng_x",
        ))
        data = json.loads(raw)
        self.assertEqual(data["total"], len(capabilities_for_platform("ad")))
        self.assertEqual(data["capabilities"]["ad.discovery"]["status"], "ready")

    def test_mcp_context_capabilities_action(self):
        from mcp_core.tools.context import proxsynth_context
        raw = asyncio.run(proxsynth_context(action="capabilities", platform="network", project=self.project))
        data = json.loads(raw)
        self.assertEqual(data["status"], "success")
        self.assertEqual(data["total"], len(capabilities_for_platform("network")))
        self.assertTrue(any(c.get("capability_id") == "net.port_scan" for c in data["catalog"]))


if __name__ == "__main__":
    unittest.main()
