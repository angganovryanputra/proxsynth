import unittest
import asyncio
from datetime import datetime

from backend.database import (
    SessionLocal,
    init_db,
    HttpLog,
    Finding,
    AgentCommandLog
)
from backend.proxy_tunnel_wrapper import (
    get_agent_proxy_env,
    correlate_cli_command_to_traffic,
    wrap_cli_command_with_proxy
)
from mcp_core.gateway import (
    validate_ground_truth_log,
    GroundTruthValidationError
)
from backend.verification_gate import verify_vulnerability_candidate
from backend.cognitive_hexagon import verify_export_intent_router, autonomous_step_router


class TestCognitiveHarnessV2(unittest.TestCase):
    def setUp(self):
        init_db()
        self.db = SessionLocal()
        self.project = "test_cognitive_harness_v2_proj"

        # Cleanup test project
        logs = self.db.query(HttpLog).filter(HttpLog.project == self.project).all()
        for l in logs:
            self.db.delete(l)
        self.db.query(AgentCommandLog).filter(AgentCommandLog.project == self.project).delete()
        self.db.commit()

        # Seed valid HttpLog
        self.log = HttpLog(
            project=self.project,
            agent_id="test_agent",
            source="FORWARD_PROXY",
            method="GET",
            url="http://target.local/api/users?id=1",
            host="target.local",
            path="/api/users",
            status_code=200,
            flag_status="CLEAN",
            request_headers="{}",
            response_headers="{}",
            request_body="",
            response_body="{\"users\": [\"alice\"]}"
        )
        self.db.add(self.log)
        self.db.commit()
        self.db.refresh(self.log)

    def tearDown(self):
        logs = self.db.query(HttpLog).filter(HttpLog.project == self.project).all()
        for l in logs:
            self.db.delete(l)
        self.db.query(AgentCommandLog).filter(AgentCommandLog.project == self.project).delete()
        self.db.commit()
        self.db.close()

    def test_01_finding_verification_status_and_migration(self):
        finding = Finding(
            log_id=self.log.id,
            title="SQL Injection in ID Parameter",
            severity="HIGH",
            category="SQLI",
            verification_status="VERIFIED_BY_ORACLE",
            oracle_name="DIFFERENTIAL_SEMANTIC_ORACLE",
            evidence="Boolean true/false divergence confirmed"
        )
        self.db.add(finding)
        self.db.commit()
        self.db.refresh(finding)

        d = finding.to_dict()
        self.assertEqual(d["verification_status"], "VERIFIED_BY_ORACLE")
        self.assertEqual(d["oracle_name"], "DIFFERENTIAL_SEMANTIC_ORACLE")
        self.assertEqual(d["severity"], "HIGH")

    def test_02_proxy_tunnel_wrapper_and_env(self):
        env = get_agent_proxy_env(project=self.project, agent_id="agent_sec")
        self.assertIn("HTTP_PROXY", env)
        self.assertIn("127.0.0.1:8088", env["HTTP_PROXY"])
        self.assertEqual(env["PROXSYNTH_PROJECT"], self.project)
        self.assertEqual(env["PROXSYNTH_AGENT"], "agent_sec")

        wrapped_cmd = wrap_cli_command_with_proxy(
            "curl http://target.local/admin",
            project=self.project,
            agent_id="agent_sec"
        )
        self.assertIn("-x http://127.0.0.1:8088", wrapped_cmd)
        self.assertIn(f"-H \"X-Proxsynth-Project: {self.project}\"", wrapped_cmd)

    def test_03_correlate_cli_command_to_traffic(self):
        cmd = AgentCommandLog(
            project=self.project,
            agent_id="agent_sec",
            command="curl http://target.local/api/users?id=1",
            tool_name="terminal",
            status="SUCCESS"
        )
        self.db.add(cmd)
        self.db.commit()
        self.db.refresh(cmd)

        matched_cmd_id = correlate_cli_command_to_traffic(
            db=self.db,
            project=self.project,
            agent_id="agent_sec",
            url="http://target.local/api/users?id=1",
            path="/api/users"
        )
        self.assertEqual(matched_cmd_id, cmd.id)

    def test_04_anti_hallucination_gate_rejection(self):
        # 1. Non-existent log_id must raise GroundTruthValidationError
        with self.assertRaises(GroundTruthValidationError) as ctx:
            validate_ground_truth_log(self.db, self.project, log_id=987654321)
        self.assertEqual(ctx.exception.error_code, "ANTI_HALLUCINATION_GATE_REJECTED")

        # 2. None log_id must raise GroundTruthValidationError
        with self.assertRaises(GroundTruthValidationError):
            validate_ground_truth_log(self.db, self.project, log_id=None)

        # 3. Real log_id must pass validation
        validated = validate_ground_truth_log(self.db, self.project, log_id=self.log.id)
        self.assertEqual(validated.id, self.log.id)

    def test_05_verify_export_anti_hallucination(self):
        # Must reject hallucinated finding / log IDs
        res = asyncio.run(verify_export_intent_router(
            finding_id=999999,
            log_id=999999,
            project=self.project
        ))
        self.assertEqual(res.get("status"), "rejected")
        self.assertEqual(res.get("error_code"), "ANTI_HALLUCINATION_GATE_REJECTED")

    def test_06_verification_gate_oracle_stamping(self):
        finding = Finding(
            log_id=self.log.id,
            title="Candidate Reflected XSS",
            severity="HIGH",
            category="XSS",
            verification_status="UNVERIFIED",
            evidence="alert(1)"
        )
        self.db.add(finding)
        self.db.commit()
        self.db.refresh(finding)

        res = asyncio.run(verify_vulnerability_candidate(
            finding_id=finding.id,
            project=self.project
        ))
        self.assertIn("verdict", res)
        self.assertIn("oracle_engine", res)

        # Check that finding in DB was updated with oracle stamp
        self.db.refresh(finding)
        self.assertIn(finding.verification_status, ["VERIFIED_BY_ORACLE", "FALSE_POSITIVE", "UNVERIFIED"])
        self.assertNotEqual(finding.oracle_name, "NONE")

    def test_07_proxsynth_get_proxy_env_mcp_tool(self):
        from mcp_core.tools.context import proxsynth_get_proxy_env
        import json
        res_str = asyncio.run(proxsynth_get_proxy_env(project=self.project))
        res = json.loads(res_str)
        self.assertEqual(res["status"], "success")
        self.assertEqual(res["project"], self.project)
        self.assertIn("environment_variables", res)
        self.assertIn("127.0.0.1:8088", res["environment_variables"]["HTTP_PROXY"])


if __name__ == "__main__":
    unittest.main()
