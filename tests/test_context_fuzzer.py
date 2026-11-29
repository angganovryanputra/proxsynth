"""
Unit tests for ProxSynth Context-Aware Parameter Fuzzer Engine.
Verifies parameter semantic inference, stack-matching payload selection, and fuzzing execution.
"""

import unittest
import asyncio
from unittest.mock import patch, AsyncMock
from backend.database import init_db
from backend.context_fuzzer import infer_parameter_context, fuzz_endpoint_contextual
from mcp_core.tools.injection import (
    proxsynth_fingerprint_techstack,
    proxsynth_get_context_payloads
)
import json


class TestContextFuzzer(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        init_db()

    def test_infer_parameter_context_patterns(self):
        # 1. Path & File
        ctx_file = infer_parameter_context("filename", "profile.jpg")
        self.assertEqual(ctx_file["param_context"], "PATH_FILE")
        self.assertIn("LFI", ctx_file["priority_vulns"])

        # 2. URL & Redirect
        ctx_url = infer_parameter_context("redirect_to", "https://partner.com/auth")
        self.assertEqual(ctx_url["param_context"], "URL_REDIRECT")
        self.assertIn("SSRF", ctx_url["priority_vulns"])

        # 3. Numeric ID
        ctx_num = infer_parameter_context("order_id", "1024")
        self.assertEqual(ctx_num["param_context"], "NUMERIC")
        self.assertIn("SQLI", ctx_num["priority_vulns"])

        # 4. Code Template
        ctx_tmpl = infer_parameter_context("template", "{{user.name}}")
        self.assertEqual(ctx_tmpl["param_context"], "CODE_TEMPLATE")
        self.assertIn("SSTI", ctx_tmpl["priority_vulns"])

        # 5. JSON Object
        ctx_json = infer_parameter_context("config", '{"theme":"dark"}')
        self.assertEqual(ctx_json["param_context"], "JSON_OBJECT")
        self.assertIn("PROTOTYPE_POLLUTION", ctx_json["priority_vulns"])

    def test_fuzz_endpoint_contextual_query_params(self):
        async def _run():
            with patch("backend.context_fuzzer.run_fuzz_attack", new_callable=AsyncMock) as mock_fuzz:
                mock_fuzz.return_value = {
                    "vulnerabilities_confirmed": 1,
                    "summary": "1 anomaly detected",
                    "anomalies": [{"payload": "php://filter", "reason": "Base64 leaked"}]
                }

                res = await fuzz_endpoint_contextual(
                    url="http://target.local/page.php?file=about.php",
                    method="GET",
                    tech_stack="PHP",
                    project="default"
                )
                self.assertEqual(res["status"], "success")
                self.assertEqual(res["tech_stack"], "PHP")
                self.assertEqual(res["total_anomalies_confirmed"], 1)
                self.assertEqual(len(res["parameter_audits"]), 1)
                audit0 = res["parameter_audits"][0]
                self.assertEqual(audit0["target_param"], "file")
                self.assertEqual(audit0["inferred_context"], "PATH_FILE")
                self.assertIn("LFI", audit0["tested_vulnerabilities"])

                self.assertTrue(mock_fuzz.called)
                call_kwargs = mock_fuzz.call_args.kwargs
                self.assertIn("§", call_kwargs["base_url"])
                self.assertEqual(call_kwargs["method"], "GET")

        asyncio.run(_run())

    def test_fuzz_endpoint_contextual_json_body(self):
        async def _run():
            with patch("backend.context_fuzzer.run_fuzz_attack", new_callable=AsyncMock) as mock_fuzz:
                mock_fuzz.return_value = {
                    "vulnerabilities_confirmed": 0,
                    "summary": "Clean",
                    "anomalies": []
                }

                res = await fuzz_endpoint_contextual(
                    url="http://target.local/api/settings",
                    method="POST",
                    body='{"role":"user","theme":"dark"}',
                    tech_stack="NODE",
                    project="default"
                )
                self.assertEqual(res["status"], "success")
                self.assertEqual(res["tech_stack"], "NODE")
                self.assertGreaterEqual(res["total_parameters_audited"], 2)

        asyncio.run(_run())

    def test_mcp_tools_fingerprint_and_vault(self):
        async def _run():
            # 1. Test fingerprint MCP tool
            fp_json = await proxsynth_fingerprint_techstack(
                target_url="http://example.com/app",
                headers={"x-powered-by": "Express"}
            )
            fp_data = json.loads(fp_json)
            self.assertEqual(fp_data["status"], "success")
            self.assertEqual(fp_data["primary_stack"], "NODE")

            # 2. Test get_context_payloads MCP tool
            vault_json = await proxsynth_get_context_payloads(
                tech_stack="JAVA",
                vuln_category="SSTI"
            )
            vault_data = json.loads(vault_json)
            self.assertEqual(vault_data["status"], "success")
            self.assertGreater(vault_data["total_matched"], 0)

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
