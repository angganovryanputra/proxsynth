import unittest
from backend.waf_mutator import mutate_payload
from backend.exploit_chainer import CLOUD_METADATA_VECTORS, _generate_chain_poc_script
from backend.oast_sprayer import CANARY_HEADER_CANDIDATES, spray_oast_canaries

class TestRedTeamEnhancements(unittest.TestCase):
    def test_waf_unicode_homoglyph_mutation(self):
        res = mutate_payload("SELECT * FROM users", strategy="UNICODE")
        self.assertIn("mutations", res)
        mutations = [m["payload"] for m in res.get("mutations", [])]
        self.assertTrue(len(mutations) > 0)
        # Unicode homoglyph replaces standard ASCII characters
        self.assertTrue(any("SELECT" not in m or "FROM" not in m for m in mutations))

    def test_waf_json_unicode_escape_mutation(self):
        res = mutate_payload("' OR 1=1--", strategy="JSON_ESCAPE")
        self.assertIn("mutations", res)
        mutations = [m["payload"] for m in res.get("mutations", [])]
        self.assertTrue(len(mutations) > 0)
        self.assertTrue(any(r"\u0027" in m for m in mutations))

    def test_waf_chunked_mutation(self):
        res = mutate_payload("SELECT 1", strategy="CHUNKED")
        self.assertIn("mutations", res)
        mutations = [m["payload"] for m in res.get("mutations", [])]
        self.assertTrue(len(mutations) > 0)
        # Chunked payload must terminate with 0\r\n\r\n
        self.assertTrue(any(m.endswith("0\r\n\r\n") for m in mutations))

    def test_cloud_imdsv2_vector_present(self):
        # Verify AWS IMDSv2 session token extraction is in CLOUD_METADATA_VECTORS
        has_imdsv2 = any(
            v.get("provider") == "AWS_IMDSV2" or "X-aws-ec2-metadata-token" in str(v.get("headers", {}))
            for v in CLOUD_METADATA_VECTORS
        )
        self.assertTrue(has_imdsv2, "AWS IMDSv2 token retrieval vector must be present")

    def test_imdsv2_poc_script_generation(self):
        hops = [
            {
                "hop_index": 1,
                "hop_type": "INITIAL_FOOTHOLD",
                "title": "SSRF Foothold",
                "target_url": "http://target.local/api/fetch",
                "parameter": "url",
            },
            {
                "hop_index": 2,
                "hop_type": "CLOUD_METADATA_PROBE",
                "title": "AWS IMDSv2 Session Token Pivot",
                "target_url": "http://169.254.169.254/latest/api/token",
            },
            {
                "hop_index": 3,
                "hop_type": "CROWN_JEWEL_COMPROMISE",
                "title": "Cloud Takeover",
            }
        ]
        script = _generate_chain_poc_script("test_chain_imdsv2", "SSRF_CLOUD_PIVOT", hops)
        self.assertIn("X-aws-ec2-metadata-token-ttl-seconds", script)
        self.assertIn("/latest/api/token", script)
        self.assertIn("X-aws-ec2-metadata-token", script)

    def test_oast_sprayer_hidden_headers_config(self):
        required_headers = [
            "X-Forwarded-For",
            "X-Real-IP",
            "X-Wap-Profile",
            "Contact",
            "True-Client-IP",
            "X-Originating-IP",
            "X-Forwarded-Host"
        ]
        for h in required_headers:
            self.assertIn(h, CANARY_HEADER_CANDIDATES, f"Header candidate {h} must be defined in CANARY_HEADER_CANDIDATES")

    def test_oast_sprayer_header_injection_inventory(self):
        import asyncio
        from unittest.mock import patch, MagicMock
        import httpx

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.headers = {"Content-Type": "text/html"}
        mock_resp.text = "OK"

        async def _mock_request(*args, **kwargs):
            return mock_resp

        async def _run():
            with patch.object(httpx.AsyncClient, "request", side_effect=_mock_request):
                return await spray_oast_canaries(
                    target_url="http://mock-target.local/test",
                    vuln_types=["ssrf"],
                    spray_headers=True,
                    project="test_proj"
                )

        res = asyncio.run(_run())
        self.assertEqual(res["status"], "COMPLETED")
        self.assertIn("headers_tested", res)
        self.assertTrue(len(res["headers_tested"]) > 0)
        # Check that canary inventory recorded header entries
        header_canaries = [c for c in res["canary_inventory"] if c["param"].startswith("header:")]
        self.assertTrue(len(header_canaries) >= len(CANARY_HEADER_CANDIDATES))

if __name__ == "__main__":
    unittest.main()

