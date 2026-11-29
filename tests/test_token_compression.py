import unittest
from backend.body_distiller import distill_response_body

class TestTokenCompression(unittest.TestCase):
    def test_distill_huge_html_respects_token_budget(self):
        huge_html = "<html><head><title>Portal</title></head><body>"
        huge_html += "<form action='/api/transfer' method='POST'><input name='account'/><input name='amount'/></form>"
        huge_html += "<div>" + ("Lorem ipsum dolor sit amet " * 2000) + "</div>"
        huge_html += "<p>Reflected: PAYLOAD123</p></body></html>"

        result = distill_response_body(
            huge_html,
            content_type="text/html",
            max_tokens=250,
            reflected_query="PAYLOAD123"
        )

        self.assertEqual(result["content_type"], "html")
        self.assertGreaterEqual(result["token_reduction_percent"], 85.0)
        self.assertTrue(any("PAYLOAD123" in str(r) for r in result["reflections"]))
        self.assertLessEqual(len(result["compact_summary"]), 1600)
        self.assertEqual(result["forms"][0]["action"], "/api/transfer")
        self.assertIn("estimated_tokens", result)
        self.assertLessEqual(result["estimated_tokens"], 300)

    def test_distill_huge_json_respects_token_budget(self):
        huge_json = '{"status": "ok", "users": [' + ', '.join([f'{{"id": {i}, "name": "User {i}", "secret": "s_{i}"}}' for i in range(500)]) + ']}'
        result = distill_response_body(
            huge_json,
            content_type="application/json",
            max_tokens=150
        )
        self.assertEqual(result["content_type"], "json")
        self.assertGreaterEqual(result["token_reduction_percent"], 85.0)
        self.assertIn("users", result["schema_summary"])
        self.assertIn("estimated_tokens", result)
        self.assertLessEqual(result["estimated_tokens"], 200)

if __name__ == "__main__":
    unittest.main()
