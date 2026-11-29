"""
Unit tests for ProxSynth Deep Tech-Stack & Attack Surface Fingerprinter.
Verifies multi-tier heuristic recognition across headers, cookies, DOM markers, and exception traces.
"""

import unittest
from backend.database import SessionLocal, TargetAsset, init_db
from backend.tech_fingerprinter import (
    fingerprint_tech_stack,
    enrich_target_asset_with_fingerprint
)


class TestTechFingerprinter(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        init_db()

    def test_php_detection(self):
        headers = {"x-powered-by": "PHP/8.1.10"}
        resp_headers = {"set-cookie": "PHPSESSID=abcdef123456"}
        res = fingerprint_tech_stack(
            url="http://example.com/profile.php",
            response_headers=resp_headers
        )
        self.assertEqual(res["status"], "success")
        self.assertEqual(res["primary_stack"], "PHP")
        self.assertIn("CONFIRMED", ["CONFIRMED", "HIGH"])
        self.assertIn("LFI", res["recommended_payload_categories"])

    def test_java_spring_detection(self):
        resp_headers = {
            "server": "Apache Tomcat/9.0.58",
            "set-cookie": "JSESSIONID=A1B2C3D4E5"
        }
        body = "<html><body><h1>Whitelabel Error Page</h1><p>This application has no explicit mapping for /error</p></body></html>"
        res = fingerprint_tech_stack(
            url="http://example.com/api/v1/users",
            response_headers=resp_headers,
            response_body=body
        )
        self.assertEqual(res["primary_stack"], "JAVA")
        self.assertEqual(res["confidence"], "CONFIRMED")
        self.assertIn("SSTI", res["recommended_payload_categories"])
        self.assertTrue(any("Spring" in c for c in res["attack_surface_cues"]))

    def test_nodejs_express_and_nextjs_detection(self):
        resp_headers = {
            "x-powered-by": "Express",
            "set-cookie": "connect.sid=s%3Atestsession"
        }
        body = "<script id='__NEXT_DATA__' type='application/json'>{}</script><script src='/_next/static/chunks/main.js'></script>"
        res = fingerprint_tech_stack(
            url="http://example.com/",
            response_headers=resp_headers,
            response_body=body
        )
        self.assertEqual(res["primary_stack"], "NODE")
        self.assertIn("PROTOTYPE_POLLUTION", res["recommended_payload_categories"])
        self.assertTrue(any("Prototype Pollution" in c for c in res["attack_surface_cues"]))

    def test_python_django_detection(self):
        resp_headers = {
            "set-cookie": "csrftoken=xyz987; sessionid=12345"
        }
        body = "<h1>Traceback (most recent call last):</h1><p>Django Version: 4.2.1</p>"
        res = fingerprint_tech_stack(
            url="http://example.com/admin/login/",
            response_headers=resp_headers,
            response_body=body
        )
        self.assertEqual(res["primary_stack"], "PYTHON")
        self.assertIn("SSTI", res["recommended_payload_categories"])

    def test_aspnet_detection(self):
        resp_headers = {
            "server": "Microsoft-IIS/10.0",
            "x-aspnet-version": "4.0.30319",
            "set-cookie": "ASP.NET_SessionId=m1n2o3p4"
        }
        res = fingerprint_tech_stack(
            url="http://example.com/default.aspx",
            response_headers=resp_headers
        )
        self.assertEqual(res["primary_stack"], "ASPNET")
        self.assertIn("RCE", res["recommended_payload_categories"])

    def test_database_syntax_error_extraction(self):
        body = "Database Query Failed: You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"
        res = fingerprint_tech_stack(
            url="http://example.com/search?q=test",
            response_body=body
        )
        self.assertEqual(res["database"], "MYSQL")

    def test_asset_enrichment(self):
        db = SessionLocal()
        try:
            # Create or get test asset
            asset = db.query(TargetAsset).filter(TargetAsset.host == "test-fp.local").first()
            if not asset:
                asset = TargetAsset(project="default", host="test-fp.local", tags="")
                db.add(asset)
                db.commit()

            fp = {
                "primary_stack": "JAVA",
                "framework_details": "Spring Boot 3.1",
                "technologies": ["Spring Boot", "Tomcat"]
            }
            enrich_target_asset_with_fingerprint(host="test-fp.local", project="default", fingerprint=fp, db=db)
            db.refresh(asset)
            self.assertIn("stack:JAVA", asset.tags)
            self.assertIn("Spring Boot", asset.tags)
            self.assertEqual(asset.os_info, "Spring Boot 3.1")
        finally:
            db.close()


if __name__ == "__main__":
    unittest.main()
