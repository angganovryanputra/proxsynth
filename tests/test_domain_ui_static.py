"""Static assertions for the "Other systems" screen (no browser required)."""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOMAINS_JS = ROOT / "frontend" / "js" / "domains.js"
INDEX_HTML = ROOT / "frontend" / "index.html"


class DomainUiStaticTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.js = DOMAINS_JS.read_text(encoding="utf-8")
        cls.html = INDEX_HTML.read_text(encoding="utf-8")

    def test_domains_script_is_loaded_by_index(self):
        self.assertRegex(
            self.html,
            r'<script\s+[^>]*src=["\']/static/js/domains\.js(?:\?[^"\']*)?["\'][^>]*>\s*</script>',
            "frontend/index.html must include <script src='/static/js/domains.js'></script>",
        )

    def test_platform_tabs(self):
        for tab in ("WEB", "NETWORK", "AD", "MOBILE", "FIRMWARE", "OT"):
            self.assertIn(f'"{tab}"', self.js, f"platform tab {tab} missing from TABS")

    def test_platform_specific_sections_exist(self):
        for marker in (
            "buildAdBlock",
            "buildMobileBlock",
            "buildFirmwareBlock",
            "buildOtBlock",
            "buildNetworkBlock",
            "attack_paths",
            "esc_flags",
            "uses_cleartext",
            "allow_backup",
            "debuggable",
            "cyclonedx",
            "purdue",
            "iec62443_ref",
            "services",
        ):
            self.assertIn(marker, self.js, f"expected platform block field '{marker}'")

    def test_summary_endpoints_and_fallback(self):
        self.assertIn("/api/domains/summary", self.js)
        self.assertIn("/api/engagements/latest/domain-summary", self.js)
        self.assertIn("res.status === 404", self.js)
        self.assertRegex(
            self.js,
            re.compile(
                r"/api/domains/summary\?project=.*?(?:psFetch|fetch)\(\"/api/engagements/latest/domain-summary",
                re.S,
            ),
            "alias endpoint must fall back to latest campaign domain-summary",
        )

    def test_tools_and_prune_endpoints(self):
        self.assertIn("/api/tools/capabilities", self.js)
        self.assertIn("/api/evidence/prune", self.js)
        self.assertIn("dry_run=true", self.js)
        self.assertRegex(self.js, r'(?:psFetch|fetch)\(url, \{ method: "POST" \}\)')
        self.assertIn("res.status === 404 || res.status === 405", self.js)

    def test_dom_rendering_is_xss_safe(self):
        self.assertNotIn("innerHTML", self.js)
        self.assertIsNone(re.search(r"innerHTML\s*=\s*`", self.js))
        self.assertIn("createTextNode", self.js)
        self.assertIn("window.proxsynthUi", self.js)
        self.assertIn("textContent", self.js)
        self.assertNotRegex(self.js, r"\balert\s*\(")
        self.assertIn("window.proxsynthDomains", self.js)


if __name__ == "__main__":
    unittest.main()
