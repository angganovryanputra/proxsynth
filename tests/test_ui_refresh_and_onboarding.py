"""Static security & UI regression checks for the Proxsynth UI/UX refresh.

Covers theme tokens, anti-lag rendering rules, Connect AI onboarding,
Ctrl+K command palette, HITL tool_install rendering and offline-safety.
"""

import re
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

import backend.app as app_module

ROOT = Path(__file__).resolve().parents[1]
FRONTEND = ROOT / "frontend"


class UiRefreshStaticSecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.index = (FRONTEND / "index.html").read_text(encoding="utf-8")
        cls.ui_js = (FRONTEND / "js" / "core" / "ui.js").read_text(encoding="utf-8")
        cls.store_js = (FRONTEND / "js" / "core" / "store.js").read_text(encoding="utf-8")
        cls.connect_js = (FRONTEND / "js" / "modals" / "connect-ai.js").read_text(encoding="utf-8")
        cls.palette_js = (FRONTEND / "js" / "modals" / "command-palette.js").read_text(encoding="utf-8")
        cls.hitl_js = (FRONTEND / "js" / "modals" / "hitl.js").read_text(encoding="utf-8")
        cls.findings_js = (FRONTEND / "js" / "views" / "findings.js").read_text(encoding="utf-8")
        cls.ds_css = (FRONTEND / "css" / "design-system.css").read_text(encoding="utf-8")
        cls.style_css = (FRONTEND / "css" / "style.css").read_text(encoding="utf-8")
        cls.harness_css = (FRONTEND / "css" / "harness-components.css").read_text(encoding="utf-8")

    def test_zero_unsafe_html_sinks_across_all_frontend_js(self):
        js_files = sorted((FRONTEND / "js").rglob("*.js"))
        self.assertGreaterEqual(len(js_files), 20)
        for p in js_files:
            text = p.read_text(encoding="utf-8")
            for token in ("innerHTML", "outerHTML", "insertAdjacentHTML"):
                self.assertNotIn(token, text, f"{token} found in {p}")
            self.assertNotRegex(text, r"window\.(alert|confirm|prompt)\s*\(")

    def test_zero_external_cdn_references_index_and_css(self):
        targets = [FRONTEND / "index.html"] + sorted((FRONTEND / "css").glob("*.css"))
        banned = ("fonts.googleapis.com", "fonts.gstatic.com", "unpkg.com",
                  "cdn.jsdelivr.net", "cdnjs.cloudflare.com", "cdn.tailwindcss.com")
        for p in targets:
            low = p.read_text(encoding="utf-8", errors="ignore").lower()
            for dom in banned:
                self.assertNotIn(dom, low, f"external CDN {dom} found in {p}")
        # Main shell only loads same-origin static assets.
        self.assertIsNone(re.search(r"<script[^>]+src=[\"']https?://", self.index, re.I))
        self.assertIsNone(re.search(r"<link[^>]+href=[\"']https?://", self.index, re.I))

    def test_template_tags_balanced_in_index(self):
        opens = len(re.findall(r"<template\b", self.index))
        closes = len(re.findall(r"</template>", self.index))
        self.assertEqual(opens, closes, f"unbalanced templates: {opens} vs {closes}")
        self.assertIn('id="command-palette-template"', self.index)

    def test_required_modules_and_assets_wired(self):
        for rel in ("js/modals/connect-ai.js", "js/modals/command-palette.js"):
            p = FRONTEND / rel
            self.assertTrue(p.exists() and p.stat().st_size > 500, f"missing {rel}")
        self.assertRegex(self.index, r'src=["\']/static/js/modals/connect-ai\.js(?:\?[^"\']*)?["\']')
        self.assertRegex(self.index, r'src=["\']/static/js/modals/command-palette\.js(?:\?[^"\']*)?["\']')

    def test_theme_tokens_light_mode_and_early_theme_script(self):
        self.assertIn(':root', self.ds_css)
        self.assertIn('[data-theme="light"]', self.ds_css)
        self.assertIn('[data-theme="light"]', self.style_css)
        self.assertIn("--ds-void: #0b0f17", self.ds_css)
        self.assertIn("--ds-raised: #111827", self.ds_css)
        self.assertIn("rgba(148,163,184,0.16)", self.ds_css)
        self.assertIn("#f8fafc", self.ds_css)
        self.assertIn("#ffffff", self.ds_css)
        self.assertIn("#0f172a", self.ds_css)
        self.assertIn("#e2e8f0", self.ds_css)
        self.assertIn("JetBrains Mono", self.ds_css)
        self.assertIn("Cascadia Code", self.ds_css)
        self.assertIn("Inter", self.ds_css)
        # Early pre-paint theme bootstrap + persisted keys + toggle controls
        self.assertIn("proxsynth_theme", self.index)
        self.assertIn("proxsynth_theme", self.ui_js)
        self.assertIn("proxsynth_sidebar_collapsed", self.index)
        self.assertIn('id="themeToggleBtn"', self.index)
        self.assertIn("dataset.theme", self.index)
        self.assertIn("toggleTheme", self.ui_js)

    def test_zero_backdrop_blur_on_sticky_headers_and_surfaces(self):
        for name, css in (("design-system.css", self.ds_css),
                          ("style.css", self.style_css),
                          ("harness-components.css", self.harness_css)):
            self.assertNotIn("backdrop-filter", css.lower(), f"backdrop-filter still present in {name}")
            self.assertNotIn("-webkit-backdrop-filter", css.lower(), f"webkit backdrop filter in {name}")
        # Sticky markup in the shell must not carry Tailwind backdrop-blur utilities.
        sticky_blocks = re.findall(r'class="[^"]*sticky[^"]*"', self.index)
        self.assertTrue(sticky_blocks)
        for block in sticky_blocks:
            self.assertNotIn("backdrop-blur", block)

    def test_scoped_icon_refresh_and_ws_render_batching(self):
        self.assertIn("function refreshIcons(rootEl)", self.ui_js)
        self.assertIn("root: root", self.ui_js)
        self.assertIn("refreshIcons(host)", self.store_js)
        self.assertNotIn("safeCreateIcons()", self.store_js)
        # WebSocket burst batching uses requestAnimationFrame + bounded throttle.
        self.assertIn("wsQueue", self.store_js)
        self.assertIn("requestAnimationFrame", self.store_js)
        self.assertIn("enqueueWsMessage", self.store_js)
        self.assertIn("flushWsQueue", self.store_js)
        # Visibility-aware polling helper present and consumed by polling modules.
        self.assertIn("startVisibleInterval", self.ui_js)
        self.assertIn("visibilitychange", self.ui_js)
        self.assertIn("document.hidden", self.ui_js)
        for rel in ("js/core/store.js", "js/modals/hitl.js", "js/views/proxy.js",
                    "js/views/repeater.js", "js/views/scope.js", "js/agent_controls.js"):
            txt = (FRONTEND / rel).read_text(encoding="utf-8")
            self.assertTrue("startVisibleInterval" in txt or "document.hidden" in txt,
                            f"{rel} lacks visibility-aware polling")

    def test_command_palette_features_and_actions(self):
        for marker in ("Ctrl+K", "ArrowDown", "ArrowUp", "Escape", "Enter",
                       "Toggle Light / Dark Theme", "Toggle Sidebar",
                       "Open Connect AI", "Open HITL Approval Queue", "Switch project"):
            self.assertIn(marker.lower() if marker == "Switch project" else marker,
                          self.palette_js if marker != "Switch project" else self.palette_js.lower())
        self.assertIn("proxsynthCommandPalette", self.palette_js)
        self.assertIn("command-palette-template", self.palette_js)

    def test_connect_ai_discovery_fields_and_harnesses(self):
        for marker in ("/api/mcp/info", "http_url", "sse_url", "tool_mode", "tool_count",
                       "worker_live", "auth_required", "X-Proxsynth-Key", "<YOUR_API_KEY>",
                       "proxsynth connect", "--install", "WSL", "--host <WINDOWS_IP>",
                       "Copy JSON", "Copy CLI", "Copied!"):
            self.assertIn(marker, self.connect_js, f"connect-ai.js missing {marker}")
        for harness in ("Claude Code", "OpenCode", "Cursor", "Hermes", "Oh-My-Pi", "DeepSeek", "Generic JSON"):
            self.assertIn(harness, self.connect_js, f"missing harness tab {harness}")
        self.assertIn('id="connectAiBtn"', self.index)
        self.assertIn('id="workerStatusPill"', self.index)
        self.assertIn("Connect AI", self.index)

    def test_hitl_tool_install_and_readable_badges(self):
        for marker in ("tool_install", "package_name", "pipx", "container",
                       "Single-Use", "SHA-256 Fingerprint Bound", "action_fingerprint",
                       "slice(0, 12)", "expires_at", "Reason", "Approve", "Deny",
                       "/api/hitl/approvals", "hitlPendingCount", "hitlSidebarBtn"):
            self.assertIn(marker, self.hitl_js, f"hitl.js missing {marker}")
        for label in ("Awaiting Approval", "Used (Single-Use)", "Worker Online", "Web-Only Mode"):
            self.assertIn(label, self.ui_js, f"human status label missing: {label}")
        self.assertIn("statusPill", self.hitl_js)
        self.assertIn("humanStatus", self.ui_js)
        # Actionable empty states in HITL, proxy and findings views.
        self.assertIn("Connect AI", self.hitl_js)
        self.assertIn("emptyState", self.findings_js)
        self.assertIn("No captured HTTP traffic yet", self.index)
        self.assertIn("Configure Proxy", self.index)

    def test_ui_assets_served_with_200(self):
        client = TestClient(app_module.app)
        for path in ("/", "/static/js/modals/connect-ai.js",
                     "/static/js/modals/command-palette.js",
                     "/static/js/core/ui.js", "/static/js/core/store.js"):
            r = client.get(path)
            self.assertEqual(r.status_code, 200, f"{path} returned {r.status_code}")


if __name__ == "__main__":
    unittest.main()
