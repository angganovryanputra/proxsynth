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

    def test_bundled_fonts_exist_with_their_licence(self):
        folder = FRONTEND / "vendor" / "fonts"
        css = (folder / "fonts.css").read_text(encoding="utf-8")
        files = re.findall(r'url\("([^"]+)"\)', css)
        self.assertGreaterEqual(len(files), 2)
        for name in files:
            self.assertEqual((folder / name).read_bytes()[:4], b"wOF2", name)
        for family in set(re.findall(r'font-family: "([^"]+)"', css)):
            self.assertIn(f'"{family}"', self.ds_css, f"{family} is bundled but not used")
            licence = folder / f"OFL-{family.lower().replace(' ', '-')}.txt"
            self.assertIn("SIL OPEN FONT LICENSE Version 1.1", licence.read_text(encoding="utf-8"))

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

    def _palette(self, theme):
        """Colour tokens of one theme, with var(--x) followed to its value."""
        blocks = re.findall(r"([^{}]+)\{([^{}]*)\}", re.sub(r"/\*.*?\*/", "", self.ds_css, flags=re.S))
        tokens = {}
        for want in (":root", '[data-theme="light"]') if theme == "light" else (":root",):
            for selector, body in blocks:
                if want in [part.strip() for part in selector.split(",")]:
                    tokens.update((k, v.strip()) for k, v in re.findall(r"(--ds-[\w-]+)\s*:\s*([^;]+)", body))

        def value(name):
            found = tokens[name]
            ref = re.fullmatch(r"var\((--ds-[\w-]+)\)", found)
            return value(ref.group(1)) if ref else found
        return value

    @staticmethod
    def _contrast(a, b):
        def luminance(hex_colour):
            parts = [int(hex_colour.lstrip("#")[i:i + 2], 16) / 255 for i in (0, 2, 4)]
            r, g, b_ = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in parts]
            return 0.2126 * r + 0.7152 * g + 0.0722 * b_
        hi, lo = sorted((luminance(a), luminance(b)), reverse=True)
        return (hi + 0.05) / (lo + 0.05)

    def test_text_colours_are_readable_in_both_themes(self):
        """WCAG AA (4.5:1) for every text colour on every surface it is used on."""
        for theme in ("dark", "light"):
            value = self._palette(theme)
            for ink in ("--ds-ink", "--ds-ink-dim", "--ds-ink-mute", "--ds-confirmed", "--ds-potential", "--ds-verified"):
                for surface in ("--ds-void", "--ds-raised", "--ds-band"):
                    ratio = self._contrast(value(ink), value(surface))
                    self.assertGreaterEqual(ratio, 4.5, f"{theme}: {ink} on {surface} is {ratio:.2f}:1")

    def test_theme_tokens_light_mode_and_early_theme_script(self):
        self.assertIn(':root', self.ds_css)
        self.assertIn('[data-theme="light"]', self.ds_css)
        self.assertIn('[data-theme="light"]', self.style_css)
        # Early pre-paint theme bootstrap + persisted keys + toggle controls
        self.assertIn("proxsynth_theme", self.index)
        self.assertIn("proxsynth_theme", self.ui_js)
        self.assertIn("proxsynth_sidebar_collapsed", self.index)
        self.assertIn('id="themeToggleBtn"', self.index)
        self.assertIn("dataset.theme", self.index)
        self.assertIn("toggleTheme", self.ui_js)

    def test_zero_backdrop_blur_on_sticky_headers_and_surfaces(self):
        for name, css in (("design-system.css", self.ds_css),
                          ("style.css", self.style_css)):
            self.assertNotIn("backdrop-filter", css.lower(), f"backdrop-filter still present in {name}")
            self.assertNotIn("-webkit-backdrop-filter", css.lower(), f"webkit backdrop filter in {name}")
        self.assertNotIn("backdrop-blur", self.index)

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
        for rel in ("js/core/store.js", "js/modals/hitl.js",
                    "js/views/repeater.js", "js/views/scope.js", "js/agent_controls.js"):
            txt = (FRONTEND / rel).read_text(encoding="utf-8")
            self.assertTrue("startVisibleInterval" in txt or "document.hidden" in txt,
                            f"{rel} lacks visibility-aware polling")

    def test_command_palette_features_and_actions(self):
        for marker in ("Ctrl+K", "ArrowDown", "ArrowUp", "Escape", "Enter"):
            self.assertIn(marker, self.palette_js)
        # Everything that is otherwise only in a menu can be reached from here.
        for call in ("proxsynthWizard.open", "toggleIntercept", "proxsynthConnectAi.open", "proxsynthHitl.open",
                     "openSessionModal", "proxsynthAgentControls.open", "openCaWizard", "toggleTunnel", "exportHar",
                     "exportReport", "downloadSarifReport", "exportOpenAPI", "openAuthModal", "checkForUpdates",
                     "toggleTheme", "toggleSidebar", "showHotkeysModal", "clearLogs"):
            self.assertIn(call, self.palette_js, f"command palette lacks {call}")
        for method in ("toggleIntercept", "openSessionModal", "openCaWizard", "toggleTunnel", "exportHar", "exportReport",
                       "downloadSarifReport", "exportOpenAPI", "checkForUpdates", "toggleSidebar", "clearLogs"):
            self.assertRegex(self.index, rf"\n\s+(async )?{method}\(", f"{method} does not exist in the app")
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
        for marker in ("tool_install", "package_name", "pipx", "container", "action_fingerprint",
                       "expires_at", "Approve", "Deny", "/api/hitl/approvals", "hitlPendingCount"):
            self.assertIn(marker, self.hitl_js, f"hitl.js missing {marker}")
        self.assertIn("statusPill", self.hitl_js)
        self.assertIn("humanStatus", self.ui_js)
        # Empty screens say what to do next.
        self.assertIn("emptyState", self.hitl_js)
        self.assertIn("emptyState", self.findings_js)
        self.assertIn("ds-quickstart", self.index)

    def test_navigation_has_six_groups_and_unique_icons(self):
        seg = self.store_js[self.store_js.index("var WORKSPACES"):self.store_js.index("var app = null;")]
        groups = re.findall(r'\n    \{\s*id: "(\w+)"', seg)
        self.assertEqual(groups, ["traffic", "surface", "manual", "findings", "autonomous", "settings"])
        icons = re.findall(r'icon:\s*"([^"]+)"', seg)
        self.assertEqual(len(icons), len(set(icons)), "duplicate navigation icons found")
        # Every screen that exists in the page can be reached from the menu.
        tabs = set(re.findall(r'tab:\s*"([^"]+)"', seg))
        screens = set(re.findall(r"x-if=\"currentAppTab === '(\w+)'\"", self.index))
        self.assertGreaterEqual(len(screens), 15)
        self.assertEqual(screens - tabs, set(), "screens without a menu entry")

    def test_zero_raw_setinterval_in_polling_modules(self):
        for rel in ("js/views/repeater.js", "js/views/scope.js",
                    "js/agent_controls.js", "js/modals/hitl.js"):
            txt = (FRONTEND / rel).read_text(encoding="utf-8")
            self.assertNotIn("setInterval(", txt, f"raw setInterval remains in {rel}")
            self.assertTrue("startVisibleInterval" in txt or "document.hidden" in txt, rel)
        # Centralized implementation lives in core/ui.js
        self.assertIn("setInterval(tick", self.ui_js)
        # View timers are active-tab gated
        for rel, tab, op in (("js/views/repeater.js", "repeater", "!=="),
                             ("js/views/scope.js", "scope", "===")):
            txt = (FRONTEND / rel).read_text(encoding="utf-8")
            self.assertIn('currentAppTab ' + op + ' "' + tab + '"', txt, f"{rel} missing active-tab gate")

    def test_shell_light_dark_tokens_no_legacy_dark_utilities(self):
        shell = self.index[self.index.find("<body"):self.index.find('<main id="main-content"')]
        for legacy in ("text-slate-100", "text-slate-200", "text-slate-300", "text-slate-400",
                       "text-sky-300", "bg-amber-950/60", "bg-rose-950", "hover:text-slate-200"):
            self.assertNotIn(legacy, shell, f"legacy dark utility remains in shell: {legacy}")
        for token_class in ("ds-text-ink", "ds-text-dim", "ds-bg-void", "ds-bg-raised", "ds-border-line",
                            "ds-btn", "ds-connect-group"):
            self.assertIn(token_class, shell)
        self.assertIn('id="themeToggleBtn"', shell)
        self.assertIn("theme === \"light\" ? \"moon\" : \"sun\"", self.ui_js)

    def test_sidebar_topbar_deduplicated(self):
        shell = self.index[self.index.find("<body"):self.index.find('<main id="main-content"')]
        self.assertEqual(shell.count("toggleSidebar()"), 1, "duplicate sidebar collapse toggle remains")
        self.assertNotIn("Active Session", shell, "duplicate Active Session button remains")
        self.assertNotIn("PERSISTENT SYSTEM VERSION", self.index)
        self.assertNotIn("Configure API key", shell)
        self.assertIn("ds-sidebar-footer", shell)
        self.assertIn("ds-status-chip", shell)
        self.assertIn("showUpdateModal = true", shell)
        self.assertIn("checkForUpdates(true)", shell)
        # Right controls contain the compact groups only
        right = shell[shell.find('id="headerRightControls"'):]
        self.assertIn("connectAiBtn", right)
        self.assertIn("workerStatusPill", right)
        self.assertIn("toggleIntercept()", right)
        self.assertIn("headerExportMenu", right)
        self.assertIn("themeToggleBtn", right)

    def test_first_run_onboarding_and_default_project(self):
        self.assertIn("localStorage.getItem('proxsynth_selected_project') || 'default'", self.index)
        self.assertIn("localStorage.setItem('proxsynth_selected_project'", self.index)
        self.assertIn("logs.length === 0", self.index)
        self.assertIn("window.proxsynthWizard", self.index)
        self.assertIn("currentAppTab = 'settings'", self.index)
        self.assertIn("window.proxsynthConnectAi", self.index)
        self.assertIn("ds-quickstart", self.index)
        self.assertIn(".ds-quickstart", self.ds_css)

    def test_ui_assets_served_with_200(self):
        client = TestClient(app_module.app)
        for path in ("/", "/static/js/modals/connect-ai.js",
                     "/static/js/modals/command-palette.js",
                     "/static/js/core/ui.js", "/static/js/core/store.js"):
            r = client.get(path)
            self.assertEqual(r.status_code, 200, f"{path} returned {r.status_code}")


if __name__ == "__main__":
    unittest.main()
