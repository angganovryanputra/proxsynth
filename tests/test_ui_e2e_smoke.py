"""Opt-in headless Playwright UI smoke verification.

Default offline unittest runs skip this module cleanly. Enable with:
    PROXSYNTH_UI_E2E=1 python -m unittest tests.test_ui_e2e_smoke -v
Skips automatically when Playwright or Chromium is unavailable.
"""

from __future__ import annotations

import importlib.util
import json
import os
import socket
import threading
import time
import unittest
import urllib.request
import uuid

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

_E2E_REQUESTED = os.getenv("PROXSYNTH_UI_E2E", "").strip() == "1"
_HAS_PLAYWRIGHT = (
    importlib.util.find_spec("playwright") is not None
    and importlib.util.find_spec("uvicorn") is not None
)


def _free_port_ready(port: int, timeout: float = 12.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                pass
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=1.0) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.1)
    return False


@unittest.skipUnless(_E2E_REQUESTED, "PROXSYNTH_UI_E2E=1 not set (offline default)")
@unittest.skipUnless(_HAS_PLAYWRIGHT, "Playwright/uvicorn not installed")
class UiE2eSmokeTests(unittest.TestCase):
    server = None
    server_thread = None
    base_url = ""
    pw = None
    browser = None

    @classmethod
    def setUpClass(cls):
        os.environ["PROXSYNTH_TOOL_PROVIDER"] = "mock"
        os.environ["PROXSYNTH_TESTING"] = "1"
        try:
            import uvicorn
            import backend.app as app_module
        except Exception as ex:
            raise unittest.SkipTest(f"Backend unavailable for E2E: {ex}")

        config = uvicorn.Config(
            app_module.app, host="127.0.0.1", port=0,
            log_level="critical", access_log=False, lifespan="off",
        )
        cls.server = uvicorn.Server(config)
        cls.server_thread = threading.Thread(target=cls.server.run, name="proxsynth-ui-e2e", daemon=True)
        cls.server_thread.start()
        port = None
        deadline = time.time() + 15.0
        while time.time() < deadline:
            try:
                if cls.server.started and cls.server.servers:
                    sockets = cls.server.servers[0].sockets
                    if sockets:
                        port = sockets[0].getsockname()[1]
                        break
            except Exception:
                pass
            time.sleep(0.05)
        if not port:
            cls._stop_server()
            raise unittest.SkipTest("Could not start ephemeral uvicorn server for E2E")
        cls.base_url = f"http://127.0.0.1:{port}"
        cls._old_dashboard_port = os.environ.get("PROXSYNTH_DASHBOARD_PORT")
        os.environ["PROXSYNTH_DASHBOARD_PORT"] = str(port)
        if not _free_port_ready(port):
            cls._stop_server()
            raise unittest.SkipTest("Ephemeral backend did not become healthy")

        try:
            import glob
            from playwright.sync_api import sync_playwright
            cls.pw = sync_playwright().start()
            try:
                cls.browser = cls.pw.chromium.launch(headless=True)
            except Exception as first_ex:
                # Playwright bundles may expect a newer browser revision; reuse an installed Chromium if present.
                candidates = []
                for pat in (
                    os.path.expanduser("~/AppData/Local/ms-playwright/chromium-*/chrome-win*/chrome.exe"),
                    os.path.expanduser("~/.cache/ms-playwright/chromium-*/chrome-linux*/chrome"),
                    os.path.expanduser("~/Library/Caches/ms-playwright/chromium-*/chrome-mac*/Chromium.app/Contents/MacOS/Chromium"),
                ):
                    candidates.extend(sorted(glob.glob(pat)))
                for exe in candidates:
                    try:
                        cls.browser = cls.pw.chromium.launch(headless=True, executable_path=exe)
                        break
                    except Exception:
                        cls.browser = None
                if cls.browser is None:
                    raise first_ex
        except Exception as ex:
            cls._stop_server()
            cls._stop_playwright()
            raise unittest.SkipTest(f"Playwright Chromium unavailable: {ex}")

    @classmethod
    def _stop_server(cls):
        try:
            if cls.server is not None:
                cls.server.should_exit = True
            if cls.server_thread is not None:
                cls.server_thread.join(timeout=10)
        except Exception:
            pass
        cls.server = None
        cls.server_thread = None

    @classmethod
    def _stop_playwright(cls):
        try:
            if cls.browser is not None:
                cls.browser.close()
        except Exception:
            pass
        try:
            if cls.pw is not None:
                cls.pw.stop()
        except Exception:
            pass
        cls.browser = None
        cls.pw = None

    @classmethod
    def tearDownClass(cls):
        cls._stop_playwright()
        cls._stop_server()
        if getattr(cls, "_old_dashboard_port", None) is None:
            os.environ.pop("PROXSYNTH_DASHBOARD_PORT", None)
        else:
            os.environ["PROXSYNTH_DASHBOARD_PORT"] = cls._old_dashboard_port

    def test_dashboard_smoke_theme_palette_connect_ai_and_hitl(self):
        context = self.browser.new_context(viewport={"width": 1280, "height": 860})
        page = context.new_page()
        page_errors = []
        console_errors = []
        page.on("pageerror", lambda err: page_errors.append(str(err)))
        page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
        try:
            page.goto(self.base_url + "/", wait_until="domcontentloaded", timeout=30000)
            page.wait_for_selector("#connectAiBtn", timeout=15000)
            page.wait_for_timeout(1200)
            self.assertEqual(page_errors, [], f"pageerror on initial load: {page_errors}")
            self.assertEqual(console_errors, [], f"console errors on initial load: {console_errors}")

            # Light/Dark theme toggle flips documentElement.dataset.theme.
            theme_before = page.evaluate("document.documentElement.dataset.theme || 'dark'")
            toggled_to = "light" if theme_before == "dark" else "dark"
            page.click("#themeToggleBtn")
            page.wait_for_timeout(200)
            self.assertEqual(page.evaluate("document.documentElement.dataset.theme"), toggled_to)
            page.click("#themeToggleBtn")
            page.wait_for_timeout(200)
            self.assertEqual(page.evaluate("document.documentElement.dataset.theme"), theme_before)

            # Control+K opens the modular Command Palette; Escape closes it.
            page.keyboard.press("Control+k")
            page.wait_for_selector("#proxsynthCommandPaletteHost .cp-dialog", state="visible", timeout=5000)
            self.assertTrue(page.evaluate("window.proxsynthCommandPalette && window.proxsynthCommandPalette.isOpen()"))
            page.keyboard.press("Escape")
            page.wait_for_timeout(150)
            self.assertFalse(page.evaluate("window.proxsynthCommandPalette.isOpen()"))

            # Connect AI modal fetches /api/mcp/info and renders live MCP HTTP URL.
            page.click("#connectAiBtn")
            page.wait_for_selector("#connectAiModal", state="visible", timeout=5000)
            expected_url = f"{self.base_url}/mcp"
            page.wait_for_function(
                "(u) => { const m = document.getElementById('connectAiModal'); return !!m && m.textContent.indexOf(u) !== -1; }",
                arg=expected_url, timeout=8000,
            )
            self.assertIn(expected_url, page.inner_text("#connectAiModal"))
            page.keyboard.press("Escape")
            page.wait_for_timeout(150)

            # HITL header trigger opens the approval drawer cleanly.
            page.wait_for_selector("#hitlApprovalFab", timeout=8000)
            page.click("#hitlApprovalFab")
            page.wait_for_selector("#hitlApprovalDrawer", state="visible", timeout=5000)
            self.assertTrue(page.is_visible("#hitlApprovalDrawer"))

            self.assertEqual(page_errors, [], f"pageerror during interactions: {page_errors}")
            self.assertEqual(console_errors, [], f"console errors during interactions: {console_errors}")
        finally:
            context.close()

    def test_project_selector_shows_the_saved_project_after_reload(self):
        name = f"e2e-selector-{uuid.uuid4().hex[:8]}"  # never collides with a real project
        context = self.browser.new_context(viewport={"width": 1280, "height": 860})
        page = context.new_page()
        try:
            page.request.post(self.base_url + "/api/projects", data={"name": name})
            page.add_init_script(f"localStorage.setItem('proxsynth_selected_project', '{name}')")
            page.goto(self.base_url + "/", wait_until="domcontentloaded", timeout=30000)
            page.wait_for_function(
                "(n) => [...document.querySelectorAll('select[x-model=selectedProject] option')].some(o => o.value === n)",
                arg=name, timeout=15000,
            )
            page.wait_for_timeout(200)
            self.assertEqual(page.eval_on_selector("select[x-model=selectedProject]", "s => s.value"), name)
        finally:
            page.request.delete(self.base_url + f"/api/projects/{name}")
            context.close()

    # ---- Behaviour with a faked API: nothing below writes to the database.

    PROJECT = "e2e-faked"
    TABS = ("proxy", "intercept", "websocket_frames", "rules", "attack_surface", "domains", "repeater", "fuzzer",
            "payload_vault", "bola_matrix", "oast", "findings", "ci_audit", "campaign", "hypotheses", "ai_activity",
            "audit_log", "scope", "settings")

    def open_page(self, tab, answers=None, width=1280):
        """A page whose API writes never reach the server. `answers` maps (method, path part) to
        a JSON value or to a function (request body -> (status, JSON value)). Writes are kept in page.sent."""
        context = self.browser.new_context(viewport={"width": width, "height": 860})
        self.addCleanup(context.close)
        page = context.new_page()
        page.sent, page.problems = [], []
        page.on("pageerror", lambda err: page.problems.append(str(err)))
        answers = dict(answers or {})
        answers.setdefault(("GET", "/api/projects?"), {"projects": [{"name": self.PROJECT, "log_count": 0}]})

        def handle(route):
            req = route.request
            path = req.url.split(self.base_url, 1)[-1]
            body = req.post_data_json if req.method != "GET" and req.post_data else None
            if req.method != "GET":
                page.sent.append((req.method, path, body))
            for (method, part), answer in answers.items():
                if method == req.method and part in path + "?":
                    status, value = answer(body) if callable(answer) else (200, answer)
                    return route.fulfill(status=status, content_type="application/json", body=json.dumps(value))
            if req.method != "GET":
                return route.fulfill(status=200, content_type="application/json", body="{}")
            return route.continue_()

        page.route("**/api/**", handle)
        page.add_init_script(f"localStorage.setItem('proxsynth_selected_project', '{self.PROJECT}')")
        page.goto(f"{self.base_url}/#{tab}", wait_until="domcontentloaded", timeout=30000)
        page.wait_for_function("window.proxsynthStore && window.proxsynthStore.getApp() && window.proxsynthHitl", timeout=15000)
        page.wait_for_function("(t) => window.proxsynthStore.getApp().currentAppTab === t", arg=tab, timeout=5000)
        return page

    def writes(self, page, part):
        return [body for _method, path, body in page.sent if part in path]

    def test_every_screen_fits_a_narrow_window(self):
        page = self.open_page("proxy", width=390)
        for tab in self.TABS:
            page.evaluate("(t) => { window.proxsynthStore.getApp().currentAppTab = t; }", tab)
            page.wait_for_timeout(250)
            wide = page.evaluate("document.documentElement.scrollWidth - innerWidth")
            self.assertLessEqual(wide, 0, f"{tab} is {wide}px too wide")
        self.assertEqual(page.problems, [])

    def test_approval_reason_is_kept_until_the_server_accepts(self):
        waiting = {"request_id": "r1", "action_type": "ot_write", "target": "10.0.0.5:502", "project": self.PROJECT,
                   "risk_level": "HIGH", "details": {"register": 4}, "action_fingerprint": "ab" * 32}
        replies = [(500, {"detail": "database is locked"}), (200, {"status": "APPROVED"})]
        page = self.open_page("proxy", {
            ("GET", "/api/hitl/approvals"): {"approvals": [waiting]},
            ("POST", "/decide"): lambda _body: replies.pop(0),
        })
        page.click("#hitlApprovalFab")
        page.fill("#hitlReason_r1", "agreed with the plant")
        page.evaluate("window.proxsynthHitl.refresh()")
        page.wait_for_timeout(500)
        self.assertEqual(page.input_value("#hitlReason_r1"), "agreed with the plant")
        self.assertEqual(page.evaluate("document.activeElement.id"), "hitlReason_r1")
        for _ in range(2):
            page.get_by_role("button", name="Approve", exact=True).click()
            page.wait_for_timeout(300)
        self.assertEqual([b["reason"] for b in self.writes(page, "/decide")], ["agreed with the plant"] * 2)
        self.assertIn("database is locked", page.inner_text(".ds-toasts"))

    def wizard(self, answers=None):
        page = self.open_page("proxy", answers)
        page.evaluate("window.proxsynthWizard.open()")
        page.get_by_label("Project name").fill("new-shop")
        page.get_by_label("Target (optional)").fill("https://shop.example.com")
        return page

    def next(self, page, times=1):
        for _ in range(times):
            page.get_by_role("button", name="Next", exact=True).click()

    def test_setup_refuses_an_existing_project_name(self):
        page = self.wizard()
        page.get_by_label("Project name").fill(self.PROJECT)
        self.next(page)
        self.assertIn("exists already", page.inner_text(".ds-wizard [role=alert]"))
        page.get_by_role("button", name="Create without scope").click()
        self.assertEqual(self.writes(page, "/api/projects"), [])

    def test_setup_saves_the_scope_and_a_token_for_the_target_host_only(self):
        page = self.wizard()
        self.next(page, 2)
        page.locator(".ds-wizard input[type=password]").fill("Bearer abc.def")
        page.get_by_text("Sign in again when the session expires").click()
        page.get_by_label("Data to send (JSON)").fill("{user: }")
        self.next(page)
        self.assertIn("not valid JSON", page.inner_text(".ds-wizard [role=alert]"))
        page.get_by_label("Data to send (JSON)").fill("")
        self.next(page)
        page.get_by_role("button", name="Create project").click()
        page.wait_for_selector("#engagementWizardOverlay", state="detached", timeout=5000)
        self.assertEqual(self.writes(page, "/new-shop/scope")[0]["allowed_hosts"], ["shop.example.com"])
        strict = self.writes(page, "/new-shop/engagement-scope")[0]
        self.assertEqual((strict["strict_mode"], strict["default_policy"], strict["allowed_ports"]), (True, "deny", [443]))
        header = self.writes(page, "/new-shop/headers")[0]
        self.assertEqual((header["value"], header["host_patterns"], header["is_secret"]),
                         ("Bearer abc.def", ["shop.example.com"], True))
        self.assertNotIn("abc.def", page.evaluate("JSON.stringify([window.proxsynthWizard.state, {...sessionStorage}, {...localStorage}])"))

    def test_setup_says_when_the_scope_was_not_saved(self):
        page = self.wizard({("PUT", "/engagement-scope"): lambda _body: (500, {"detail": "disk is full"})})
        self.next(page, 3)
        page.get_by_role("button", name="Create project").click()
        page.wait_for_selector("#engagementWizardOverlay", state="detached", timeout=5000)
        said = page.inner_text(".ds-toasts")
        self.assertIn("disk is full", said)
        self.assertNotIn("is ready", said)

    def test_cookies_are_not_saved_without_a_host(self):
        page = self.open_page("proxy")
        page.evaluate("window.proxsynthStore.getApp().openSessionModal()")
        page.get_by_label("Cookies", exact=False).first.fill("session=abc")
        page.get_by_role("button", name="Save session").click()
        page.wait_for_timeout(200)
        self.assertEqual(self.writes(page, "/cookies/import"), [])
        self.assertIn("Enter the host", page.inner_text(".ds-toasts"))

    def test_scope_hosts_separated_by_commas_are_saved_one_by_one(self):
        page = self.open_page("scope", {
            ("GET", f"/{self.PROJECT}/scope"): {"scope_enabled": True, "allowed_hosts": [], "blocked_patterns": []},
            ("GET", f"/{self.PROJECT}/engagement-scope"): {"strict_mode": True},
        })
        page.wait_for_function("window.proxsynthStore.getApp().scopeLoadedFor", timeout=5000)
        page.evaluate("() => { const a = window.proxsynthStore.getApp(); a.scopeForm.allowedRaw = 'a.test, b.test\\nc.test'; return a.saveScopeConfig(); }")
        self.assertEqual(self.writes(page, f"/{self.PROJECT}/scope")[0]["allowed_hosts"], ["a.test", "b.test", "c.test"])

    def test_a_failed_release_keeps_the_held_request_on_screen(self):
        page = self.open_page("intercept", {("POST", "/action"): lambda _body: (500, {})})
        shown = page.evaluate("""async () => {
          const a = window.proxsynthStore.getApp();
          a.selectInterceptItem({ id: 'i1', method: 'GET', url: 'https://a.test/', headers: { Host: 'a.test' } });
          a.interceptRawHeaders = 'Host: a.test\\nX-Edited: 1'; a.interceptEdited = true;
          await a.resolveIntercept('i1', 'forward');
          return [a.activeInterceptItem && a.activeInterceptItem.id, a.interceptRawHeaders, a.interceptBusy];
        }""")
        self.assertEqual(shown, ["i1", "Host: a.test\nX-Edited: 1", False])
        self.assertIn("not forwarded", page.inner_text(".ds-toasts"))

    def test_findings_selection_enables_the_bulk_change(self):
        found = [{"id": i, "title": f"Finding {i}", "severity": "HIGH", "project": self.PROJECT, "verification_status": "UNVERIFIED"} for i in (1, 2)]
        page = self.open_page("findings", {("GET", "/api/findings"): {"findings": found}})
        page.get_by_label("Select Finding 1").check()
        page.get_by_role("button", name="Set status").click()
        page.wait_for_timeout(300)
        self.assertEqual([p for m, p, _b in page.sent if m == "PATCH"], ["/api/findings/1"])

    def test_dialogs_take_the_focus_and_give_it_back(self):
        page = self.open_page("proxy")
        page.focus("#connectAiBtn")
        for name in ("showHotkeysModal", "openNewProjectModal"):
            page.evaluate("(n) => { window.proxsynthStore.getApp()[n] = true; }", name)
            page.wait_for_timeout(250)
            self.assertTrue(page.evaluate("Boolean(document.activeElement.closest('[role=dialog]'))"), f"{name} did not take the focus")
            page.keyboard.press("Escape")
            page.wait_for_timeout(250)
            self.assertFalse(page.evaluate("(n) => window.proxsynthStore.getApp()[n]", name), f"Esc did not close {name}")
            self.assertEqual(page.evaluate("document.activeElement.id"), "connectAiBtn")

    def test_a_copied_repeater_tab_keeps_its_settings(self):
        page = self.open_page("repeater")
        copy = page.evaluate("""() => { const a = window.proxsynthStore.getApp(); const t = a.activeRepeaterTab;
          t.url = 'https://a.test/x'; t.followRedirects = false; a.duplicateRepeaterTab(t.id);
          const c = a.activeRepeaterTab; return [c.id !== t.id, c.url, c.followRedirects]; }""")
        self.assertEqual(copy, [True, "https://a.test/x", False])


if __name__ == "__main__":
    unittest.main()
