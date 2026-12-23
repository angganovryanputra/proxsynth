"""Opt-in headless Playwright UI smoke verification.

Default offline unittest runs skip this module cleanly. Enable with:
    PROXSYNTH_UI_E2E=1 python -m unittest tests.test_ui_e2e_smoke -v
Skips automatically when Playwright or Chromium is unavailable.
"""

from __future__ import annotations

import importlib.util
import os
import socket
import threading
import time
import unittest
import urllib.request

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


if __name__ == "__main__":
    unittest.main()
