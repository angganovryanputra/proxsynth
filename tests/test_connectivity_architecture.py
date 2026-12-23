"""Regression tests for cross-OS connectivity, dual MCP transports, auto-live detection,
agent configuration, and unified CLI (Phases 1-4)."""

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import backend.app as app_module
from backend import worker_exec


class McpTransportAndInfoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app_module.app)

    def setUp(self):
        self._old_key = app_module.PROXSYNTH_API_KEY
        self._old_env_key = os.environ.get("PROXSYNTH_API_KEY")

    def tearDown(self):
        app_module.PROXSYNTH_API_KEY = self._old_key
        if self._old_env_key is None:
            os.environ.pop("PROXSYNTH_API_KEY", None)
        else:
            os.environ["PROXSYNTH_API_KEY"] = self._old_env_key

    def test_mcp_info_endpoint_shape_and_no_key_leak(self):
        app_module.PROXSYNTH_API_KEY = ""
        r = self.client.get("/api/mcp/info")
        self.assertEqual(r.status_code, 200)
        data = r.json()
        self.assertEqual(data["status"], "success")
        self.assertIn("tool_mode", data)
        self.assertIn("tool_count", data)
        self.assertGreaterEqual(int(data["tool_count"]), 1)
        self.assertEqual(data["transports"], ["http", "sse", "stdio"])
        self.assertTrue(data["http_url"].endswith("/mcp"))
        self.assertIn("127.0.0.1", data["http_url"])
        self.assertFalse(data["auth_required"])
        self.assertIn("worker_live", data)
        # API key never leaked even when configured (info discovery stays public)
        app_module.PROXSYNTH_API_KEY = "super-secret-connectivity-key"
        r2 = self.client.get("/api/mcp/info")
        self.assertEqual(r2.status_code, 200)
        self.assertTrue(r2.json()["auth_required"])
        self.assertNotIn("super-secret-connectivity-key", r2.text)

    def test_mcp_http_endpoint_auth_guard_and_bearer_support(self):
        app_module.PROXSYNTH_API_KEY = "mcp-auth-test-key"
        payload = {
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26", "capabilities": {},
                "clientInfo": {"name": "unit-test", "version": "1.0"},
            },
        }
        headers = {"Accept": "application/json, text/event-stream"}
        # No key -> 401
        r0 = self.client.post("/mcp", json=payload, headers=headers)
        self.assertEqual(r0.status_code, 401)
        # X-Proxsynth-Key accepted
        r1 = self.client.post("/mcp", json=payload, headers=dict(headers, **{"X-Proxsynth-Key": "mcp-auth-test-key"}))
        self.assertEqual(r1.status_code, 200)
        self.assertIn("result", r1.text)
        self.assertIn("serverInfo", r1.text)
        # Authorization: Bearer accepted
        r2 = self.client.post("/mcp", json=payload, headers=dict(headers, **{"Authorization": "Bearer mcp-auth-test-key"}))
        self.assertEqual(r2.status_code, 200)
        self.assertIn("result", r2.text)
        # SSE path is protected by the same middleware
        r3 = self.client.get("/mcp/sse")
        self.assertEqual(r3.status_code, 401)
        # Wrong key rejected
        r4 = self.client.post("/mcp", json=payload, headers=dict(headers, **{"X-Proxsynth-Key": "wrong-key"}))
        self.assertEqual(r4.status_code, 401)

    def test_mcp_server_backward_compat_build_and_cli(self):
        import mcp_core.server as server_mod
        import mcp_server

        self.assertIs(server_mod.build_mcp(), server_mod.mcp)
        self.assertIs(mcp_server.build_mcp(), server_mod.build_mcp())
        self.assertTrue(hasattr(server_mod, "get_mcp_http_app"))
        self.assertTrue(hasattr(server_mod, "get_mcp_sse_app"))
        # HTTP/SSE helpers use the same shared mcp instance and expose expected paths
        http_app = server_mod.get_mcp_http_app()
        http_paths = [getattr(r, "path", "") for r in http_app.routes]
        self.assertIn("/mcp", http_paths)
        sse_app = server_mod.get_mcp_sse_app()
        sse_paths = [getattr(r, "path", "") for r in sse_app.routes]
        self.assertTrue(any(str(p).endswith("/sse") for p in sse_paths))
        # CLI flags exist and --help works; default remains stdio.
        res = subprocess.run(
            [sys.executable, str(ROOT / "mcp_server.py"), "--help"],
            capture_output=True, text=True, timeout=60, cwd=str(ROOT),
        )
        self.assertEqual(res.returncode, 0, res.stderr[-400:])
        self.assertIn("--transport", res.stdout)
        self.assertIn("stdio", res.stdout)
        self.assertIn("http", res.stdout)
        self.assertIn("sse", res.stdout)

    def test_mcp_info_worker_live_false_under_test_runner(self):
        app_module.PROXSYNTH_API_KEY = ""
        r = self.client.get("/api/mcp/info")
        self.assertFalse(r.json()["worker_live"])


class LiveModePrecedenceTests(unittest.TestCase):
    ENV_KEYS = ("PROXSYNTH_LIVE", "PROXSYNTH_OT_LIVE", "PROXSYNTH_NETWORK_LIVE",
                "PROXSYNTH_TOOL_PROVIDER", "PROXSYNTH_TESTING")

    def setUp(self):
        self._saved = {k: os.environ.get(k) for k in self.ENV_KEYS}
        for k in self.ENV_KEYS:
            os.environ.pop(k, None)
        worker_exec.clear_container_running_cache()

    def tearDown(self):
        for k, v in self._saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        worker_exec.clear_container_running_cache()

    def test_explicit_falsy_wins_even_when_container_running(self):
        os.environ["PROXSYNTH_LIVE"] = "0"
        with mock.patch.object(worker_exec, "container_running", return_value=True):
            self.assertFalse(worker_exec.is_live_mode())
        os.environ["PROXSYNTH_LIVE"] = "false"
        with mock.patch.object(worker_exec, "container_running", return_value=True):
            self.assertFalse(worker_exec.is_live_mode())
        # domain-specific falsy env also blocks even if global truthy
        os.environ["PROXSYNTH_LIVE"] = "1"
        os.environ["PROXSYNTH_OT_LIVE"] = "0"
        self.assertFalse(worker_exec.is_live_mode(domain="ot"))
        self.assertTrue(worker_exec.is_live_mode(domain="network"))

    def test_explicit_truthy_returns_true(self):
        for val in ("1", "true", "yes", "on"):
            os.environ["PROXSYNTH_LIVE"] = val
            self.assertTrue(worker_exec.is_live_mode(), val)
        os.environ["PROXSYNTH_LIVE"] = "auto"
        os.environ["PROXSYNTH_NETWORK_LIVE"] = "1"
        self.assertTrue(worker_exec.is_live_mode(domain="network"))

    def test_unset_inside_test_runner_returns_false(self):
        # Running under unittest: guard forces False even if container appears running
        os.environ.pop("PROXSYNTH_LIVE", None)
        with mock.patch.object(worker_exec, "container_running", return_value=True):
            self.assertFalse(worker_exec.is_live_mode())
        os.environ["PROXSYNTH_TOOL_PROVIDER"] = "mock"
        with mock.patch.object(worker_exec, "container_running", return_value=True):
            self.assertFalse(worker_exec.is_live_mode())

    def test_unset_outside_test_guard_uses_container_running(self):
        # Simulate non-test runtime (no unittest/pytest in sys.modules) with container running.
        saved_modules = {}
        for mod in ("unittest", "pytest"):
            saved_modules[mod] = sys.modules.pop(mod, None)
        try:
            os.environ.pop("PROXSYNTH_LIVE", None)
            os.environ.pop("PROXSYNTH_TESTING", None)
            os.environ["PROXSYNTH_TOOL_PROVIDER"] = "auto"
            with mock.patch.object(worker_exec, "container_running", return_value=True) as mocked:
                self.assertTrue(worker_exec.is_live_mode())
                mocked.assert_called()
            with mock.patch.object(worker_exec, "container_running", return_value=False):
                self.assertFalse(worker_exec.is_live_mode())
        finally:
            for mod, obj in saved_modules.items():
                if obj is not None:
                    sys.modules[mod] = obj

    def test_container_running_cache_and_clear(self):
        worker_exec.clear_container_running_cache()
        fake_true = mock.Mock(returncode=0, stdout="true\n", stderr="")
        fake_false = mock.Mock(returncode=0, stdout="false\n", stderr="")
        with mock.patch.object(worker_exec, "docker_available", return_value=True), \
                mock.patch.object(worker_exec.subprocess, "run", side_effect=[fake_true, fake_false, fake_false]) as run_mock:
            self.assertTrue(worker_exec.container_running("cache-test-container"))
            self.assertTrue(worker_exec.container_running("cache-test-container"))  # cached
            self.assertEqual(run_mock.call_count, 1)
            worker_exec.clear_container_running_cache()
            self.assertFalse(worker_exec.container_running("cache-test-container"))
            self.assertEqual(run_mock.call_count, 2)
        worker_exec.clear_container_running_cache()

    def test_domain_modules_use_centralized_is_live_mode(self):
        # Static guard: no remaining raw PROXSYNTH_LIVE checks in the domain modules.
        for rel in ("ad_graph.py", "domain_network.py", "domain_ot.py", "firmware_pipeline.py",
                    "mobile_dynamic.py", "mobile_static.py", "ot_pcap.py"):
            txt = (ROOT / "backend" / rel).read_text(encoding="utf-8")
            self.assertNotIn('os.getenv("PROXSYNTH_LIVE"', txt, f"raw PROXSYNTH_LIVE check remains in {rel}")
            self.assertIn("is_live_mode", txt, f"{rel} must call worker_exec.is_live_mode")
        # Hard write gates remain untouched
        ad = (ROOT / "backend" / "ad_graph.py").read_text(encoding="utf-8")
        self.assertIn("PROXSYNTH_AD_LIVE_WRITE", ad)


class ConfigureAgentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import scripts.configure_agent as ca
        cls.ca = ca

    def test_default_mcp_config_is_hexagon_not_full(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("PROXSYNTH_API_KEY", None)
            cfg = self.ca.build_mcp_config()
        entry = cfg["mcpServers"]["proxsynth"]
        self.assertIn("env", entry)
        self.assertEqual(entry["env"]["PROXSYNTH_TOOL_MODE"], "hexagon")
        self.assertNotEqual(entry["env"]["PROXSYNTH_TOOL_MODE"], "full")
        self.assertIn("PROXSYNTH_BACKEND_URL", entry["env"])
        self.assertIn("PROXSYNTH_PROJECT", entry["env"])
        self.assertIn("PYTHONIOENCODING", entry["env"])
        self.assertEqual(entry["env"]["PYTHONIOENCODING"], "utf-8")

    def test_http_transport_generators_emit_valid_url_for_all_harnesses(self):
        old_env = os.environ.get("PROXSYNTH_API_KEY")
        os.environ.pop("PROXSYNTH_API_KEY", None)
        try:
            for harness in ("claude", "opencode", "hermes", "oh-my-pi", "omp", "deepseek", "generic", "cursor", "windsurf"):
                cfg = self.ca.build_config_for_harness(harness, transport="http", port=8000, project="default")
                text = json.dumps(cfg)
                self.assertIn("http://127.0.0.1:8000/mcp", text, harness)
                # no API key header when env/arg unset
                self.assertNotIn("X-Proxsynth-Key", text, harness)
            # api_key parameter / env adds header only in HTTP mode
            cfg_key = self.ca.build_config_for_harness("claude", transport="http", api_key="dummy-key")
            self.assertEqual(cfg_key["mcpServers"]["proxsynth"]["headers"]["X-Proxsynth-Key"], "dummy-key")
            os.environ["PROXSYNTH_API_KEY"] = "env-key"
            cfg_env = self.ca.build_config_for_harness("hermes", transport="http")
            self.assertEqual(cfg_env["mcpServers"]["proxsynth"]["headers"]["X-Proxsynth-Key"], "env-key")
        finally:
            if old_env is None:
                os.environ.pop("PROXSYNTH_API_KEY", None)
            else:
                os.environ["PROXSYNTH_API_KEY"] = old_env

    def test_posix_venv_resolver_prefers_venv_wsl(self):
        with tempfile.TemporaryDirectory() as td:
            wsl_py = Path(td) / ".venv-wsl" / "bin" / "python3"
            venv_py = Path(td) / "venv" / "bin" / "python3"
            for fp in (wsl_py, venv_py):
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_text("#!/bin/sh\n", encoding="utf-8")
            with mock.patch.object(self.ca, "REPO_DIR", td):
                with mock.patch.object(self.ca.os, "name", "posix"):
                    resolved = self.ca.get_venv_python()
            self.assertEqual(os.path.abspath(resolved), os.path.abspath(str(wsl_py)))

    def test_configure_cli_print_harness_json(self):
        env = os.environ.copy()
        env.pop("PROXSYNTH_API_KEY", None)
        for harness in ("claude", "opencode", "hermes", "oh-my-pi", "deepseek"):
            res = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "configure_agent.py"),
                 "--print", harness, "--transport", "http", "--mode", "hexagon", "--port", "8000"],
                capture_output=True, text=True, timeout=30, cwd=str(ROOT), env=env,
            )
            self.assertEqual(res.returncode, 0, res.stderr[-300:])
            cfg = json.loads(res.stdout)
            self.assertIn("http://127.0.0.1:8000/mcp", json.dumps(cfg), harness)


class UnifiedCliTests(unittest.TestCase):
    def test_doctor_json_structured_and_offline_safe(self):
        env = os.environ.copy()
        env["PROXSYNTH_TESTING"] = "1"
        env.setdefault("PROXSYNTH_TOOL_PROVIDER", "mock")
        res = subprocess.run(
            [sys.executable, str(ROOT / "proxsynth_cli.py"), "doctor", "--json"],
            capture_output=True, text=True, timeout=45, cwd=str(ROOT), env=env,
        )
        self.assertIn(res.returncode, (0, 1), res.stderr[-400:])
        # stdout must be pure JSON (no stray logs)
        data = json.loads(res.stdout)
        self.assertIn("ok", data)
        self.assertIn("checks", data)
        required = ("python", "venv", "sqlite", "root_ca", "ports", "docker_cli",
                    "docker_daemon", "worker", "worker_mount", "live_mode", "adb", "mcp_info")
        for key in required:
            self.assertIn(key, data["checks"], f"missing doctor check {key}")
            self.assertIn(data["checks"][key]["status"], ("PASS", "WARN", "FAIL"))
            self.assertIn("message", data["checks"][key])
        self.assertIn("summary", data)
        for k in ("PASS", "WARN", "FAIL"):
            self.assertIn(k, data["summary"])

    def test_cli_connect_prints_harness_config(self):
        env = os.environ.copy()
        env.pop("PROXSYNTH_API_KEY", None)
        res = subprocess.run(
            [sys.executable, str(ROOT / "proxsynth_cli.py"), "connect", "claude",
             "--transport", "http", "--mode", "hexagon"],
            capture_output=True, text=True, timeout=30, cwd=str(ROOT), env=env,
        )
        self.assertEqual(res.returncode, 0, res.stderr[-300:])
        cfg = json.loads(res.stdout)
        self.assertIn("http://127.0.0.1:8000/mcp", json.dumps(cfg))

    def test_cli_up_dry_run_summary(self):
        env = os.environ.copy()
        env["PROXSYNTH_TESTING"] = "1"
        res = subprocess.run(
            [sys.executable, str(ROOT / "proxsynth_cli.py"), "up", "--no-worker", "--dry-run",
             "--port", "8011", "--proxy-port", "8099"],
            capture_output=True, text=True, timeout=30, cwd=str(ROOT), env=env,
        )
        self.assertEqual(res.returncode, 0, res.stderr[-300:])
        out = res.stdout
        for label in ("Dashboard URL", "Forward Proxy", "MCP HTTP URL", "Active MCP Mode",
                      "Kali Worker", "Auto-Live"):
            self.assertIn(label, out)
        self.assertIn("http://127.0.0.1:8011/mcp", out)
        self.assertIn("hexagon", out.lower())


if __name__ == "__main__":
    unittest.main()
