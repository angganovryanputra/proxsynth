"""Offline deterministic tests for Native Kali Linux Zero-Docker auto-detection mode."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import uuid
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

import backend.app as app_module
import proxsynth_cli
from backend import tool_provisioner as tp
from backend import worker_exec
from backend.database import AgentArtifact, HitlApproval, SessionLocal, ToolCapability, init_db

ROOT = Path(__file__).resolve().parents[1]

_ENV_KEYS = (
    "PROXSYNTH_NATIVE_OS_OVERRIDE",
    "PROXSYNTH_TOOL_PROVIDER",
    "PROXSYNTH_LIVE",
    "PROXSYNTH_OT_LIVE",
    "PROXSYNTH_NETWORK_LIVE",
    "PROXSYNTH_TESTING",
    "PROXSYNTH_PROXY_PORT",
    "PROXSYNTH_WORKER_CA_PATH",
    "PROXSYNTH_TOOL_AUTOPROVISION",
    "PROXSYNTH_TOOL_OFFLINE",
)


class _EnvMixin:
    def _save_env(self):
        self._saved_env = {k: os.environ.get(k) for k in _ENV_KEYS}

    def _restore_env(self):
        for k, v in getattr(self, "_saved_env", {}).items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        worker_exec.clear_native_os_cache()
        worker_exec.clear_container_running_cache()


class NativeOsDetectionTests(_EnvMixin, unittest.TestCase):
    def setUp(self):
        self._save_env()
        for k in _ENV_KEYS:
            os.environ.pop(k, None)
        worker_exec.clear_native_os_cache()
        worker_exec.clear_container_running_cache()
        self._old_platform = worker_exec.sys.platform

    def tearDown(self):
        worker_exec.sys.platform = self._old_platform
        self._restore_env()

    def _detect_with(self, content):
        worker_exec.clear_native_os_cache()
        with mock.patch.object(worker_exec.sys, "platform", "linux"), \
                mock.patch.object(worker_exec, "_read_os_release_text", return_value=content):
            return worker_exec.detect_native_pentest_os()

    def test_parses_kali_parrot_id_like_and_non_pentest_linux(self):
        res_kali = self._detect_with('ID=kali\nID_LIKE=debian\nPRETTY_NAME="Kali GNU/Linux Rolling"\n')
        self.assertTrue(res_kali["is_native_pentest_os"])
        self.assertEqual(res_kali["native_os_id"], "kali")
        self.assertEqual(res_kali["id"], "kali")
        self.assertIn("Kali", res_kali["pretty_name"])

        res_parrot = self._detect_with('ID=parrot\nPRETTY_NAME="Parrot Security"\n')
        self.assertTrue(res_parrot["is_native_pentest_os"])
        self.assertEqual(res_parrot["native_os_id"], "parrot")

        res_like = self._detect_with('ID=debian\nID_LIKE="kali debian"\nPRETTY_NAME="Derived Kali"\n')
        self.assertTrue(res_like["is_native_pentest_os"])
        self.assertEqual(res_like["native_os_id"], "kali")

        res_ubuntu = self._detect_with('ID=ubuntu\nID_LIKE=debian\nPRETTY_NAME="Ubuntu 24.04"\n')
        self.assertFalse(res_ubuntu["is_native_pentest_os"])
        self.assertEqual(res_ubuntu["native_os_id"], "")
        self.assertEqual(res_ubuntu["id"], "ubuntu")

    def test_non_linux_returns_false_without_filesystem(self):
        worker_exec.clear_native_os_cache()
        with mock.patch.object(worker_exec.sys, "platform", "win32"), \
                mock.patch.object(worker_exec, "_read_os_release_text") as read_mock:
            self.assertFalse(worker_exec.is_native_pentest_os())
            res = worker_exec.detect_native_pentest_os()
            self.assertFalse(res["is_native_pentest_os"])
            read_mock.assert_not_called()

    def test_env_override_and_cache_clear(self):
        with mock.patch.object(worker_exec.sys, "platform", "win32"):
            os.environ["PROXSYNTH_NATIVE_OS_OVERRIDE"] = "kali"
            self.assertTrue(worker_exec.is_native_pentest_os())
            self.assertEqual(worker_exec.detect_native_pentest_os()["native_os_id"], "kali")
            os.environ["PROXSYNTH_NATIVE_OS_OVERRIDE"] = "false"
            self.assertFalse(worker_exec.is_native_pentest_os())
            os.environ["PROXSYNTH_NATIVE_OS_OVERRIDE"] = "0"
            self.assertFalse(worker_exec.is_native_pentest_os())
        # cache clear helper re-reads fresh detection
        os.environ.pop("PROXSYNTH_NATIVE_OS_OVERRIDE", None)
        worker_exec.clear_native_os_cache()
        with mock.patch.object(worker_exec.sys, "platform", "linux"), \
                mock.patch.object(worker_exec, "_read_os_release_text", return_value="ID=blackarch\n"):
            self.assertTrue(worker_exec.is_native_pentest_os())
            self.assertEqual(worker_exec.detect_native_pentest_os()["native_os_id"], "blackarch")


class ProviderAndLiveModeTests(_EnvMixin, unittest.TestCase):
    def setUp(self):
        self._save_env()
        for k in _ENV_KEYS:
            os.environ.pop(k, None)
        worker_exec.clear_native_os_cache()
        worker_exec.clear_container_running_cache()

    def tearDown(self):
        self._restore_env()

    def test_resolve_provider_precedence(self):
        with mock.patch.object(worker_exec, "container_running", return_value=False), \
                mock.patch.object(worker_exec, "is_native_pentest_os", return_value=True):
            # explicit docker/local/mock always win over native OS
            os.environ["PROXSYNTH_TOOL_PROVIDER"] = "docker"
            self.assertEqual(worker_exec.resolve_provider(), "docker")
            os.environ["PROXSYNTH_TOOL_PROVIDER"] = "local"
            self.assertEqual(worker_exec.resolve_provider(), "local")
            os.environ["PROXSYNTH_TOOL_PROVIDER"] = "mock"
            self.assertEqual(worker_exec.resolve_provider(), "mock")
            # auto: container first, then native local fallback
            os.environ.pop("PROXSYNTH_TOOL_PROVIDER", None)
            self.assertEqual(worker_exec.resolve_provider(), "local")
        with mock.patch.object(worker_exec, "container_running", return_value=True), \
                mock.patch.object(worker_exec, "is_native_pentest_os", return_value=True):
            os.environ.pop("PROXSYNTH_TOOL_PROVIDER", None)
            self.assertEqual(worker_exec.resolve_provider(), "docker")
            self.assertEqual(worker_exec.resolve_provider("auto"), "docker")
            self.assertEqual(worker_exec.resolve_provider("local"), "local")

    def test_is_live_mode_native_auto_and_fail_closed_guards(self):
        # Inside unittest guard, even native Kali stays fail-closed by default.
        with mock.patch.object(worker_exec, "container_running", return_value=False), \
                mock.patch.object(worker_exec, "is_native_pentest_os", return_value=True):
            self.assertFalse(worker_exec.is_live_mode())
            os.environ["PROXSYNTH_LIVE"] = "0"
            self.assertFalse(worker_exec.is_live_mode())
            os.environ.pop("PROXSYNTH_LIVE", None)
            os.environ["PROXSYNTH_TOOL_PROVIDER"] = "mock"
            self.assertFalse(worker_exec.is_live_mode())
            os.environ.pop("PROXSYNTH_TOOL_PROVIDER", None)

        # Simulate runtime outside unittest/pytest: native Kali auto-live without Docker.
        saved_unittest = sys.modules.pop("unittest", None)
        saved_pytest = sys.modules.pop("pytest", None)
        try:
            os.environ.pop("PROXSYNTH_TESTING", None)
            os.environ.pop("PROXSYNTH_LIVE", None)
            with mock.patch.object(worker_exec, "container_running", return_value=False), \
                    mock.patch.object(worker_exec, "is_native_pentest_os", return_value=True):
                self.assertTrue(worker_exec.is_live_mode())
                os.environ["PROXSYNTH_LIVE"] = "0"
                self.assertFalse(worker_exec.is_live_mode())
                os.environ.pop("PROXSYNTH_LIVE", None)
                # explicit docker on native host (container not running) does not trigger native local live
                os.environ["PROXSYNTH_TOOL_PROVIDER"] = "docker"
                self.assertFalse(worker_exec.is_live_mode())
                os.environ.pop("PROXSYNTH_TOOL_PROVIDER", None)
            with mock.patch.object(worker_exec, "container_running", return_value=True), \
                    mock.patch.object(worker_exec, "is_native_pentest_os", return_value=False):
                self.assertTrue(worker_exec.is_live_mode())
        finally:
            if saved_unittest is not None:
                sys.modules["unittest"] = saved_unittest
            if saved_pytest is not None:
                sys.modules["pytest"] = saved_pytest

    def test_status_reports_native_local_mode(self):
        with mock.patch.object(worker_exec, "container_running", return_value=False), \
                mock.patch.object(worker_exec, "is_native_pentest_os", return_value=True), \
                mock.patch.object(worker_exec, "detect_native_pentest_os",
                                  return_value={"is_native_pentest_os": True, "native_os_id": "kali"}), \
                mock.patch.object(worker_exec, "resolve_provider", return_value="local"):
            st = worker_exec.status()
        self.assertTrue(st["native_pentest_os"])
        self.assertEqual(st["native_os_id"], "kali")
        self.assertEqual(st["worker_mode"], "native_local")
        self.assertEqual(st["provider"], "local")

    def test_local_web_run_injects_proxy_and_host_ca_without_docker(self):
        with tempfile.TemporaryDirectory() as td:
            ca_path = Path(td) / "proxsynth_ca.crt"
            ca_path.write_text("-----BEGIN CERTIFICATE-----\n", encoding="utf-8")
            os.environ["PROXSYNTH_PROXY_PORT"] = "9099"
            os.environ["PROXSYNTH_WORKER_CA_PATH"] = str(ca_path)
            fake = mock.Mock(returncode=0, stdout="ok", stderr="")
            with mock.patch.object(worker_exec.subprocess, "run", return_value=fake) as run_mock:
                res = worker_exec.run(["curl", "http://example.test"], provider="local", domain="WEB")
            self.assertTrue(res["ok"])
            self.assertEqual(res["provider"], "local")
            cmd = run_mock.call_args.args[0]
            self.assertEqual(cmd, ["curl", "http://example.test"])
            self.assertNotIn("docker", " ".join(str(x) for x in cmd))
            env = run_mock.call_args.kwargs.get("env") or {}
            self.assertEqual(env.get("HTTP_PROXY"), "http://127.0.0.1:9099")
            self.assertEqual(env.get("HTTPS_PROXY"), "http://127.0.0.1:9099")
            self.assertEqual(env.get("NO_PROXY"), "127.0.0.1,localhost")
            self.assertEqual(env.get("SSL_CERT_FILE"), str(ca_path))
            self.assertEqual(env.get("REQUESTS_CA_BUNDLE"), str(ca_path))
            self.assertEqual(env.get("CURL_CA_BUNDLE"), str(ca_path))
            # explicit env arguments override injected defaults safely
            with mock.patch.object(worker_exec.subprocess, "run", return_value=fake) as run_mock2:
                worker_exec.run(
                    ["curl", "http://example.test"], provider="local", domain="WEB",
                    env={"HTTP_PROXY": "http://custom-proxy:1234", "CUSTOM_FLAG": "1"},
                )
            env2 = run_mock2.call_args.kwargs.get("env") or {}
            self.assertEqual(env2.get("HTTP_PROXY"), "http://custom-proxy:1234")
            self.assertEqual(env2.get("CUSTOM_FLAG"), "1")
            self.assertEqual(env2.get("HTTPS_PROXY"), "http://127.0.0.1:9099")


class NativeLocalProvisionerTests(_EnvMixin, unittest.TestCase):
    def setUp(self):
        init_db()
        self._save_env()
        for k in _ENV_KEYS:
            os.environ.pop(k, None)
        worker_exec.clear_native_os_cache()
        worker_exec.clear_container_running_cache()
        self.project = f"test_native_{uuid.uuid4().hex[:8]}"
        tp.reset_cache()

    def tearDown(self):
        self._restore_env()
        tp.reset_cache()
        db = SessionLocal()
        try:
            db.query(HitlApproval).filter(HitlApproval.project == self.project).delete(synchronize_session=False)
            db.query(AgentArtifact).filter(AgentArtifact.project == self.project).delete(synchronize_session=False)
            db.query(ToolCapability).filter(ToolCapability.project == self.project).delete(synchronize_session=False)
            db.commit()
        finally:
            db.close()

    def test_missing_native_apt_tool_returns_hint_and_never_invokes_sudo_or_apt(self):
        os.environ["PROXSYNTH_TOOL_PROVIDER"] = "local"
        with mock.patch.object(tp, "_native_pentest_host", return_value=True), \
                mock.patch.object(tp.shutil, "which", return_value=None), \
                mock.patch.object(tp.subprocess, "run") as sub_mock:
            res = tp.ensure("net.port_scan", project=self.project, provider="local")
            sub_mock.assert_not_called()
        self.assertEqual(res["status"], "missing")
        self.assertEqual(res["reason"], "MISSING_HOST_PKG")
        self.assertIn("sudo apt update && sudo apt install -y nmap", res["hint"])
        self.assertNotEqual(res.get("source"), "docker")

    def test_native_local_pipx_user_space_install_without_sudo(self):
        os.environ["PROXSYNTH_TOOL_PROVIDER"] = "local"
        os.environ["PROXSYNTH_TOOL_AUTOPROVISION"] = "1"
        calls = []

        def fake_which(name):
            if name == "pipx":
                return "/usr/bin/pipx"
            if calls and name == "cve-bin-tool":
                return "/home/user/.local/bin/cve-bin-tool"
            return None

        def fake_run(cmd, timeout=30):
            calls.append(list(cmd))
            if cmd and "cve-bin-tool" in cmd and "--version" in cmd:
                return {"returncode": 0, "stdout": "cve 1.0", "stderr": ""}
            return {"returncode": 0, "stdout": "installed", "stderr": ""}

        with mock.patch.object(tp, "_native_pentest_host", return_value=True), \
                mock.patch.object(tp.shutil, "which", side_effect=fake_which), \
                mock.patch.object(tp, "_run", side_effect=fake_run) as run_mock, \
                mock.patch.object(tp.subprocess, "run") as sub_mock:
            res = tp.ensure("fw.cve", project=self.project, provider="local")
            sub_mock.assert_not_called()
        self.assertTrue(any(c and c[0] == "/usr/bin/pipx" and "cve-bin-tool" in c for c in calls), calls)
        self.assertFalse(any("sudo" in " ".join(str(x) for x in c) or "apt-get" in c for c in calls), calls)
        self.assertEqual(res["status"], "installed")
        self.assertEqual(res["source"], "pipx")

    def test_custom_install_local_apt_non_root_is_refused_with_hint(self):
        os.environ["PROXSYNTH_TOOL_PROVIDER"] = "local"
        # Create pending HITL approval then approve it.
        pending = tp.request_or_execute_custom_install(self.project, "custom-widget", "apt", reason="test")
        self.assertEqual(pending["status"], "PENDING_HITL")
        from backend.hitl import decide_approval
        dec = decide_approval(pending["approval_id"], "APPROVED", actor="operator", reason="native test")
        self.assertEqual(dec.get("status"), "success")
        with mock.patch.object(tp, "_provider", return_value="local"), \
                mock.patch("backend.tool_provisioner.os.geteuid", create=True, return_value=1000), \
                mock.patch.object(tp.subprocess, "run") as sub_mock, \
                mock.patch.object(tp, "_run") as run_mock:
            res = tp.request_or_execute_custom_install(
                self.project, "custom-widget", "apt", approval_id=pending["approval_id"],
            )
            sub_mock.assert_not_called()
            run_mock.assert_not_called()
        self.assertEqual(res["status"], "REFUSED_NON_ROOT")
        self.assertFalse(res["installed"])
        self.assertIn("sudo apt update && sudo apt install -y custom-widget", res["hint"])
        # single-use approval consumed
        db = SessionLocal()
        try:
            row = db.query(HitlApproval).filter(HitlApproval.project == self.project,
                                                HitlApproval.target == "custom-widget").first()
            self.assertEqual(row.status, "CONSUMED")
        finally:
            db.close()

    def test_custom_install_local_rejects_invalid_package_before_execution(self):
        os.environ["PROXSYNTH_TOOL_PROVIDER"] = "local"
        with mock.patch.object(tp, "_run") as run_mock:
            res = tp.request_or_execute_custom_install(self.project, "; rm -rf /", "apt")
            run_mock.assert_not_called()
        self.assertEqual(res["status"], "error")
        self.assertEqual(res["error"], "INVALID_PACKAGE_NAME")


class NativeCliAndApiTests(_EnvMixin, unittest.TestCase):
    def setUp(self):
        self._save_env()
        for k in _ENV_KEYS:
            os.environ.pop(k, None)
        worker_exec.clear_native_os_cache()
        worker_exec.clear_container_running_cache()

    def tearDown(self):
        self._restore_env()

    def test_ensure_worker_skips_docker_on_native_kali_and_prints_mode(self):
        with mock.patch.object(proxsynth_cli, "_native_pentest_info", return_value=(True, "kali")), \
                mock.patch.object(proxsynth_cli, "_docker_cli_available", return_value=True), \
                mock.patch.object(proxsynth_cli, "_docker_daemon_ok", return_value=True), \
                mock.patch.object(proxsynth_cli.subprocess, "run") as run_mock:
            info = proxsynth_cli._ensure_worker(no_worker=False)
            run_mock.assert_not_called()
        self.assertEqual(info["status"], "NATIVE_LOCAL")
        self.assertEqual(info["worker_mode"], "native_local")
        self.assertEqual(info["native_os_id"], "kali")
        self.assertIn("Native Kali", info["note"])
        self.assertIn("Zero-Docker", info["note"])
        self.assertIn("PROXSYNTH_TOOL_PROVIDER=docker", info["note"])

        args = type("Args", (), {"port": 8010, "proxy_port": 8088, "no_worker": False,
                                 "reload": False, "dry_run": True})()
        with mock.patch.object(proxsynth_cli, "_native_pentest_info", return_value=(True, "kali")), \
                mock.patch.object(proxsynth_cli, "_docker_cli_available", return_value=True), \
                mock.patch.object(proxsynth_cli, "_docker_daemon_ok", return_value=True):
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = proxsynth_cli.run_up(args)
        self.assertEqual(rc, 0)
        out = buf.getvalue()
        self.assertIn("Native Kali", out)
        self.assertIn("Zero-Docker", out)
        self.assertIn("PROXSYNTH_TOOL_PROVIDER=docker", out)

    def test_explicit_docker_provider_overrides_native_skip(self):
        os.environ["PROXSYNTH_TOOL_PROVIDER"] = "docker"
        with mock.patch.object(proxsynth_cli, "_native_pentest_info", return_value=(True, "kali")), \
                mock.patch.object(proxsynth_cli, "_docker_cli_available", return_value=False):
            info = proxsynth_cli._ensure_worker(no_worker=False)
        self.assertNotEqual(info["status"], "NATIVE_LOCAL")
        self.assertEqual(info["worker_mode"], "web_only")

    def test_doctor_native_local_reports_pass_without_docker_warnings(self):
        os.environ["PROXSYNTH_TOOL_PROVIDER"] = "local"
        with mock.patch.object(proxsynth_cli, "_native_pentest_info", return_value=(True, "kali")), \
                mock.patch.object(proxsynth_cli, "_docker_cli_available", return_value=False), \
                mock.patch.object(proxsynth_cli, "_docker_daemon_ok", return_value=False):
            report = proxsynth_cli.collect_doctor_report()
        self.assertTrue(report["native_pentest_os"])
        self.assertEqual(report["native_os_id"], "kali")
        self.assertEqual(report["worker_mode"], "native_local")
        self.assertEqual(report["checks"]["worker"]["status"], "PASS")
        self.assertEqual(report["checks"]["live_mode"]["status"], "PASS")
        self.assertEqual(report["checks"]["docker"]["status"], "PASS")
        self.assertEqual(report["checks"]["docker_cli"]["status"], "PASS")
        self.assertIn("Native Kali", report["checks"]["worker"]["message"])
        self.assertIn("Docker not required", report["checks"]["worker"]["message"])
        self.assertEqual(report["summary"].get("FAIL", 0), 0)

    def test_doctor_json_subprocess_with_native_override(self):
        env = os.environ.copy()
        env["PROXSYNTH_NATIVE_OS_OVERRIDE"] = "kali"
        env.pop("PROXSYNTH_TOOL_PROVIDER", None)
        env["PROXSYNTH_TESTING"] = "1"
        res = subprocess.run(
            [sys.executable, str(ROOT / "proxsynth_cli.py"), "doctor", "--json"],
            capture_output=True, text=True, timeout=60, cwd=str(ROOT), env=env,
        )
        self.assertEqual(res.returncode, 0, res.stderr[-400:])
        data = json.loads(res.stdout)
        self.assertTrue(data["native_pentest_os"])
        self.assertEqual(data["native_os_id"], "kali")
        self.assertEqual(data["worker_mode"], "native_local")
        self.assertEqual(data["checks"]["worker"]["status"], "PASS")
        self.assertEqual(data["checks"]["live_mode"]["status"], "PASS")

    def test_mcp_info_native_local_mode_and_ui_safe(self):
        client = TestClient(app_module.app)
        old_key = app_module.PROXSYNTH_API_KEY
        app_module.PROXSYNTH_API_KEY = ""
        try:
            with mock.patch.object(worker_exec, "container_running", return_value=False), \
                    mock.patch.object(worker_exec, "is_native_pentest_os", return_value=True), \
                    mock.patch.object(worker_exec, "detect_native_pentest_os",
                                      return_value={"is_native_pentest_os": True, "native_os_id": "kali"}):
                r = client.get("/api/mcp/info")
            self.assertEqual(r.status_code, 200)
            data = r.json()
            self.assertEqual(data["worker_mode"], "native_local")
            self.assertEqual(data["native_os_id"], "kali")
            self.assertTrue(data["worker_live"])
        finally:
            app_module.PROXSYNTH_API_KEY = old_key
        js = (ROOT / "frontend" / "js" / "modals" / "connect-ai.js").read_text(encoding="utf-8")
        for token in ("innerHTML", "outerHTML", "insertAdjacentHTML"):
            self.assertNotIn(token, js)
        for marker in ("worker_mode", "native_local", "native_os_id", "Native Kali",
                       "Native Kali host mode: local security tools active (Docker not required)"):
            self.assertIn(marker, js)
        # ES5-compatible syntax for the new native-mode helpers.
        for marker in ("const ", "let ", "=>"):
            self.assertNotIn(marker, js)


if __name__ == "__main__":
    unittest.main()
