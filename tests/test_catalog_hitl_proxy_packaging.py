"""Offline regression tests for unified catalog schema, Tier-2 HITL custom installs,
automatic Web proxy/CA injection, CLI forwarding and open-source packaging.

No Docker daemon or network access is required; all subprocess calls are mocked.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest import mock

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    tomllib = None

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend import tool_provisioner as tp
from backend import worker_exec
from backend.database import (
    AgentArtifact,
    HitlApproval,
    SessionLocal,
    init_db,
)
from backend.tool_catalog import (
    CAPABILITIES,
    capabilities_for_platform,
    known_worker_binaries,
    recommend_capabilities,
)


class CatalogSchemaTests(unittest.TestCase):
    def test_every_capability_has_valid_decision_metadata(self):
        valid_noise = {"passive", "low", "medium", "high"}
        for cid, spec in CAPABILITIES.items():
            with self.subTest(capability=cid):
                scope = spec.get("scope_types")
                self.assertIsInstance(scope, list, f"{cid} scope_types must be a list")
                self.assertTrue(scope, f"{cid} scope_types must not be empty")
                self.assertTrue(all(isinstance(s, str) and s.strip() for s in scope))
                self.assertIn(spec.get("noise_level"), valid_noise, f"{cid} invalid noise_level")
                self.assertIsInstance(spec.get("requires_hitl"), bool, f"{cid} requires_hitl must be bool")
                self.assertIsInstance(spec.get("use_when"), str)
                self.assertTrue(spec.get("use_when").strip(), f"{cid} use_when must be non-empty")
                self.assertIsInstance(spec.get("proxy_aware"), bool)

    def test_platform_domain_scope_matching(self):
        web_ids = capabilities_for_platform("web")
        api_ids = capabilities_for_platform("api")
        self.assertTrue(web_ids)
        self.assertEqual(web_ids, api_ids)
        for cid in ("web.http_probe", "web.http_fetch", "web.tls_audit", "web.dns_lookup"):
            self.assertIn(cid, web_ids)
        self.assertTrue(all(CAPABILITIES[c]["domain"] == "WEB" for c in web_ids))
        # Backward-compatible exact domain views
        self.assertEqual(len(capabilities_for_platform("network")), 10)
        self.assertEqual(len(capabilities_for_platform("ad")), 9)
        # OS platform filter still works
        linux_ids = capabilities_for_platform("linux")
        self.assertIn("net.port_scan", linux_ids)
        self.assertIn("web.http_probe", linux_ids)
        self.assertIn("ad.acl_path", capabilities_for_platform("python"))
        self.assertNotIn("ad.acl_path", linux_ids)

    def test_known_worker_binaries_matches_catalog_and_report_uses_helper(self):
        expected = {str(s.get("binary") or "") for s in CAPABILITIES.values() if s.get("binary")}
        self.assertEqual(known_worker_binaries(), expected)
        self.assertIn("nmap", known_worker_binaries())
        self.assertIn("httpx", known_worker_binaries())
        self.assertIn("curl", known_worker_binaries())
        report_src = (ROOT / "mcp_core" / "tools" / "report.py").read_text(encoding="utf-8")
        self.assertIn("known_worker_binaries", report_src)
        self.assertNotIn('"masscan", "ffuf", "gobuster"', report_src)

    def test_recommend_capabilities_cards(self):
        os.environ["PROXSYNTH_TOOL_PROVIDER"] = "mock"
        try:
            cards = recommend_capabilities("web")
            self.assertEqual(len(cards), len(capabilities_for_platform("web")))
            required = {"capability_id", "domain", "binary", "scope_types", "noise_level",
                        "requires_hitl", "proxy_aware", "use_when"}
            for card in cards:
                self.assertTrue(required.issubset(card.keys()))
                self.assertEqual(card["domain"], "WEB")
                self.assertIn("web", card["scope_types"])
                self.assertIn("api", card["scope_types"])
            # include_unavailable=False filters to available/fallback capabilities under mock
            tp.reset_cache()
            tp.set_mock_status("web.http_probe", "ready")
            filtered = recommend_capabilities("web", include_unavailable=False)
            self.assertTrue(any(c["capability_id"] == "web.http_probe" for c in filtered))
        finally:
            tp.reset_cache()


class Tier2CustomInstallTests(unittest.TestCase):
    def setUp(self):
        init_db()
        self.project = f"test_custom_install_{uuid.uuid4().hex[:8]}"
        self._saved_env = {k: os.environ.get(k) for k in (
            "PROXSYNTH_TOOL_PROVIDER", "PROXSYNTH_AUTO_APPROVE_HIGH_RISK",
        )}
        os.environ["PROXSYNTH_TOOL_PROVIDER"] = "docker"
        os.environ.pop("PROXSYNTH_AUTO_APPROVE_HIGH_RISK", None)
        tp.reset_cache()

    def tearDown(self):
        for k, v in self._saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        tp.reset_cache()
        db = SessionLocal()
        try:
            db.query(HitlApproval).filter(HitlApproval.project == self.project).delete(synchronize_session=False)
            db.query(AgentArtifact).filter(AgentArtifact.project == self.project).delete(synchronize_session=False)
            db.commit()
        finally:
            db.close()

    def _approvals(self, target=None):
        db = SessionLocal()
        try:
            q = db.query(HitlApproval).filter(HitlApproval.project == self.project)
            if target:
                q = q.filter(HitlApproval.target == target)
            return q.order_by(HitlApproval.id.asc()).all()
        finally:
            db.close()

    def _artifacts(self, kind="tool_install"):
        db = SessionLocal()
        try:
            return db.query(AgentArtifact).filter(
                AgentArtifact.project == self.project, AgentArtifact.kind == kind
            ).all()
        finally:
            db.close()

    def test_invalid_package_names_rejected_before_hitl_or_subprocess(self):
        bad_names = ["; rm -rf /", "--option", "http://evil/pkg", "pkg && id", "a b",
                     "../escape", "pkg|cat", "pkg;id", "$(id)", "`id`", "", "UPPER", "pkg\nid"]
        with mock.patch.object(tp, "_run") as run_mock:
            for bad in bad_names:
                with self.subTest(package=bad):
                    res = tp.request_or_execute_custom_install(self.project, bad, "apt", "test")
                    self.assertEqual(res.get("status"), "error")
                    self.assertEqual(res.get("error"), "INVALID_PACKAGE_NAME")
            run_mock.assert_not_called()
        self.assertEqual(self._approvals(), [], "invalid names must not create HITL rows")

    def test_invalid_source_rejected(self):
        res = tp.request_or_execute_custom_install(self.project, "valid-pkg", "dnf", "test")
        self.assertEqual(res.get("status"), "error")
        self.assertEqual(res.get("error"), "INVALID_SOURCE")

    def test_unapproved_custom_package_returns_pending_without_exec(self):
        with mock.patch.object(tp, "_run") as run_mock:
            res = tp.request_or_execute_custom_install(
                self.project, "custom-widget", "apt", "operator test reason",
            )
            run_mock.assert_not_called()
        self.assertEqual(res.get("status"), "PENDING_HITL")
        self.assertTrue(res.get("approval_id"))
        rows = self._approvals("custom-widget")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].status, "PENDING")
        self.assertEqual(rows[0].action_type, "tool_install")
        details = json.loads(rows[0].details_json)
        self.assertEqual(details["package"], "custom-widget")
        self.assertEqual(details["source"], "apt")
        self.assertIn("container", details)
        self.assertIn("reason", res.get("message", "").lower() + res.get("reason", "").lower() or "x")

    def test_approved_custom_package_executes_once_and_is_consumed(self):
        pending = tp.request_or_execute_custom_install(self.project, "custom-widget", "apt")
        approval_id = pending["approval_id"]
        from backend.hitl import decide_approval
        dec = decide_approval(approval_id, "APPROVED", actor="operator", reason="lab approved")
        self.assertEqual(dec.get("status"), "success")

        fake = mock.Mock(returncode=0, stdout="Setting up custom-widget ... done", stderr="")
        with mock.patch.object(tp.subprocess, "run", return_value=fake) as sub_mock:
            res = tp.request_or_execute_custom_install(
                self.project, "custom-widget", "apt", approval_id=approval_id,
            )
        self.assertEqual(res.get("status"), "INSTALLED", res)
        self.assertEqual(res.get("exit_code"), 0)
        self.assertEqual(res.get("approval_id"), approval_id)
        self.assertTrue(sub_mock.called)
        calls = [c.args[0] for c in sub_mock.call_args_list]
        install_cmds = [c for c in calls if "custom-widget" in c]
        self.assertTrue(install_cmds, calls)
        install_argv = install_cmds[-1]
        self.assertIsInstance(install_argv, list)
        # argument-array execution, never shell interpolation
        self.assertNotIn("sh", install_argv)
        self.assertNotIn("-c", install_argv)
        idx = install_argv.index("flock")
        self.assertEqual(install_argv[idx:], [
            "flock", "/tmp/proxsynth-apt.lock", "apt-get", "install", "-y",
            "--no-install-recommends", "--", "custom-widget",
        ])
        # update command preceded install
        self.assertTrue(any("update" in c and "-qq" in c for c in calls), calls)
        # approval consumed single-use
        rows = self._approvals("custom-widget")
        self.assertEqual(rows[0].status, "CONSUMED")
        self.assertIsNotNone(rows[0].consumed_at)
        # artifact audit recorded
        arts = self._artifacts("tool_install")
        self.assertEqual(len(arts), 1)
        payload = json.loads(arts[0].payload_json)
        self.assertEqual(payload["approval_id"], approval_id)
        self.assertEqual(payload["package_name"], "custom-widget")
        self.assertEqual(payload["source"], "apt")
        self.assertEqual(payload["exit_code"], 0)

        # Second identical call requires a fresh approval and executes nothing.
        with mock.patch.object(tp, "subprocess") as sub2:
            res2 = tp.request_or_execute_custom_install(self.project, "custom-widget", "apt")
            sub2.run.assert_not_called()
        self.assertEqual(res2.get("status"), "PENDING_HITL")
        self.assertNotEqual(res2.get("approval_id"), approval_id)

    def test_approval_fingerprint_bound_to_package_name(self):
        pending = tp.request_or_execute_custom_install(self.project, "pkg-a", "apt")
        approval_id = pending["approval_id"]
        from backend.hitl import decide_approval
        decide_approval(approval_id, "APPROVED", actor="operator")
        with mock.patch.object(tp, "_run") as run_mock:
            res = tp.request_or_execute_custom_install(
                self.project, "pkg-b", "apt", approval_id=approval_id,
            )
            run_mock.assert_not_called()
        self.assertEqual(res.get("status"), "PENDING_HITL")
        rows_a = self._approvals("pkg-a")
        self.assertEqual(rows_a[0].status, "APPROVED", "pkg-a approval must not be consumed by pkg-b")
        rows_b = self._approvals("pkg-b")
        self.assertEqual(len(rows_b), 1)
        self.assertEqual(rows_b[0].status, "PENDING")

    def test_pipx_custom_install_uses_argv_array(self):
        pending = tp.request_or_execute_custom_install(self.project, "mycli", "pipx")
        approval_id = pending["approval_id"]
        from backend.hitl import decide_approval
        decide_approval(approval_id, "APPROVED", actor="operator")
        fake = mock.Mock(returncode=0, stdout="installed", stderr="")
        with mock.patch.object(tp.subprocess, "run", return_value=fake) as sub_mock:
            res = tp.request_or_execute_custom_install(
                self.project, "mycli", "pipx", approval_id=approval_id,
            )
        self.assertEqual(res.get("status"), "INSTALLED")
        argv = sub_mock.call_args.args[0]
        self.assertEqual(argv[-4:], ["pipx", "install", "--", "mycli"])
        self.assertNotIn("sh", argv)
        self.assertNotIn("-c", argv)

    def test_catalog_package_routes_to_tier1_ensure(self):
        sentinel = {"capability_id": "net.port_scan", "status": "ready", "binary": "nmap"}
        with mock.patch.object(tp, "ensure", return_value=sentinel) as ens_mock, \
                mock.patch.object(tp, "_run") as run_mock:
            res = tp.request_or_execute_custom_install(self.project, "nmap", "apt")
            run_mock.assert_not_called()
        ens_mock.assert_called_once_with("net.port_scan", project=self.project)
        self.assertEqual(res.get("tier"), "catalog")
        self.assertEqual(res.get("status"), "ready")

    def test_api_custom_install_endpoint_status_codes(self):
        from fastapi.testclient import TestClient
        import backend.app as app_module
        client = TestClient(app_module.app)
        prev_key = app_module.PROXSYNTH_API_KEY
        app_module.PROXSYNTH_API_KEY = ""
        try:
            bad = client.post("/api/tools/custom-install", json={
                "project": self.project, "package_name": "; rm -rf /", "source": "apt",
            })
            self.assertEqual(bad.status_code, 400)
            os.environ["PROXSYNTH_TOOL_PROVIDER"] = "docker"
            pending = client.post("/api/tools/custom-install", json={
                "project": self.project, "package_name": "custom-api-pkg", "source": "apt",
            })
            self.assertEqual(pending.status_code, 202, pending.text)
            body = pending.json()
            self.assertEqual(body.get("status"), "PENDING_HITL")
            approval_id = body["approval_id"]
            from backend.hitl import decide_approval
            decide_approval(approval_id, "APPROVED", actor="operator")
            fake = mock.Mock(returncode=0, stdout="ok", stderr="")
            with mock.patch.object(tp.subprocess, "run", return_value=fake):
                ok = client.post("/api/tools/custom-install", json={
                    "project": self.project, "package_name": "custom-api-pkg",
                    "source": "apt", "approval_id": approval_id,
                })
            self.assertEqual(ok.status_code, 200, ok.text)
            self.assertEqual(ok.json().get("status"), "INSTALLED")
        finally:
            app_module.PROXSYNTH_API_KEY = prev_key


class ProxyAndCaInjectionTests(unittest.TestCase):
    def setUp(self):
        self._saved = {k: os.environ.get(k) for k in (
            "PROXSYNTH_PROXY_PORT", "PROXSYNTH_WORKER_CA_PATH", "PROXSYNTH_WORKER_PROXY_INJECT",
        )}

    def tearDown(self):
        for k, v in self._saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def test_build_web_proxy_env_with_ca_and_without_ca(self):
        with tempfile.TemporaryDirectory() as td:
            ca = Path(td) / "proxsynth_ca.crt"
            ca.write_text("-----BEGIN CERTIFICATE-----\n", encoding="utf-8")
            os.environ["PROXSYNTH_PROXY_PORT"] = "9099"
            os.environ["PROXSYNTH_WORKER_CA_PATH"] = str(ca)
            env = worker_exec.build_web_proxy_env()
            for key in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"):
                self.assertEqual(env[key], "http://host.docker.internal:9099")
            for key in ("NO_PROXY", "no_proxy"):
                self.assertIn("localhost", env[key])
                self.assertIn("127.0.0.1", env[key])
                self.assertIn("host.docker.internal", env[key])
            for key in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
                self.assertEqual(env[key], "/work/ca/proxsynth_ca.crt")
            custom = worker_exec.build_web_proxy_env(proxy_port=8123, ca_container_path="/work/ca/custom.crt")
            self.assertEqual(custom["HTTP_PROXY"], "http://host.docker.internal:8123")
            self.assertEqual(custom["CURL_CA_BUNDLE"], "/work/ca/custom.crt")
            # Missing host CA => omit CA bundle vars cleanly
            os.environ["PROXSYNTH_WORKER_CA_PATH"] = str(Path(td) / "does-not-exist.crt")
            env2 = worker_exec.build_web_proxy_env()
            for key in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
                self.assertNotIn(key, env2)
            self.assertIn("HTTP_PROXY", env2)

    def _fake_subprocess_result(self):
        return mock.Mock(returncode=0, stdout=b"ok", stderr=b"")

    def test_worker_exec_injects_proxy_only_for_web_or_opt_in(self):
        os.environ["PROXSYNTH_PROXY_PORT"] = "8088"
        os.environ["PROXSYNTH_WORKER_CA_PATH"] = str(Path(tempfile.gettempdir()) / "no-such-proxsynth-ca.crt")
        with mock.patch.object(worker_exec.subprocess, "run", return_value=self._fake_subprocess_result()) as run_mock:
            worker_exec.run(["curl", "http://example.test"], provider="docker", inject_proxy=True)
            cmd1 = run_mock.call_args.args[0]
            self.assertIn("HTTP_PROXY=http://host.docker.internal:8088", cmd1)
            self.assertIn("HTTPS_PROXY=http://host.docker.internal:8088", cmd1)
            self.assertIn("NO_PROXY=localhost,127.0.0.1,host.docker.internal", cmd1)
            # domain="WEB" opts in automatically
            worker_exec.run(["curl", "http://example.test"], provider="docker", domain="WEB")
            cmd2 = run_mock.call_args.args[0]
            self.assertIn("HTTP_PROXY=http://host.docker.internal:8088", cmd2)
            # non-WEB domain / default does not inject proxy env
            worker_exec.run(["nmap", "-sV", "10.0.0.5"], provider="docker", domain="NETWORK")
            cmd3 = run_mock.call_args.args[0]
            self.assertFalse(any("HTTP_PROXY=" in str(a) or "HTTPS_PROXY=" in str(a) for a in cmd3), cmd3)
            worker_exec.run(["whoami"], provider="docker")
            cmd4 = run_mock.call_args.args[0]
            self.assertFalse(any("HTTP_PROXY=" in str(a) for a in cmd4), cmd4)
            # explicit disable env stops auto WEB injection (but explicit inject_proxy still wins)
            os.environ["PROXSYNTH_WORKER_PROXY_INJECT"] = "0"
            worker_exec.run(["curl", "http://example.test"], provider="docker", domain="WEB")
            cmd5 = run_mock.call_args.args[0]
            self.assertFalse(any("HTTP_PROXY=" in str(a) for a in cmd5), cmd5)
            worker_exec.run(["curl", "http://example.test"], provider="docker", inject_proxy=True)
            cmd6 = run_mock.call_args.args[0]
            self.assertIn("HTTP_PROXY=http://host.docker.internal:8088", cmd6)

    def test_provisioner_install_commands_have_no_proxy_env(self):
        captured = []
        fake = mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.object(tp.subprocess, "run", side_effect=lambda cmd, **kw: captured.append(cmd) or fake):
            tp._execute_custom_install("proxsynth-kali-worker", "custom-widget", "apt")
            tp._execute_custom_install("proxsynth-kali-worker", "mycli", "pipx")
        self.assertTrue(captured)
        for cmd in captured:
            joined = " ".join(str(a) for a in cmd)
            self.assertNotIn("HTTP_PROXY", joined)
            self.assertNotIn("HTTPS_PROXY", joined)
            self.assertNotIn("http://host.docker.internal", joined)

    def test_docker_compose_mounts_ca_and_leaves_proxy_unset_globally(self):
        compose = (ROOT / "docker" / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn("${PROXSYNTH_CA_HOST:-../.proxsynth_ca}:/work/ca:ro", compose)
        self.assertIn("host.docker.internal:host-gateway", compose)
        active_lines = [ln.strip() for ln in compose.splitlines()
                        if ln.strip() and not ln.strip().startswith("#")]
        self.assertFalse(any(ln.startswith("HTTP_PROXY:") or ln.startswith("HTTPS_PROXY:")
                             for ln in active_lines), active_lines)


class PackagingAndCliTests(unittest.TestCase):
    @unittest.skipIf(tomllib is None, "tomllib needs Python 3.11+")
    def test_pyproject_metadata_and_entry_points(self):
        data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        project = data["project"]
        self.assertEqual(project["name"], "proxsynth")
        from backend.update_manager import PROXSYNTH_VERSION
        self.assertEqual(project["version"], PROXSYNTH_VERSION)
        self.assertIn(">=3.10", project["requires-python"])
        self.assertEqual(project["scripts"]["proxsynth"], "proxsynth_cli:main")
        self.assertEqual(project["scripts"]["proxsynth-mcp"], "mcp_server:main")
        self.assertTrue(project["dependencies"])
        # dependencies match requirements.txt names
        req_lines = [ln.strip() for ln in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
                     if ln.strip() and not ln.strip().startswith("#")]
        req_names = {ln.split(">=")[0].split("[")[0].split("==")[0].strip().lower() for ln in req_lines}
        dep_names = {d.split(">=")[0].split("[")[0].split("==")[0].strip().lower() for d in project["dependencies"]}
        self.assertEqual(req_names, dep_names)
        # package data declared for frontend/docker
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('"frontend"', text)
        self.assertIn('"docker"', text)

    def test_proxsynth_home_override_redirects_runtime_paths(self):
        with tempfile.TemporaryDirectory() as td:
            old = os.environ.get("PROXSYNTH_HOME")
            os.environ["PROXSYNTH_HOME"] = td
            try:
                from backend import paths
                home = paths.get_proxsynth_home()
                self.assertEqual(os.path.abspath(str(home)), os.path.abspath(td))
                self.assertEqual(os.path.abspath(str(paths.get_db_path())),
                                 os.path.abspath(os.path.join(td, "proxsynth.db")))
                self.assertEqual(os.path.abspath(str(paths.get_ca_dir())),
                                 os.path.abspath(os.path.join(td, ".proxsynth_ca")))
                self.assertEqual(os.path.abspath(str(paths.get_evidence_root())),
                                 os.path.abspath(os.path.join(td, "evidence")))
                import proxsynth_cli
                report = proxsynth_cli.collect_doctor_report()
                self.assertEqual(os.path.abspath(report["home"]), os.path.abspath(td))
                self.assertEqual(os.path.abspath(report["paths"]["db"]),
                                 os.path.abspath(os.path.join(td, "proxsynth.db")))
                # Temp home has no DB yet, so doctor reports it under the redirected path.
                self.assertEqual(report["checks"]["sqlite"]["status"], "FAIL")
                self.assertIn(td, report["checks"]["sqlite"]["message"])
            finally:
                if old is None:
                    os.environ.pop("PROXSYNTH_HOME", None)
                else:
                    os.environ["PROXSYNTH_HOME"] = old

    def test_cli_forwarding_in_run_scripts(self):
        ps1 = (ROOT / "run.ps1").read_text(encoding="utf-8")
        self.assertIn("HostAddr", ps1)
        self.assertIn("foreach ($a in $ExtraArgs)", ps1)
        self.assertIn("Get-Command python", ps1)
        sh = (ROOT / "run.sh").read_text(encoding="utf-8")
        self.assertIn(".venv-wsl/bin/python3", sh)
        self.assertIn('exec "$PYTHON_BIN" "$SCRIPT_DIR/proxsynth_cli.py" "$CLI_CMD" "$@"', sh)

    def test_doctor_json_subprocess_with_home_override(self):
        with tempfile.TemporaryDirectory() as td:
            env = os.environ.copy()
            env["PROXSYNTH_HOME"] = td
            env["PROXSYNTH_TESTING"] = "1"
            env["PROXSYNTH_TOOL_PROVIDER"] = "mock"
            res = subprocess.run(
                [sys.executable, str(ROOT / "proxsynth_cli.py"), "doctor", "--json"],
                capture_output=True, text=True, timeout=60, cwd=str(ROOT), env=env,
            )
            self.assertIn(res.returncode, (0, 1), res.stderr[-400:])
            data = json.loads(res.stdout)
            self.assertEqual(os.path.abspath(data["home"]), os.path.abspath(td))
            self.assertEqual(os.path.abspath(data["paths"]["db"]),
                             os.path.abspath(os.path.join(td, "proxsynth.db")))


class WheelAssetsAndDockerHomeTests(unittest.TestCase):
    def test_paths_fall_back_to_sys_prefix_when_repo_assets_missing(self):
        from backend import paths
        old_frontend = os.environ.pop("PROXSYNTH_FRONTEND_DIR", None)
        old_compose = os.environ.pop("PROXSYNTH_DOCKER_COMPOSE_FILE", None)
        try:
            with tempfile.TemporaryDirectory() as td:
                repo = Path(td) / "repo"
                prefix = Path(td) / "prefix"
                base_prefix = Path(td) / "base-prefix"
                (repo / "backend").mkdir(parents=True, exist_ok=True)
                (prefix / "frontend").mkdir(parents=True, exist_ok=True)
                (prefix / "docker").mkdir(parents=True, exist_ok=True)
                compose = prefix / "docker" / "docker-compose.yml"
                compose.write_text("services: {}\n", encoding="utf-8")
                with mock.patch.object(paths, "_REPO_ROOT", repo), \
                        mock.patch.object(paths.sys, "prefix", str(prefix)), \
                        mock.patch.object(paths.sys, "base_prefix", str(base_prefix)):
                    self.assertEqual(paths.get_frontend_dir(), prefix / "frontend")
                    self.assertEqual(paths.get_docker_compose_path(), compose)
                    rp = paths.get_runtime_paths()
                    self.assertIn("frontend_dir", rp)
                    self.assertIn("docker_compose", rp)
                    self.assertEqual(os.path.abspath(rp["frontend_dir"]), os.path.abspath(prefix / "frontend"))
                    self.assertEqual(os.path.abspath(rp["docker_compose"]), os.path.abspath(compose))
                # env overrides take priority
                alt_front = Path(td) / "alt_frontend"
                alt_front.mkdir()
                alt_compose = Path(td) / "alt_compose.yml"
                alt_compose.write_text("services: {}\n", encoding="utf-8")
                os.environ["PROXSYNTH_FRONTEND_DIR"] = str(alt_front)
                os.environ["PROXSYNTH_DOCKER_COMPOSE_FILE"] = str(alt_compose)
                try:
                    with mock.patch.object(paths, "_REPO_ROOT", repo), \
                            mock.patch.object(paths.sys, "prefix", str(prefix)), \
                            mock.patch.object(paths.sys, "base_prefix", str(base_prefix)):
                        self.assertEqual(paths.get_frontend_dir(), alt_front)
                        self.assertEqual(paths.get_docker_compose_path(), alt_compose)
                finally:
                    os.environ.pop("PROXSYNTH_FRONTEND_DIR", None)
                    os.environ.pop("PROXSYNTH_DOCKER_COMPOSE_FILE", None)
        finally:
            if old_frontend is not None:
                os.environ["PROXSYNTH_FRONTEND_DIR"] = old_frontend
            if old_compose is not None:
                os.environ["PROXSYNTH_DOCKER_COMPOSE_FILE"] = old_compose

    def test_compose_uses_env_substitution_with_relative_defaults(self):
        compose = (ROOT / "docker" / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn("${PROXSYNTH_EVIDENCE_HOST:-../evidence}:/work/evidence", compose)
        self.assertIn("${PROXSYNTH_CA_HOST:-../.proxsynth_ca}:/work/ca:ro", compose)
        self.assertIn("${PROXSYNTH_PIPX_STATE_HOST:-./state/pipx}:/root/.local", compose)

    def test_ensure_worker_passes_proxsynth_home_host_mounts(self):
        import proxsynth_cli
        with tempfile.TemporaryDirectory() as td:
            old_home = os.environ.get("PROXSYNTH_HOME")
            os.environ["PROXSYNTH_HOME"] = td
            try:
                fake_res = mock.Mock(returncode=0, stdout="", stderr="")
                with mock.patch.object(proxsynth_cli, "_docker_cli_available", return_value=True), \
                        mock.patch.object(proxsynth_cli, "_docker_daemon_ok", return_value=True), \
                        mock.patch.object(proxsynth_cli, "_container_running_direct", side_effect=[False, False]), \
                        mock.patch.object(proxsynth_cli.subprocess, "run", return_value=fake_res) as run_mock:
                    info = proxsynth_cli._ensure_worker(no_worker=False)
                self.assertIn(info["status"], ("RUNNING", "OFFLINE"))
                self.assertTrue(run_mock.called)
                cmd = run_mock.call_args.args[0]
                self.assertEqual(cmd[:3], ["docker", "compose", "-f"])
                self.assertEqual(cmd[-2:], ["up", "-d"])
                env = run_mock.call_args.kwargs.get("env") or {}
                self.assertIsNotNone(env)
                expected_evidence = os.path.abspath(os.path.join(td, "evidence"))
                expected_ca = os.path.abspath(os.path.join(td, ".proxsynth_ca"))
                expected_pipx = os.path.abspath(os.path.join(td, "docker_state", "pipx"))
                self.assertEqual(os.path.abspath(env["PROXSYNTH_EVIDENCE_HOST"]), expected_evidence)
                self.assertEqual(os.path.abspath(env["PROXSYNTH_CA_HOST"]), expected_ca)
                self.assertEqual(os.path.abspath(env["PROXSYNTH_PIPX_STATE_HOST"]), expected_pipx)
                self.assertTrue(os.path.isdir(env["PROXSYNTH_EVIDENCE_HOST"]))
                self.assertTrue(os.path.isdir(env["PROXSYNTH_CA_HOST"]))
                self.assertTrue(os.path.isdir(env["PROXSYNTH_PIPX_STATE_HOST"]))
            finally:
                if old_home is None:
                    os.environ.pop("PROXSYNTH_HOME", None)
                else:
                    os.environ["PROXSYNTH_HOME"] = old_home

    def test_pipx_custom_install_bootstraps_container_first(self):
        order = []
        with mock.patch.object(tp, "_bootstrap_container", side_effect=lambda c: order.append(("boot", c))) as boot_mock, \
                mock.patch.object(tp, "_run", side_effect=lambda cmd, timeout=None: order.append(("run", cmd)) or {"returncode": 0, "stdout": "", "stderr": ""}) as run_mock:
            res = tp._execute_custom_install("proxsynth-kali-worker", "my-pkg", "pipx")
        self.assertEqual(res.get("returncode"), 0)
        boot_mock.assert_called_once_with("proxsynth-kali-worker")
        run_mock.assert_called_once()
        self.assertEqual(order[0], ("boot", "proxsynth-kali-worker"))
        self.assertEqual(order[1][0], "run")
        cmd = order[1][1]
        self.assertIsInstance(cmd, list)
        self.assertNotIn("sh", cmd)
        self.assertNotIn("-c", cmd)
        self.assertEqual(cmd[-4:], ["pipx", "install", "--", "my-pkg"])


class HexagonCatalogAndInstallDispatchTests(unittest.TestCase):
    def setUp(self):
        init_db()
        self.project = f"test_hex_cat_{uuid.uuid4().hex[:8]}"
        self._saved = {k: os.environ.get(k) for k in (
            "PROXSYNTH_TOOL_PROVIDER", "PROXSYNTH_AUTO_APPROVE_HIGH_RISK",
        )}
        os.environ["PROXSYNTH_TOOL_PROVIDER"] = "mock"
        os.environ.pop("PROXSYNTH_AUTO_APPROVE_HIGH_RISK", None)
        tp.reset_cache()

    def tearDown(self):
        for k, v in self._saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        tp.reset_cache()
        db = SessionLocal()
        try:
            db.query(HitlApproval).filter(HitlApproval.project == self.project).delete(synchronize_session=False)
            db.query(AgentArtifact).filter(AgentArtifact.project == self.project).delete(synchronize_session=False)
            db.commit()
        finally:
            db.close()

    def test_recommend_capabilities_returns_cards_with_status_and_use_when(self):
        import asyncio
        from mcp_core.tools.hexagon import proxsynth_autonomous_step
        tp.set_mock_status("web.http_probe", "ready")
        raw = asyncio.run(proxsynth_autonomous_step(
            action="recommend_capabilities", platform="web", project=self.project,
        ))
        data = json.loads(raw)
        self.assertEqual(data.get("status"), "success")
        self.assertGreater(data.get("total", 0), 0)
        cards = data.get("capabilities")
        self.assertIsInstance(cards, list)
        by_id = {c["capability_id"]: c for c in cards}
        self.assertIn("web.http_probe", by_id)
        probe_card = by_id["web.http_probe"]
        self.assertEqual(probe_card.get("status"), "ready")
        self.assertTrue(probe_card.get("use_when"))
        self.assertIn("web", probe_card.get("scope_types"))
        self.assertIn("noise_level", probe_card)
        self.assertIsInstance(probe_card.get("requires_hitl"), bool)
        self.assertIsInstance(probe_card.get("proxy_aware"), bool)
        # alias "catalog" works too
        raw_alias = asyncio.run(proxsynth_autonomous_step(
            action="catalog", platform="api", project=self.project,
        ))
        data_alias = json.loads(raw_alias)
        self.assertEqual(data_alias.get("status"), "success")
        self.assertTrue(all(c["domain"] == "WEB" for c in data_alias["capabilities"]))

    def test_capabilities_action_includes_declarative_metadata_additively(self):
        import asyncio
        from mcp_core.tools.hexagon import proxsynth_autonomous_step
        raw = asyncio.run(proxsynth_autonomous_step(
            action="capabilities", platform="web", project=self.project,
        ))
        data = json.loads(raw)
        entry = data["capabilities"]["web.http_probe"]
        # existing keys preserved
        for key in ("status", "binary", "version", "source"):
            self.assertIn(key, entry)
        for key in ("scope_types", "noise_level", "requires_hitl", "proxy_aware", "use_when"):
            self.assertIn(key, entry)
        self.assertTrue(entry["use_when"])

    def test_custom_install_action_enforces_validation_and_hitl(self):
        import asyncio
        from mcp_core.tools.hexagon import proxsynth_autonomous_step
        # invalid package rejected via optional parameter path
        bad_raw = asyncio.run(proxsynth_autonomous_step(
            action="custom_install", package_name="; rm -rf /", source="apt", project=self.project,
        ))
        bad = json.loads(bad_raw)
        self.assertEqual(bad.get("status"), "error")
        self.assertEqual(bad.get("error"), "INVALID_PACKAGE_NAME")
        # unapproved out-of-catalog package via result dict -> PENDING_HITL (no execution)
        os.environ["PROXSYNTH_TOOL_PROVIDER"] = "docker"
        with mock.patch.object(tp, "_run") as run_mock:
            pending_raw = asyncio.run(proxsynth_autonomous_step(
                action="custom_install",
                result={"package_name": "mcp-custom-widget", "source": "apt", "reason": "mcp test"},
                project=self.project,
            ))
            run_mock.assert_not_called()
        pending = json.loads(pending_raw)
        self.assertEqual(pending.get("status"), "PENDING_HITL")
        self.assertTrue(pending.get("approval_id"))
        db = SessionLocal()
        try:
            rows = db.query(HitlApproval).filter(
                HitlApproval.project == self.project,
                HitlApproval.target == "mcp-custom-widget",
            ).all()
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0].status, "PENDING")
        finally:
            db.close()
        # alias install_tool also routes without bypassing validation
        bad2_raw = asyncio.run(proxsynth_autonomous_step(
            action="install_tool", package_name="--option", project=self.project,
        ))
        bad2 = json.loads(bad2_raw)
        self.assertEqual(bad2.get("status"), "error")


if __name__ == "__main__":
    unittest.main()
