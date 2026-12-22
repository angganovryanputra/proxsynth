"""Tests for the worker execution bridge (docker exec) and zero-rebuild container setup."""

import os
import subprocess
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from backend import worker_exec
from backend.evidence_store import EVIDENCE_ROOT, store_blob


class TestWorkerExec(unittest.TestCase):
    def setUp(self):
        self._env = {k: os.environ.get(k) for k in (
            "PROXSYNTH_TOOL_PROVIDER", "PROXSYNTH_KALI_CONTAINER", "PROXSYNTH_WORKER_EVIDENCE", "FOO")}
        os.environ["PROXSYNTH_KALI_CONTAINER"] = "proxsynth-kali-worker"
        os.environ.pop("PROXSYNTH_WORKER_EVIDENCE", None)
        self._projects = []

    def tearDown(self):
        for k, v in self._env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        if self._projects:
            try:
                from backend.database import SessionLocal, EvidenceRecord
                db = SessionLocal()
                try:
                    db.query(EvidenceRecord).filter(EvidenceRecord.project.in_(self._projects)).delete(synchronize_session=False)
                    db.commit()
                finally:
                    db.close()
            except Exception:
                pass

    def test_mock_provider_returns_ok(self):
        os.environ["PROXSYNTH_TOOL_PROVIDER"] = "mock"
        r = worker_exec.run(["nmap", "-oX", "-", "127.0.0.1"], provider="mock")
        self.assertTrue(r["ok"])
        self.assertEqual(r["provider"], "mock")
        self.assertEqual(r["argv"][0], "nmap")

    def test_path_translation_and_staging(self):
        proj = f"test_worker_{uuid.uuid4().hex[:8]}"
        self._projects.append(proj)
        ev = store_blob(proj, "FILE_ARTIFACT", b"abc", filename="a.bin")
        mapped = worker_exec.to_worker_path(ev["path"])
        self.assertIsNotNone(mapped)
        self.assertTrue(mapped.startswith("/work/evidence/"))
        # external file gets staged under evidence/_worker_stage/<sha12>/<name>
        import tempfile
        fd, ext = tempfile.mkstemp(suffix=".bin", prefix="fw_ext_")
        os.close(fd)
        with open(ext, "wb") as fh:
            fh.write(b"firmware-bytes")
        try:
            st = worker_exec.stage_file(ext)
            self.assertTrue(st["ok"])
            self.assertTrue(st["staged"])
            self.assertTrue(st["worker_path"].startswith("/work/evidence/_worker_stage/"))
            self.assertTrue(Path(st["host_path"]).exists())
        finally:
            try:
                os.unlink(ext)
            except Exception:
                pass
        # staging under evidence root maps directly without copying
        st2 = worker_exec.stage_file(ev["path"])
        self.assertTrue(st2["ok"])
        self.assertFalse(st2["staged"])

    def test_docker_command_construction(self):
        captured = {}

        def fake_run(cmd, **kwargs):
            captured["cmd"] = cmd
            captured["kwargs"] = kwargs
            return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

        with patch.object(worker_exec.subprocess, "run", side_effect=fake_run):
            r = worker_exec.run(
                ["ldapsearch", "-x", "-H", "ldap://dc.corp.lab", "-s", "base"],
                provider="docker", timeout=20, env={"FOO": "bar"},
            )
        self.assertTrue(r["ok"])
        cmd = captured["cmd"]
        self.assertEqual(cmd[:2], ["docker", "exec"])
        self.assertIn("proxsynth-kali-worker", cmd)
        # env var NAME is passed via -e; its VALUE travels in the subprocess env (not argv)
        self.assertIn("FOO", cmd)
        self.assertNotIn("FOO=bar", " ".join(cmd))
        self.assertEqual((captured.get("kwargs", {}).get("env") or {}).get("FOO"), "bar")
        self.assertIn("-w", cmd)
        self.assertIn("/work", cmd)
        self.assertEqual(cmd[-6:], ["ldapsearch", "-x", "-H", "ldap://dc.corp.lab", "-s", "base"])
        self.assertIn("ldapsearch", cmd)

    def test_docker_missing_binary_or_timeout_handled(self):
        with patch.object(worker_exec.subprocess, "run", side_effect=subprocess.TimeoutExpired(["docker"], 1)):
            r = worker_exec.run(["nmap"], provider="docker", timeout=1)
        self.assertFalse(r["ok"])
        self.assertEqual(r["returncode"], 124)
        self.assertEqual(r["stderr"], "timeout")

    def test_status_shape(self):
        st = worker_exec.status()
        for k in ("provider", "docker_cli", "container", "container_running",
                  "worker_evidence_root", "host_evidence_root", "workdir"):
            self.assertIn(k, st)

    def test_compose_is_zero_rebuild(self):
        base = Path(__file__).resolve().parent.parent / "docker"
        compose = (base / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn("image: kalilinux/kali-rolling", compose)
        self.assertNotIn("\n    build:", compose)
        self.assertIn("proxsynth-kali-worker", compose)
        self.assertIn("/work/evidence", compose)
        self.assertIn("sleep", compose)
        # bare image has no app code baked; optional Dockerfile remains for pinned prod builds
        self.assertTrue((base / "kali-worker.Dockerfile").exists())


if __name__ == "__main__":
    unittest.main()
