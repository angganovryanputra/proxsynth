"""Live integration tests for the Docker Kali worker bridge.

Skipped unless PROXSYNTH_LIVE=1. Requires a running worker container
(proxsynth-kali-worker) with /work/evidence mounted from host ./evidence.
"""

from __future__ import annotations

import os
import shutil
import unittest
import uuid

from backend import tool_provisioner, worker_exec
from backend.database import EvidenceRecord, SessionLocal, init_db
from backend.evidence_store import EVIDENCE_ROOT, store_blob

LIVE = os.getenv("PROXSYNTH_LIVE", "0").strip().lower() in ("1", "true", "yes", "on")


@unittest.skipUnless(LIVE, "PROXSYNTH_LIVE!=1; skipping live Kali worker tests")
class TestLiveWorker(unittest.TestCase):
    def setUp(self):
        init_db()
        self.project = f"live_ci_{uuid.uuid4().hex[:8]}"
        self._cleanup()

    def tearDown(self):
        self._cleanup()
        shutil.rmtree(EVIDENCE_ROOT / self.project, ignore_errors=True)

    def _cleanup(self):
        db = SessionLocal()
        try:
            db.query(EvidenceRecord).filter(EvidenceRecord.project == self.project).delete(
                synchronize_session=False
            )
            db.commit()
        finally:
            db.close()

    def test_worker_container_status(self):
        st = worker_exec.status()
        self.assertTrue(st.get("container_running"), f"worker container not running: {st}")
        self.assertEqual(st.get("provider"), "docker")

    def test_provision_and_run_nmap(self):
        cap = tool_provisioner.ensure("net.port_scan", project=self.project)
        self.assertIn(cap.get("status"), ("ready", "installed"), f"provision failed: {cap}")
        res = worker_exec.run(["nmap", "--version"], timeout=30)
        self.assertTrue(res.get("ok"), f"nmap --version failed: {res}")
        self.assertIn("Nmap", (res.get("stdout") or "") + (res.get("stderr") or ""))

    def test_evidence_directory_mounted_in_worker(self):
        content = f"live-worker-mount-{self.project}".encode("utf-8")
        ev = store_blob(
            self.project,
            "TOOL_OUTPUT",
            content,
            filename="live_mount.txt",
            campaign_id="live",
            platform="NETWORK",
        )
        worker_path = worker_exec.to_worker_path(ev["path"])
        self.assertIsNotNone(worker_path)
        res = worker_exec.run(["cat", worker_path], timeout=30)
        self.assertTrue(res.get("ok"), f"cat {worker_path} failed: {res}")
        self.assertEqual((res.get("stdout") or "").strip(), content.decode("utf-8"))


if __name__ == "__main__":
    unittest.main()
