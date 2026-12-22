"""Tests for CLI engagement-scope enforcement, version lock, and evidence retention."""

from __future__ import annotations

import asyncio
import io
import json
import os
import shutil
import tempfile
import unittest
import uuid
from contextlib import redirect_stdout
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, patch

from backend import evidence_retention, scope_policy, version_lock
from backend.database import (
    AgentCommandLog,
    EngagementScope,
    EvidenceRecord,
    SessionLocal,
    ToolCapability,
    init_db,
)
from backend.evidence_store import EVIDENCE_ROOT, store_blob
from mcp_core.tools.report import _cli_scope_block, _find_cli_targets, run_pentest_command


class TestCliScopeTargets(unittest.TestCase):
    def _pairs(self, cmd):
        return [(t["target"], t["port"], t["kind"]) for t in _find_cli_targets(cmd)]

    def test_extracts_url_ipv4_cidr_and_hostname(self):
        self.assertEqual(
            self._pairs("curl -s http://10.0.0.5:8080/api"),
            [("10.0.0.5", 8080, "url")],
        )
        self.assertEqual(
            self._pairs("nmap -sV 10.0.0.5 -p 80"),
            [("10.0.0.5", None, "ipv4")],
        )
        self.assertEqual(
            self._pairs("nmap 10.0.0.0/24"),
            [("10.0.0.0/24", None, "cidr")],
        )
        self.assertEqual(
            self._pairs("nmap -Pn api.example.com"),
            [("api.example.com", None, "hostname")],
        )
        url_domain = self._pairs("curl https://app.corp.test:8443/login")
        self.assertEqual(url_domain, [("app.corp.test", 8443, "url")])

    def test_ignores_flags_versions_filenames_and_invalid_octets(self):
        self.assertEqual(_find_cli_targets("nmap --version"), [])
        self.assertEqual(_find_cli_targets("nmap --version 7.993"), [])
        self.assertEqual(_find_cli_targets("python script.py --out result.json"), [])
        self.assertEqual(_find_cli_targets("ping 999.1.1.1"), [])
        self.assertEqual(_find_cli_targets("echo 1.2.3.4.5"), [])

    def test_cli_scope_block_respects_scope_and_opt_out(self):
        project = f"test_cli_scope_{uuid.uuid4().hex[:8]}"
        init_db()
        try:
            scope_policy.upsert_scope(project, allowed_cidrs=["10.10.0.0/24"])
            self.assertIsNone(_cli_scope_block(project, "nmap --version"))
            self.assertIsNone(_cli_scope_block(project, "nmap -p 80 10.10.0.5"))
            blocked = _cli_scope_block(project, "echo hello 10.99.0.5")
            self.assertIsNotNone(blocked)
            self.assertIn("OUT_OF_SCOPE", blocked["reason"])
            with patch.dict(os.environ, {"PROXSYNTH_CLI_SCOPE_ENFORCE": "0"}):
                self.assertIsNone(_cli_scope_block(project, "echo hello 10.99.0.5"))
        finally:
            db = SessionLocal()
            try:
                db.query(EngagementScope).filter(EngagementScope.project == project).delete(
                    synchronize_session=False
                )
                db.commit()
            finally:
                db.close()

    def test_run_pentest_command_blocks_out_of_scope_before_subprocess(self):
        project = f"test_cli_run_{uuid.uuid4().hex[:8]}"
        init_db()
        try:
            scope_policy.upsert_scope(project, allowed_cidrs=["10.10.0.0/24"])
            persist = AsyncMock(return_value=77)
            sub_shell = AsyncMock(side_effect=AssertionError("subprocess must not run"))
            sub_exec = AsyncMock(side_effect=AssertionError("subprocess must not run"))
            with patch("mcp_core.tools.report._persist_and_stream_command", new=persist), \
                    patch("mcp_core.tools.report.asyncio.create_subprocess_shell", new=sub_shell), \
                    patch("mcp_core.tools.report.asyncio.create_subprocess_exec", new=sub_exec):
                out = asyncio.run(
                    run_pentest_command(
                        "echo hello 10.99.0.5",
                        reasoning="scope block test",
                        project=project,
                    )
                )
            self.assertIn("BLOCKED BY ENGAGEMENT SCOPE", out)
            self.assertIn("OUT_OF_SCOPE", out)
            persist.assert_awaited_once()
            payload = persist.await_args[0][0]
            self.assertEqual(payload["status"], "BLOCKED")
            self.assertEqual(payload["exit_code"], -1)
            self.assertEqual(payload["stdout"], "")
            self.assertIn("OUT_OF_SCOPE", payload["stderr"])
            self.assertIn("10.99.0.5", payload["stderr"])
            sub_shell.assert_not_called()
            sub_exec.assert_not_called()
        finally:
            db = SessionLocal()
            try:
                db.query(AgentCommandLog).filter(AgentCommandLog.project == project).delete(
                    synchronize_session=False
                )
                db.query(EngagementScope).filter(EngagementScope.project == project).delete(
                    synchronize_session=False
                )
                db.commit()
            finally:
                db.close()


class TestVersionLock(unittest.TestCase):
    def setUp(self):
        init_db()
        self.project = f"test_verlock_{uuid.uuid4().hex[:8]}"

    def tearDown(self):
        db = SessionLocal()
        try:
            db.query(ToolCapability).filter(ToolCapability.project == self.project).delete(
                synchronize_session=False
            )
            db.commit()
        finally:
            db.close()

    def test_lock_parser_and_version_comparison(self):
        lock = version_lock.locked_versions()
        self.assertEqual(lock["nmap"], "7.95")
        self.assertEqual(lock["netexec"], "1.4.x")
        self.assertIn("testssl.sh", lock)
        self.assertIn("tshark", lock)
        self.assertEqual(version_lock.parse_version("7.993"), (7, 993))
        self.assertEqual(version_lock.parse_version("1.4.x"), (1, 4))
        self.assertEqual(version_lock.parse_version("nmap version 7.95"), (7, 95))
        self.assertEqual(version_lock.parse_version("abc"), ())
        self.assertEqual(version_lock.compare_versions("7.95", "7.993"), -1)
        self.assertEqual(version_lock.compare_versions("7.95", "7.95.0"), 0)
        self.assertEqual(version_lock.compare_versions("8.0", "7.993"), 1)
        self.assertTrue(version_lock.version_satisfies("7.95", "7.95"))
        self.assertTrue(version_lock.version_satisfies("7.993", "7.95"))
        self.assertFalse(version_lock.version_satisfies("7.90", "7.95"))
        self.assertTrue(version_lock.version_satisfies("1.4.0", "1.4.x"))
        self.assertTrue(version_lock.version_satisfies("1.5", "1.4.x"))
        self.assertFalse(version_lock.version_satisfies("1.3.9", "1.4.x"))
        self.assertTrue(version_lock.version_satisfies("anything", ""))

    def test_evaluate_installed_capabilities_and_report(self):
        db = SessionLocal()
        try:
            db.add_all([
                ToolCapability(project=self.project, tool="net.smb", binary="nxc", version="1.4.2", status="ready"),
                ToolCapability(project=self.project, tool="net.banner", binary="nmap", version="7.90", status="ready"),
                ToolCapability(project=self.project, tool="net.tls", binary="testssl.sh", version="3.2.5", status="ready"),
            ])
            db.commit()
        finally:
            db.close()
        rows = version_lock.evaluate_installed_capabilities(project=self.project)
        by_tool = {r["tool"]: r for r in rows}
        self.assertEqual(set(by_tool), {"net.smb", "net.banner", "net.tls"})
        self.assertEqual(by_tool["net.smb"]["locked"], "1.4.x")
        self.assertTrue(by_tool["net.smb"]["satisfied"])
        self.assertEqual(by_tool["net.banner"]["locked"], "7.95")
        self.assertFalse(by_tool["net.banner"]["satisfied"])
        self.assertEqual(by_tool["net.tls"]["locked"], "3.2.x")
        self.assertTrue(by_tool["net.tls"]["satisfied"])
        rep = version_lock.version_report(project=self.project)
        self.assertIn("lock", rep)
        self.assertIn("rows", rep)
        self.assertEqual(len(rep["rows"]), 3)


class TestEvidenceRetention(unittest.TestCase):
    def setUp(self):
        init_db()
        self.project = f"test_evret_{uuid.uuid4().hex[:8]}"
        self._external: list[str] = []

    def tearDown(self):
        db = SessionLocal()
        try:
            db.query(EvidenceRecord).filter(EvidenceRecord.project == self.project).delete(
                synchronize_session=False
            )
            db.commit()
        finally:
            db.close()
        shutil.rmtree(EVIDENCE_ROOT / self.project, ignore_errors=True)
        for path in self._external:
            try:
                os.unlink(path)
            except Exception:
                pass

    def _make_ev(self, content: bytes, filename: str, age_days: float):
        ev = store_blob(
            self.project,
            "TOOL_OUTPUT",
            content,
            filename=filename,
            campaign_id="camp1",
            platform="NETWORK",
        )
        db = SessionLocal()
        try:
            row = db.query(EvidenceRecord).filter(EvidenceRecord.evidence_id == ev["evidence_id"]).first()
            row.created_at = datetime.now() - timedelta(days=age_days)
            db.commit()
        finally:
            db.close()
        return ev

    def test_prune_by_age_deletes_old_rows_and_files(self):
        old = self._make_ev(b"old-evidence", "old.txt", age_days=45)
        fresh = self._make_ev(b"fresh-evidence", "fresh.txt", age_days=1)
        self.assertTrue(Path(old["path"]).exists())
        res = evidence_retention.prune_evidence(self.project, max_age_days=30, now=datetime.now())
        self.assertEqual(res["deleted_records"], 1)
        self.assertEqual(res["deleted_files"], 1)
        self.assertGreater(res["freed_bytes"], 0)
        self.assertFalse(res["dry_run"])
        self.assertFalse(Path(old["path"]).exists())
        self.assertTrue(Path(fresh["path"]).exists())
        db = SessionLocal()
        try:
            remaining = db.query(EvidenceRecord).filter(EvidenceRecord.project == self.project).all()
            self.assertEqual([r.evidence_id for r in remaining], [fresh["evidence_id"]])
        finally:
            db.close()

    def test_prune_dry_run_does_not_delete(self):
        old = self._make_ev(b"dry-run", "dry.txt", age_days=90)
        res = evidence_retention.prune_evidence(
            self.project, max_age_days=30, dry_run=True, now=datetime.now()
        )
        self.assertTrue(res["dry_run"])
        self.assertEqual(res["deleted_records"], 1)
        self.assertEqual(res["deleted_files"], 1)
        self.assertTrue(Path(old["path"]).exists())
        db = SessionLocal()
        try:
            self.assertIsNotNone(
                db.query(EvidenceRecord).filter(EvidenceRecord.evidence_id == old["evidence_id"]).first()
            )
        finally:
            db.close()

    def test_prune_by_size_deletes_oldest_first(self):
        old = self._make_ev(b"A" * 4096, "big_old.bin", age_days=10)
        new = self._make_ev(b"B" * 4096, "big_new.bin", age_days=1)
        # limit ~ 0.0045 MB = 4718 bytes -> one 4096-byte record must be removed
        res = evidence_retention.prune_evidence(
            self.project, max_total_mb=0.0045, now=datetime.now()
        )
        self.assertEqual(res["deleted_records"], 1)
        self.assertEqual(res["deleted_files"], 1)
        self.assertLessEqual(res["remaining_bytes"], int(0.0045 * 1024 * 1024))
        self.assertFalse(Path(old["path"]).exists())
        self.assertTrue(Path(new["path"]).exists())

    def test_never_deletes_file_outside_evidence_root(self):
        fd, ext = tempfile.mkstemp(prefix="proxsynth_ext_", suffix=".txt")
        os.close(fd)
        Path(ext).write_text("outside", encoding="utf-8")
        self._external.append(ext)
        db = SessionLocal()
        try:
            db.add(EvidenceRecord(
                evidence_id=str(uuid.uuid4()),
                project=self.project,
                campaign_id="camp_ext",
                kind="TOOL_OUTPUT",
                platform="NETWORK",
                path=ext,
                size_bytes=7,
                sha256="deadbeef",
                created_at=datetime.now() - timedelta(days=400),
            ))
            db.commit()
        finally:
            db.close()
        res = evidence_retention.prune_evidence(self.project, max_age_days=30, now=datetime.now())
        self.assertEqual(res["deleted_records"], 1)
        self.assertEqual(res["deleted_files"], 0)
        self.assertTrue(Path(ext).exists())

    def test_cli_dry_run_outputs_json(self):
        self._make_ev(b"cli-evidence", "cli.txt", age_days=100)
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = evidence_retention.main([
                "--project", self.project,
                "--max-age-days", "30",
                "--dry-run",
            ])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertTrue(data["dry_run"])
        self.assertGreaterEqual(data["deleted_records"], 1)


if __name__ == "__main__":
    unittest.main()
