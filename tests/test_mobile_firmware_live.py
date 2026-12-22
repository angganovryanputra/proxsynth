"""Live-path tests for MOBILE Frida, firmware binwalk/CVE/emulation helpers.

All worker/tool calls are mocked: no docker, adb, frida, qemu or network needed.
"""

import asyncio
import hashlib
import json
import os
import shutil
import struct
import tempfile
import unittest
import uuid
import zipfile
from pathlib import Path
from unittest.mock import patch

from backend.database import (
    SessionLocal,
    CveRecord,
    DomainCoverageCell,
    EngagementScope,
    EvidenceRecord,
    Finding,
    FirmwareComponent,
    FirmwareImage,
    FirmwareSecret,
    FirmwareUpdate,
    FirmwareVulnerability,
    MobileApp,
    MobileComponent,
    MobilePermission,
    MobileSession,
    init_db,
)
from backend.evidence_store import EVIDENCE_ROOT, verify_evidence
from backend.scope_policy import upsert_scope
from backend.tool_provisioner import reset_cache
from backend.mobile_dynamic import run_dynamic
from backend import worker_exec
from backend.firmware_pipeline import (
    _parse_cve_bin_tool_json,
    cve_bin_tool_scan,
    emulate_image,
    execute_role,
    extract_image,
    identify_image,
)
from backend.cve_correlator import import_feed_file
import backend.oracles.mobile_oracle  # noqa: F401
import backend.oracles.firmware_oracle  # noqa: F401

TEST_CVE_IDS = (
    "CVE-2024-90001",
    "CVE-2024-90002",
    "CVE-2024-91001",
)


def _elf32(machine: int = 8) -> bytes:
    e_ident = b"\x7fELF" + bytes([1, 1, 1, 0]) + b"\x00" * 8
    header = e_ident + struct.pack(
        "<HHIIIIIHHHHHH",
        2, machine, 1, 0, 0, 0, 0, 52, 0, 0, 0, 0, 0,
    )
    return header + b"BusyBox v1.36.1\x00/bin/sh\x00telnetd\x00"


def _worker_to_host(worker_path: str) -> Path:
    rel = worker_path
    root = worker_exec.worker_evidence_root()
    if rel.startswith(root + "/"):
        rel = rel[len(root) + 1:]
    return EVIDENCE_ROOT / rel


class TestMobileFirmwareLive(unittest.TestCase):
    def setUp(self):
        self._saved_env = {k: os.environ.get(k) for k in ("PROXSYNTH_LIVE", "PROXSYNTH_TOOL_PROVIDER")}
        os.environ["PROXSYNTH_LIVE"] = "1"
        os.environ["PROXSYNTH_TOOL_PROVIDER"] = "docker"
        reset_cache()
        init_db()
        self.project = f"test_live_{uuid.uuid4().hex[:10]}"
        self.campaign = f"camp_live_{uuid.uuid4().hex[:8]}"
        self.db = SessionLocal()
        self.tmpdir = Path(tempfile.mkdtemp(prefix="proxsynth_live_"))
        self._cleanup()

    def tearDown(self):
        try:
            self._cleanup()
            self.db.close()
            shutil.rmtree(self.tmpdir, ignore_errors=True)
        finally:
            for k, v in getattr(self, "_saved_env", {}).items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
            reset_cache()

    def _cleanup(self):
        proj = self.project
        self.db.rollback()
        ev_ids = [
            r[0] for r in self.db.query(EvidenceRecord.evidence_id).filter(
                EvidenceRecord.project == proj).all()
        ]
        if ev_ids:
            self.db.query(Finding).filter(Finding.evidence_id.in_(ev_ids)).delete(
                synchronize_session=False)
        self.db.query(EvidenceRecord).filter(EvidenceRecord.project == proj).delete(
            synchronize_session=False)
        self.db.query(MobileSession).filter(MobileSession.project == proj).delete(
            synchronize_session=False)
        self.db.query(MobileComponent).filter(MobileComponent.project == proj).delete(
            synchronize_session=False)
        self.db.query(MobilePermission).filter(MobilePermission.project == proj).delete(
            synchronize_session=False)
        self.db.query(MobileApp).filter(MobileApp.project == proj).delete(
            synchronize_session=False)
        self.db.query(FirmwareVulnerability).filter(
            FirmwareVulnerability.project == proj).delete(synchronize_session=False)
        self.db.query(FirmwareComponent).filter(
            FirmwareComponent.project == proj).delete(synchronize_session=False)
        self.db.query(FirmwareSecret).filter(
            FirmwareSecret.project == proj).delete(synchronize_session=False)
        self.db.query(FirmwareUpdate).filter(
            FirmwareUpdate.project == proj).delete(synchronize_session=False)
        self.db.query(FirmwareImage).filter(
            FirmwareImage.project == proj).delete(synchronize_session=False)
        self.db.query(DomainCoverageCell).filter(
            DomainCoverageCell.project == proj).delete(synchronize_session=False)
        self.db.query(EngagementScope).filter(
            EngagementScope.project == proj).delete(synchronize_session=False)
        self.db.query(CveRecord).filter(CveRecord.cve_id.in_(list(TEST_CVE_IDS))).delete(
            synchronize_session=False)
        self.db.commit()

    # ------------------------------------------------------------------ Mobile
    def test_mobile_frida_live_collect_and_session(self):
        upsert_scope(self.project, device_serials=["emulator-5554"])
        frida_calls = []

        def fake_run(argv, **kwargs):
            if argv and argv[0] == "adb":
                if "devices" in argv:
                    return {"ok": True, "returncode": 0,
                            "stdout": "List of devices attached\nemulator-5554\tdevice\n",
                            "stderr": "", "provider": "docker"}
                if "shell" in argv:
                    return {"ok": True, "returncode": 0,
                            "stdout": "Starting: Intent { act=android.intent.action.VIEW }\nStatus: ok",
                            "stderr": "", "provider": "docker"}
                if "logcat" in argv:
                    return {"ok": True, "returncode": 0,
                            "stdout": "I/Net: GET http://api.example.com/data 200",
                            "stderr": "", "provider": "docker"}
            if argv and argv[0] == "frida":
                frida_calls.append(list(argv))
                return {"ok": True, "returncode": 0,
                        "stdout": "[proxsynth] attached\n[proxsynth] trustmanager_handle_ready\n",
                        "stderr": "", "provider": "docker"}
            return {"ok": True, "returncode": 0, "stdout": "", "stderr": "",
                    "provider": "docker"}

        with patch("backend.tool_provisioner.ensure",
                   side_effect=lambda cap, **kw: {"status": "ready", "capability_id": cap}), \
             patch("backend.worker_exec.run", side_effect=fake_run):
            res = run_dynamic(
                self.project, "com.example.app",
                deeplink="myapp://open/item", serial="emulator-5554",
                campaign_id=self.campaign, fixture=None,
            )

        self.assertEqual(res["status"], "ok", res)
        self.assertTrue(res["live"])
        self.assertIn("[proxsynth] attached", res["frida_output"])
        script_path = res["frida_script_path"]
        self.assertTrue(script_path and os.path.isfile(script_path))
        script_text = Path(script_path).read_text(encoding="utf-8")
        self.assertIn("Java.perform", script_text)
        self.assertIn("[proxsynth] attached", script_text)
        self.assertTrue(frida_calls)
        cmd = frida_calls[0]
        self.assertIn("-D", cmd)
        self.assertIn("emulator-5554", cmd)
        self.assertIn("-f", cmd)
        self.assertIn("com.example.app", cmd)
        self.assertIn("-l", cmd)
        self.assertIn("--no-pause", cmd)

        cats = {f["category"] for f in res["findings"]}
        self.assertIn("DEEPLINK_EXPLOIT", cats)
        self.assertIn("EXPORTED_COMPONENT", cats)
        self.assertIn("CLEARTEXT_TRAFFIC", cats)
        self.assertTrue(verify_evidence(res["evidence_id"])["valid"])

        self.db.expire_all()
        session = self.db.query(MobileSession).filter(
            MobileSession.project == self.project).first()
        self.assertIsNotNone(session)
        self.assertIn("Java.perform", session.frida_script)
        self.assertIn("[proxsynth] attached", session.frida_script)
        ev = self.db.query(EvidenceRecord).filter(
            EvidenceRecord.evidence_id == res["evidence_id"]).first()
        stored = json.loads(Path(ev.path).read_text(encoding="utf-8"))
        self.assertIn("[proxsynth] attached", stored["frida_output"])
        self.assertIn("frida_script_path", stored)

        cell = self.db.query(DomainCoverageCell).filter(
            DomainCoverageCell.project == self.project,
            DomainCoverageCell.domain == "MOBILE",
            DomainCoverageCell.category == "DEEPLINK_EXPLOIT",
        ).first()
        self.assertIsNotNone(cell)
        self.assertEqual(cell.status, "VULNERABLE")

    def test_mobile_frida_failure_does_not_break_dynamic(self):
        def fake_run(argv, **kwargs):
            if argv and argv[0] == "adb":
                if "devices" in argv:
                    return {"ok": True, "returncode": 0,
                            "stdout": "List of devices attached\nemulator-5554\tdevice\n",
                            "stderr": "", "provider": "docker"}
                if "shell" in argv:
                    return {"ok": True, "returncode": 0, "stdout": "Status: ok",
                            "stderr": "", "provider": "docker"}
                if "logcat" in argv:
                    return {"ok": True, "returncode": 0, "stdout": "",
                            "stderr": "", "provider": "docker"}
            if argv and argv[0] == "frida":
                return {"ok": False, "returncode": 1, "stdout": "",
                        "stderr": "device offline", "provider": "docker"}
            return {"ok": True, "returncode": 0, "stdout": "", "stderr": "",
                    "provider": "docker"}

        with patch("backend.tool_provisioner.ensure",
                   side_effect=lambda cap, **kw: {"status": "ready", "capability_id": cap}), \
             patch("backend.worker_exec.run", side_effect=fake_run):
            res = run_dynamic(
                self.project, "com.example.app",
                deeplink="myapp://open/item", serial="emulator-5554",
                campaign_id=self.campaign, fixture=None,
            )
        self.assertEqual(res["status"], "ok", res)
        self.assertTrue(res["frida_skipped"])
        self.assertIn("device offline", res["frida_skipped"])
        self.assertNotIn("EXPORTED_COMPONENT", {f["category"] for f in res["findings"]})

    # ------------------------------------------------------------ Feed import
    def test_import_feed_file_osv_and_nvd(self):
        osv_path = self.tmpdir / "osv.json"
        osv_path.write_text(json.dumps({
            "vulns": [{
                "id": "OSV-2024-1",
                "aliases": ["CVE-2024-90001"],
                "summary": "OSV busybox test",
                "database_specific": {"severity": "HIGH"},
                "affected": [{
                    "package": {"name": "busybox", "ecosystem": "Debian"},
                    "ranges": [{
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "1.0"}, {"fixed": "1.37.0"}],
                    }],
                }],
            }],
        }), encoding="utf-8")
        self.assertEqual(import_feed_file(str(osv_path), db=self.db), 1)
        self.assertEqual(import_feed_file(str(osv_path), db=self.db), 0)
        self.db.expire_all()
        osv_row = self.db.query(CveRecord).filter(
            CveRecord.cve_id == "CVE-2024-90001").first()
        self.assertIsNotNone(osv_row)
        self.assertEqual(osv_row.product, "busybox")
        self.assertEqual(osv_row.version_start, "1.0")
        self.assertEqual(osv_row.version_end, "1.37.0")
        self.assertEqual(osv_row.severity, "HIGH")
        self.assertEqual(osv_row.source, "osv")
        self.assertIn("OSV", osv_row.summary)

        nvd_path = self.tmpdir / "nvd.json"
        nvd_path.write_text(json.dumps({
            "vulnerabilities": [{
                "cve": {
                    "id": "CVE-2024-90002",
                    "descriptions": [{"lang": "en", "value": "NVD openssl test"}],
                    "metrics": {"cvssMetricV31": [{
                        "cvssData": {"baseScore": 8.8, "baseSeverity": "HIGH"},
                    }]},
                    "configurations": [{
                        "nodes": [{
                            "cpeMatch": [{
                                "criteria": "cpe:2.3:a:openssl:openssl:3.0.1:*:*:*:*:*:*:*",
                                "versionStartIncluding": "3.0.0",
                                "versionEndExcluding": "3.0.3",
                                "vulnerable": True,
                            }],
                        }],
                    }],
                },
            }],
        }), encoding="utf-8")
        self.assertEqual(import_feed_file(str(nvd_path), db=self.db), 1)
        self.assertEqual(import_feed_file(str(nvd_path), db=self.db), 0)
        self.db.expire_all()
        nvd_row = self.db.query(CveRecord).filter(
            CveRecord.cve_id == "CVE-2024-90002").first()
        self.assertIsNotNone(nvd_row)
        self.assertEqual(nvd_row.vendor, "openssl")
        self.assertEqual(nvd_row.product, "openssl")
        self.assertEqual(nvd_row.version_start, "3.0.0")
        self.assertEqual(nvd_row.version_end, "3.0.3")
        self.assertEqual(nvd_row.severity, "HIGH")
        self.assertEqual(nvd_row.cvss, "8.8")
        self.assertEqual(nvd_row.source, "nvd")

    def test_parse_cve_bin_tool_json_tolerant(self):
        flat = [{
            "product": "busybox", "version": "1.36.1",
            "cve_number": "CVE-2024-91001", "severity": "HIGH",
        }, {
            "product": "busybox", "version": "1.36.1",
            "cve_number": "CVE-2024-91001", "severity": "HIGH",
        }]
        recs = _parse_cve_bin_tool_json(json.dumps(flat))
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0]["cve_id"], "CVE-2024-91001")
        self.assertEqual(recs[0]["product"], "busybox")
        self.assertEqual(recs[0]["version"], "1.36.1")
        self.assertEqual(recs[0]["severity"], "HIGH")

        nested = {
            "results": [{
                "package": {"name": "openssl", "version": "3.0.1"},
                "cves": [{"id": "CVE-2024-90002", "severity": "critical"}],
            }],
        }
        recs2 = _parse_cve_bin_tool_json(nested)
        self.assertEqual(len(recs2), 1)
        self.assertEqual(recs2[0]["cve_id"], "CVE-2024-90002")
        self.assertEqual(recs2[0]["product"], "openssl")
        self.assertEqual(recs2[0]["severity"], "CRITICAL")
        self.assertEqual(_parse_cve_bin_tool_json("not json"), [])

    # ------------------------------------------------------- Firmware helpers
    def _make_zip(self) -> Path:
        zpath = self.tmpdir / "firmware.zip"
        with zipfile.ZipFile(zpath, "w") as zf:
            zf.writestr("etc/config.conf", "update_url=http://fw.example.com/update.bin\n")
            zf.writestr("usr/bin/busybox", _elf32(8))
        return zpath

    def _make_fw_image(self):
        ir = identify_image(str(self._make_zip()), self.project, self.campaign)
        self.assertEqual(ir.get("status"), "IDENTIFIED", ir)
        er = extract_image(self.project, ir["id"], self.campaign)
        self.assertEqual(er.get("status"), "extracted", er)
        return ir["id"], er

    def test_binwalk_live_extract_unknown_format(self):
        blob = self.tmpdir / "firmware.bin"
        blob.write_bytes(b"FWHDR" + os.urandom(64))
        ir = identify_image(str(blob), self.project, self.campaign)
        self.assertEqual(ir.get("status"), "IDENTIFIED", ir)
        self.assertEqual(ir.get("format"), "unknown")

        calls = []

        def fake_run(argv, **kwargs):
            calls.append(list(argv))
            if argv and argv[0] == "binwalk":
                worker_file = argv[-1]
                worker_parent = argv[argv.index("-C") + 1]
                self.assertIn("--run-as=root", argv)
                self.assertEqual(worker_parent, worker_file.rsplit("/", 1)[0])
                host_file = _worker_to_host(worker_file)
                ext = host_file.parent / f"_{host_file.name}.extracted"
                (ext / "etc").mkdir(parents=True, exist_ok=True)
                (ext / "etc" / "passwd").write_text("root:x:0:0:root:/root:/bin/sh\n",
                                                    encoding="utf-8")
                (ext / "usr" / "bin").mkdir(parents=True, exist_ok=True)
                (ext / "usr" / "bin" / "busybox").write_bytes(_elf32(8))
                return {"ok": True, "returncode": 0, "stdout": "",
                        "stderr": "", "provider": "docker"}
            return {"ok": True, "returncode": 0, "stdout": "", "stderr": "",
                    "provider": "docker"}

        with patch("backend.tool_provisioner.ensure",
                   side_effect=lambda cap, **kw: {"status": "ready", "capability_id": cap}), \
             patch("backend.worker_exec.run", side_effect=fake_run):
            er = extract_image(self.project, ir["id"], self.campaign)

        self.assertEqual(er.get("status"), "extracted", er)
        self.assertIn("etc/passwd", er["files"])
        self.assertTrue(os.path.isfile(os.path.join(er["rootfs_path"], "etc", "passwd")))
        self.assertTrue(any(c[0] == "binwalk" for c in calls))
        self.db.expire_all()
        row = self.db.query(FirmwareImage).filter(FirmwareImage.id == ir["id"]).first()
        self.assertEqual(row.extraction_status, "extracted")

    def test_cve_bin_tool_live_scan_persists_findings(self):
        image_id, _er = self._make_fw_image()
        calls = []

        def fake_run(argv, **kwargs):
            calls.append(list(argv))
            if argv and argv[0] == "cve-bin-tool":
                out_worker = argv[argv.index("--output-file") + 1]
                out_host = _worker_to_host(out_worker)
                out_host.parent.mkdir(parents=True, exist_ok=True)
                out_host.write_text(json.dumps([{
                    "product": "busybox", "version": "1.36.1",
                    "cve_number": "CVE-2024-91001", "severity": "HIGH",
                }]), encoding="utf-8")
                return {"ok": True, "returncode": 0, "stdout": "",
                        "stderr": "", "provider": "docker"}
            return {"ok": True, "returncode": 0, "stdout": "", "stderr": "",
                    "provider": "docker"}

        with patch("backend.tool_provisioner.ensure",
                   side_effect=lambda cap, **kw: {"status": "ready", "capability_id": cap}), \
             patch("backend.worker_exec.run", side_effect=fake_run):
            res = cve_bin_tool_scan(
                self.project, image_id=image_id, campaign_id=self.campaign, db=self.db,
            )

        self.assertEqual(res.get("status"), "COMPLETED", res)
        self.assertEqual(res.get("scanned"), 1)
        self.assertEqual(len(res["records"]), 1)
        self.assertEqual(res["records"][0]["cve_id"], "CVE-2024-91001")
        self.assertTrue(any(c[0] == "cve-bin-tool" for c in calls))
        self.db.expire_all()
        cve_row = self.db.query(CveRecord).filter(
            CveRecord.cve_id == "CVE-2024-91001").first()
        self.assertIsNotNone(cve_row)
        self.assertEqual(cve_row.source, "cve-bin-tool")
        vuln = self.db.query(FirmwareVulnerability).filter(
            FirmwareVulnerability.project == self.project,
            FirmwareVulnerability.cve_id == "CVE-2024-91001",
        ).first()
        self.assertIsNotNone(vuln)
        self.assertEqual(vuln.source, "cve-bin-tool")
        self.assertEqual(vuln.component_name, "busybox")
        self.assertTrue(res["findings"], res)
        first = res["findings"][0]
        self.assertEqual(first["category"], "BUSYBOX_CVE")
        self.assertEqual(first["verdict"], "VERIFIED")
        finding = self.db.query(Finding).filter(Finding.id == first["finding_id"]).first()
        self.assertEqual(finding.verification_status, "VERIFIED_BY_ORACLE")
        self.assertTrue(verify_evidence(first["evidence_id"])["valid"])

    def test_emulate_fixture_and_role_update_cell(self):
        image_id, _er = self._make_fw_image()
        res = emulate_image(
            self.project, image_id=image_id, campaign_id=self.campaign,
            fixture={"emulated": True, "arch": "mips",
                     "output": "telnetd listening on 23\n/bin/sh shell ready"},
            db=self.db,
        )
        self.assertEqual(res.get("status"), "EMULATED", res)
        self.assertTrue(res["emulated"])
        self.assertEqual(res["arch"], "mips")
        self.assertEqual(res["category"], "DEBUG_INTERFACE")
        self.assertTrue(res["findings"])
        self.assertEqual(res["findings"][0]["verdict"], "VERIFIED")
        self.assertTrue(verify_evidence(res["evidence_id"])["valid"])
        self.db.expire_all()
        finding = self.db.query(Finding).filter(
            Finding.id == res["findings"][0]["finding_id"]).first()
        self.assertEqual(finding.verification_status, "VERIFIED_BY_ORACLE")
        cell = self.db.query(DomainCoverageCell).filter(
            DomainCoverageCell.project == self.project,
            DomainCoverageCell.domain == "FIRMWARE",
            DomainCoverageCell.category == "DEBUG_INTERFACE",
        ).first()
        self.assertIsNotNone(cell)
        self.assertEqual(cell.status, "EMULATED")

        role_res = asyncio.run(execute_role(
            "fw:emulate",
            {"image_id": image_id,
             "fixture": {"emulated": True, "output": "httpd service daemon started"}},
            self.project, self.campaign,
        ))
        self.assertEqual(role_res.get("status"), "EMULATED", role_res)
        self.assertEqual(role_res.get("category"), "CONFIG_SERVICE_AUDIT")
        self.assertEqual(role_res.get("role"), "fw:emulate")
        self.assertEqual(role_res["findings"][0]["verdict"], "VERIFIED")

    def test_emulate_live_qemu_and_offline_skip(self):
        rootfs = EVIDENCE_ROOT / self.project / self.campaign / "emul_root"
        (rootfs / "bin").mkdir(parents=True, exist_ok=True)
        (rootfs / "bin" / "busybox").write_bytes(_elf32(8))
        calls = []

        def fake_run(argv, **kwargs):
            calls.append(list(argv))
            if argv and argv[0] == "qemu-mips-static":
                return {"ok": True, "returncode": 0,
                        "stdout": "telnetd started on port 23\n",
                        "stderr": "", "provider": "docker"}
            return {"ok": True, "returncode": 0, "stdout": "", "stderr": "",
                    "provider": "docker"}

        with patch("backend.tool_provisioner.ensure",
                   side_effect=lambda cap, **kw: {"status": "ready", "capability_id": cap}), \
             patch("backend.worker_exec.run", side_effect=fake_run):
            res = emulate_image(
                self.project, campaign_id=self.campaign,
                rootfs=str(rootfs), db=self.db,
            )
        self.assertEqual(res.get("status"), "EMULATED", res)
        self.assertEqual(res.get("arch"), "mips")
        self.assertTrue(any(c[0] == "qemu-mips-static" for c in calls))
        qcmd = next(c for c in calls if c[0] == "qemu-mips-static")
        self.assertIn("-L", qcmd)
        self.assertTrue(qcmd[-1].endswith("/bin/busybox"))
        self.assertEqual(res["category"], "DEBUG_INTERFACE")
        self.assertEqual(res["findings"][0]["verdict"], "VERIFIED")

        # Offline without fixture -> SKIPPED_OFFLINE (role or direct)
        old_live = os.environ.get("PROXSYNTH_LIVE")
        try:
            os.environ["PROXSYNTH_LIVE"] = "0"
            off = emulate_image(
                self.project, image_id=res["image_id"], campaign_id=self.campaign,
                db=self.db,
            )
            self.assertEqual(off.get("status"), "SKIPPED_OFFLINE", off)
            role_off = asyncio.run(execute_role(
                "fw:emulate", {"image_id": res["image_id"]},
                self.project, self.campaign,
            ))
            self.assertEqual(role_off.get("status"), "SKIPPED_OFFLINE", role_off)
        finally:
            if old_live is None:
                os.environ.pop("PROXSYNTH_LIVE", None)
            else:
                os.environ["PROXSYNTH_LIVE"] = old_live


if __name__ == "__main__":
    unittest.main()
