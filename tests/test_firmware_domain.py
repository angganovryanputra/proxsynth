"""FIRMWARE domain pack tests: identify, extract, SBOM, secrets, audits, CVE, plan, scope."""

import asyncio
import json
import os
import struct
import tempfile
import unittest
import uuid
import zipfile
from pathlib import Path

from backend.database import (
    SessionLocal,
    CveRecord,
    DomainCoverageCell,
    Finding,
    FirmwareComponent,
    FirmwareImage,
    FirmwareSecret,
    FirmwareUpdate,
    FirmwareVulnerability,
    EvidenceRecord,
    init_db,
)
from backend.evidence_store import verify_evidence
from backend.scope_policy import upsert_scope
from backend.tool_provisioner import reset_cache
from backend.cve_correlator import (
    import_cves,
    load_cve_feed,
    match_components,
    version_in_range,
    _parse_version,
)
from backend.firmware_pipeline import (
    CATEGORIES,
    archive_extract_fallback,
    audit_firmware_offline,
    audit_init_and_debug,
    audit_secure_boot,
    audit_update_mechanism,
    build_plan,
    build_sbom,
    checksec_fallback,
    execute_role,
    extract_image,
    identify_image,
    magic_identify,
    scan_secrets,
    to_cyclonedx,
)
import backend.oracles.firmware_oracle  # noqa: F401 - ensure registration


def _minimal_elf64(e_type=3, machine=62, hardening=True):
    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    phnum = 2 if hardening else 0
    phoff = 64 if hardening else 0
    header = e_ident + struct.pack(
        "<HHIQQQIHHHHHH", e_type, machine, 1, 0, phoff, 0, 0, 64, 56, phnum, 0, 0, 0
    )
    phs = b""
    if hardening:
        # PT_GNU_STACK (non-exec), PT_GNU_RELRO
        phs += struct.pack("<IIQQQQQQ", 0x6474E551, 6, 0, 0, 0, 0, 0, 16)
        phs += struct.pack("<IIQQQQQQ", 0x6474E552, 4, 0, 0, 0, 0, 0, 1)
    return header + phs + b"BusyBox v1.36.1 (2023)\x00__stack_chk_fail\x00BIND_NOW\x00"


FIXTURE_FILES = {
    "etc/passwd": "root:x:0:0:root:/root:/bin/sh\nadmin:admin\n",
    "etc/shadow": "root:$6$saltsalt$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:19000:0:99999:7:::\n",
    "etc/init.d/rcS": "#!/bin/sh\ntelnetd -l /bin/sh\n",
    "etc/config.conf": (
        "wifi_psk=SuperSecretWifi\n"
        "api_key=AKIAIOSFODNN7EXAMPLE\n"
        "update_url=http://fw.example.com/update.bin\n"
    ),
    "etc/busybox.conf": "BusyBox v1.36.1\n",
    "usr/bin/busybox": _minimal_elf64(),
    "etc/ssl/key.pem": (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n"
        "KUpRKfFLfRYC9AIKjbJTWit+CqvjWYzvQwECAwEAAQJB\n"
        "-----END RSA PRIVATE KEY-----\n"
    ),
}


class TestFirmwareDomain(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        init_db()

    def setUp(self):
        os.environ["PROXSYNTH_TOOL_PROVIDER"] = "mock"
        os.environ.pop("PROXSYNTH_LIVE", None)
        reset_cache()
        self.project = f"test_fw_{uuid.uuid4().hex[:10]}"
        self.campaign = f"camp_{uuid.uuid4().hex[:8]}"
        self.tmp = tempfile.TemporaryDirectory()
        self.zip_path = os.path.join(self.tmp.name, "firmware.zip")
        with zipfile.ZipFile(self.zip_path, "w") as zf:
            for rel, content in FIXTURE_FILES.items():
                zf.writestr(rel, content)
        self.db = SessionLocal()

    def tearDown(self):
        self.db.expire_all()
        try:
            from backend.database import (
                FirmwareImage, FirmwareComponent, FirmwareVulnerability,
                FirmwareSecret, FirmwareUpdate, EvidenceRecord, Finding,
                DomainCoverageCell, EngagementScope,
            )
            for proj in (self.project, self.project + "_role"):
                ev_ids = [r[0] for r in self.db.query(EvidenceRecord.evidence_id).filter(
                    EvidenceRecord.project == proj).all()]
                if ev_ids:
                    self.db.query(Finding).filter(Finding.evidence_id.in_(ev_ids)).delete(
                        synchronize_session=False)
                self.db.query(EvidenceRecord).filter(
                    EvidenceRecord.project == proj).delete(synchronize_session=False)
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
            self.db.commit()
        except Exception:
            self.db.rollback()
        finally:
            self.db.close()
            try:
                self.tmp.cleanup()
            except Exception:
                pass

    # ------------------------------------------------------------------
    def _identify_and_extract(self):
        ir = identify_image(self.zip_path, self.project, self.campaign)
        self.assertEqual(ir.get("status"), "IDENTIFIED", ir)
        er = extract_image(self.project, ir["id"], self.campaign)
        self.assertEqual(er.get("status"), "extracted", er)
        return ir, er

    # ------------------------------------------------------------------
    def test_magic_identify_zip(self):
        info = magic_identify(self.zip_path)
        self.assertEqual(info["format"], "zip")
        self.assertEqual(len(info["sha256"]), 64)
        self.assertGreater(info["size"], 0)
        self.assertEqual(info["filename"], "firmware.zip")
        self.assertGreaterEqual(info["entropy"], 0.0)
        self.assertLessEqual(info["entropy"], 8.0)

    def test_checksec_fallback_minimal_elf(self):
        elf_path = os.path.join(self.tmp.name, "busybox.elf")
        with open(elf_path, "wb") as fh:
            fh.write(_minimal_elf64())
        res = checksec_fallback(elf_path)
        self.assertEqual(set(res.keys()), {"nx", "pie", "canary", "relro"})
        self.assertTrue(res["nx"])
        self.assertTrue(res["pie"])
        self.assertTrue(res["canary"])
        self.assertEqual(res["relro"], "full")
        # error handling
        bad = checksec_fallback(os.path.join(self.tmp.name, "missing.elf"))
        self.assertEqual(set(bad.keys()), {"nx", "pie", "canary", "relro"})

    def test_archive_extract_blocks_traversal(self):
        evil = os.path.join(self.tmp.name, "evil.zip")
        with zipfile.ZipFile(evil, "w") as zf:
            zf.writestr("../../escape.txt", "nope")
            zf.writestr("etc/ok.txt", "ok")
        dest = os.path.join(self.tmp.name, "out")
        files = archive_extract_fallback(evil, dest)
        self.assertIn("etc/ok.txt", files)
        self.assertNotIn("../../escape.txt", files)
        self.assertFalse(os.path.exists(os.path.join(self.tmp.name, "escape.txt")))

    def test_identify_extract_sbom(self):
        ir, er = self._identify_and_extract()
        self.assertTrue(ir.get("evidence_id"))
        self.assertIn("etc/passwd", er["files"])
        self.assertTrue(os.path.isdir(er["rootfs_path"]))
        image = self.db.query(FirmwareImage).filter(FirmwareImage.id == ir["id"]).first()
        self.assertIsNotNone(image)
        self.assertEqual(image.extraction_status, "extracted")
        self.assertTrue(image.rootfs_path)

        sbom = build_sbom(self.project, ir["id"], self.campaign)
        self.assertGreater(sbom["components"], 0)
        self.assertIn("package", sbom["by_type"])

        rows = self.db.query(FirmwareComponent).filter(
            FirmwareComponent.project == self.project,
            FirmwareComponent.image_id == ir["id"],
        ).all()
        bb = [r for r in rows if r.name == "busybox" and r.version == "1.36.1"]
        self.assertTrue(bb)
        self.assertTrue(any(r.type == "package" for r in bb))
        self.assertTrue(any(r.type == "binary" and r.path == "usr/bin/busybox" for r in bb))
        self.assertTrue(all(r.cpe.startswith("cpe:2.3:a:") for r in rows if r.cpe))

        # idempotent rebuild does not duplicate components
        sbom2 = build_sbom(self.project, ir["id"], self.campaign)
        self.assertEqual(sbom2["components"], sbom["components"])

        cdx = to_cyclonedx(self.project, ir["id"])
        self.assertEqual(cdx["bomFormat"], "CycloneDX")
        self.assertEqual(cdx["specVersion"], "1.5")
        self.assertTrue(any(c["name"] == "busybox" for c in cdx["components"]))

    def test_scan_secrets_redacted_and_verified(self):
        ir, _er = self._identify_and_extract()
        res = scan_secrets(self.project, ir["id"], self.campaign)
        self.assertGreaterEqual(res["secrets"], 3)
        rows = self.db.query(FirmwareSecret).filter(
            FirmwareSecret.project == self.project,
            FirmwareSecret.image_id == ir["id"],
        ).all()
        kinds = {r.kind for r in rows}
        self.assertIn("private_key", kinds)
        self.assertIn("wifi_psk", kinds)
        self.assertIn("api_key", kinds)
        raw_secrets = ("SuperSecretWifi", "AKIAIOSFODNN7EXAMPLE")
        for r in rows:
            for secret in raw_secrets:
                self.assertNotIn(secret, r.redacted_value or "")
            self.assertTrue(r.value_hash and len(r.value_hash) == 64)
            self.assertTrue(r.redacted_value)
            self.assertTrue(verify_evidence(r.evidence_id, db=self.db)["valid"])

        findings = self.db.query(Finding).filter(
            Finding.platform == "FIRMWARE",
            Finding.category.in_(["PRIVATE_KEY", "HARDCODED_CREDS"]),
        ).filter(Finding.evidence_id.in_([r.evidence_id for r in rows])).all()
        cats = {f.category for f in findings}
        self.assertIn("PRIVATE_KEY", cats)
        self.assertIn("HARDCODED_CREDS", cats)
        for f in findings:
            self.assertEqual(f.verification_status, "VERIFIED_BY_ORACLE", f.title)
            self.assertIn("ORACLE", (f.oracle_name or "").upper())

        # stored evidence must not leak raw secrets
        for r in rows:
            ev = self.db.query(EvidenceRecord).filter(
                EvidenceRecord.evidence_id == r.evidence_id).first()
            self.assertIsNotNone(ev)
            for secret in raw_secrets:
                self.assertNotIn(secret, (ev.raw_excerpt or ""))
                self.assertNotIn(secret, (ev.summary_json or ""))

    def test_audit_update_and_debug_and_secure_boot(self):
        ir, _er = self._identify_and_extract()
        upd = audit_update_mechanism(self.project, ir["id"], self.campaign)
        self.assertTrue(upd["findings"], upd)
        self.assertEqual(upd["findings"][0]["category"], "UPDATE_MECHANISM")
        self.assertEqual(upd["findings"][0]["verdict"], "VERIFIED")
        ur = self.db.query(FirmwareUpdate).filter(
            FirmwareUpdate.project == self.project,
            FirmwareUpdate.image_id == ir["id"],
        ).first()
        self.assertIsNotNone(ur)
        self.assertEqual(ur.transport, "http")
        self.assertEqual(ur.url, "http://fw.example.com/update.bin")
        f = self.db.query(Finding).filter(Finding.id == upd["findings"][0]["finding_id"]).first()
        self.assertEqual(f.verification_status, "VERIFIED_BY_ORACLE")

        dbg = audit_init_and_debug(self.project, ir["id"], self.campaign)
        self.assertTrue(dbg["findings"], dbg)
        self.assertTrue(all(x["category"] == "DEBUG_INTERFACE" for x in dbg["findings"]))
        self.assertTrue(all(x["verdict"] == "VERIFIED" for x in dbg["findings"]))
        f2 = self.db.query(Finding).filter(Finding.id == dbg["findings"][0]["finding_id"]).first()
        self.assertEqual(f2.verification_status, "VERIFIED_BY_ORACLE")

        sb = audit_secure_boot(self.project, ir["id"], self.campaign)
        self.assertFalse(sb["secure_boot"])
        self.assertTrue(sb["findings"])
        self.assertEqual(sb["findings"][0]["verdict"], "VERIFIED")

    def test_cve_correlator_and_role(self):
        ir, _er = self._identify_and_extract()
        build_sbom(self.project, ir["id"], self.campaign)

        # deterministic version helpers
        self.assertEqual(_parse_version("1.2.3"), (1, 2, 3))
        self.assertTrue(version_in_range("1.36.1", "1.0", "1.36.2"))
        self.assertFalse(version_in_range("1.36.3", "1.0", "1.36.2"))
        self.assertTrue(version_in_range("2.0", "", ""))

        feed = [{
            "cve_id": "CVE-2023-0001", "vendor": "busybox", "product": "busybox",
            "version_start": "1.0", "version_end": "1.36.2", "severity": "HIGH",
            "summary": "BusyBox test CVE",
        }]
        self.db.query(CveRecord).filter(CveRecord.cve_id == "CVE-2023-0001").delete()
        self.db.commit()
        self.assertEqual(load_cve_feed(feed)[0]["cve_id"], "CVE-2023-0001")
        inserted = import_cves(feed)
        self.assertEqual(inserted, 1)
        self.assertEqual(import_cves(feed), 0)  # no duplicates

        vulns = match_components(self.project, image_id=ir["id"])
        self.assertTrue(any(v["cve_id"] == "CVE-2023-0001" for v in vulns), vulns)
        # deduplicated per image + component name + CVE
        self.assertEqual(sum(1 for v in vulns if v["cve_id"] == "CVE-2023-0001"), 1)
        fv = self.db.query(FirmwareVulnerability).filter(
            FirmwareVulnerability.project == self.project,
            FirmwareVulnerability.cve_id == "CVE-2023-0001",
        ).all()
        self.assertTrue(fv)

        res = asyncio.run(execute_role(
            "fw:cve_correlate", {"image_id": ir["id"]}, self.project, self.campaign
        ))
        self.assertEqual(res.get("status"), "COMPLETED", res)
        self.assertTrue(res["findings"], res)
        first = res["findings"][0]
        self.assertIn(first["category"], ("BUSYBOX_CVE", "OUTDATED_COMPONENT_CVE"))
        self.assertEqual(first["category"], "BUSYBOX_CVE")
        self.assertEqual(first["verdict"], "VERIFIED")
        f = self.db.query(Finding).filter(Finding.id == first["finding_id"]).first()
        self.assertEqual(f.verification_status, "VERIFIED_BY_ORACLE")

        emu = asyncio.run(execute_role("fw:emulate", {"image_id": ir["id"]}, self.project, self.campaign))
        self.assertEqual(emu.get("status"), "SKIPPED_OFFLINE")

    def test_build_plan_cells_and_scope(self):
        specs = build_plan(self.project, self.campaign, self.zip_path)
        roles = [s["role"] for s in specs]
        self.assertEqual(len(specs), 8)
        self.assertEqual(
            set(roles),
            {"fw:identify", "fw:extract", "fw:sbom", "fw:secrets",
             "fw:update_audit", "fw:debug_audit", "fw:cve_correlate", "fw:emulate"},
        )
        self.assertEqual(len({s["dedupe_key"] for s in specs}), 8)
        cells = self.db.query(DomainCoverageCell).filter(
            DomainCoverageCell.project == self.project,
            DomainCoverageCell.domain == "FIRMWARE",
            DomainCoverageCell.target_kind == "image",
        ).all()
        self.assertEqual(len(cells), 12)
        self.assertEqual({c.category for c in cells}, set(CATEGORIES))
        self.assertTrue(all(c.target_id for c in cells))

        # scope enforcement: hash not allowlisted -> OUT_OF_SCOPE
        upsert_scope(self.project, allowed_firmware_hashes=["deadbeef"])
        out = identify_image(self.zip_path, self.project, self.campaign)
        self.assertEqual(out.get("status"), "OUT_OF_SCOPE")
        self.assertFalse(out.get("allowed", True))
        self.assertIn("OUT_OF_SCOPE", str(out))

    def test_audit_firmware_offline_fixture(self):
        # Ensure no lingering global CVE feed affects this project's cell status.
        self.db.query(CveRecord).filter(CveRecord.cve_id == "CVE-2023-0001").delete()
        self.db.commit()
        res = audit_firmware_offline(
            self.project, path_or_dir="fixture.bin", campaign_id=self.campaign,
            fixture_files=FIXTURE_FILES,
        )
        self.assertEqual(res.get("status"), "COMPLETED", res)
        self.assertEqual(len(res["cells"]), 12)
        self.assertEqual(res["cells"]["HARDCODED_CREDS"]["status"], "VULNERABLE")
        self.assertEqual(res["cells"]["PRIVATE_KEY"]["status"], "VULNERABLE")
        self.assertEqual(res["cells"]["UPDATE_MECHANISM"]["status"], "VULNERABLE")
        self.assertEqual(res["cells"]["DEBUG_INTERFACE"]["status"], "VULNERABLE")
        self.assertEqual(res["cells"]["SECURE_BOOT"]["status"], "VULNERABLE")
        self.assertEqual(res["cells"]["BUSYBOX_CVE"]["status"], "TESTED")

        cells = self.db.query(DomainCoverageCell).filter(
            DomainCoverageCell.project == self.project,
            DomainCoverageCell.domain == "FIRMWARE",
        ).all()
        self.assertEqual(len(cells), 12)
        self.assertTrue(any(c.status == "VULNERABLE" for c in cells))

        # direct fixture role also works (separate project to avoid dedupe with pipeline run)
        role_project = self.project + "_role"
        role_res = asyncio.run(execute_role(
            "fw:secrets", {"fixture_files": FIXTURE_FILES}, role_project, self.campaign
        ))
        self.assertEqual(role_res.get("status"), "COMPLETED")
        self.assertGreaterEqual(role_res.get("secrets", 0), 1)


if __name__ == "__main__":
    unittest.main()
