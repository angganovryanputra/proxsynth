"""Tests for OT live-protocol helpers, probes, default credentials and extended roles."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shutil
import socket
import struct
import unittest
import uuid

from backend.database import (
    SessionLocal,
    init_db,
    Finding,
    EvidenceRecord,
    OTDevice,
    OTEndpoint,
    OTPointMap,
    OTFlow,
    DomainCoverageCell,
    EngagementScope,
    ProtocolExchange,
    CveRecord,
)
from backend import scope_policy
from backend.evidence_store import EVIDENCE_ROOT, verify_evidence
from backend.oracles.registry import verify_finding
from backend.tool_provisioner import reset_cache
from backend.domain_ot import (
    build_s7_iso_cotp_cr,
    probe_s7,
    build_dnp3_link_status_request,
    parse_dnp3_link_status,
    probe_dnp3,
    build_bacnet_whois,
    parse_bacnet_iam,
    probe_bacnet,
    build_enip_list_identity,
    parse_enip_list_identity,
    probe_enip,
    build_opcua_hello,
    parse_opcua_ack,
    probe_opcua,
    check_default_creds,
    audit_device,
    execute_role,
)


def _bacnet_iam_bytes() -> bytes:
    oid = (8 << 22) | 1234  # device object type 8, instance 1234
    apdu = (
        bytes([0x10, 0x00])  # unconfirmed-request, I-Am
        + bytes([0xC4])
        + oid.to_bytes(4, "big")
        + bytes([0x22, 0x01, 0xE0])  # max APDU 480
        + bytes([0x91, 0x03])        # segmentation supported
        + bytes([0x22, 0x00, 0x08])  # vendor id 8
    )
    body = bytes([0x01, 0x00]) + apdu  # NPDU version 1, control 0
    bvlc = bytes([0x81, 0x0A]) + struct.pack(">H", 4 + len(body))
    return bvlc + body


def _enip_identity_bytes() -> bytes:
    item = bytearray()
    item += struct.pack("<H", 1)  # encapsulation protocol version
    item += bytes([0x02, 0x00, 0xAF, 0x12]) + socket.inet_aton("10.0.0.5") + b"\x00" * 8
    item += struct.pack("<HHH", 8, 14, 0x1234)  # vendor, device type, product code
    item += bytes([21, 11])                     # revision major/minor
    item += struct.pack("<H", 0)                # status
    item += struct.pack("<I", 0xDEADBEEF)       # serial
    name = b"CompactLogix"
    item += bytes([len(name)]) + name + bytes([1])
    cpf = struct.pack("<H", 1) + struct.pack("<HH", 0x000C, len(item)) + bytes(item)
    header = struct.pack("<HHII8sI", 0x0063, len(cpf), 0, 0, b"ctx12345", 0)
    return header + cpf


class TestOTLiveProtocols(unittest.TestCase):
    def setUp(self):
        self._saved_env = {k: os.environ.get(k) for k in (
            "PROXSYNTH_TOOL_PROVIDER", "PROXSYNTH_OT_LIVE", "PROXSYNTH_LIVE", "PROXSYNTH_EVIDENCE_DIR")}
        init_db()
        self.db = SessionLocal()
        self.project = f"test_ot_live_{self._testMethodName}_{uuid.uuid4().hex[:6]}".lower()
        self._projects = [self.project]
        self._cve_ids = []
        os.environ["PROXSYNTH_TOOL_PROVIDER"] = "mock"
        os.environ["PROXSYNTH_OT_LIVE"] = "0"
        os.environ["PROXSYNTH_LIVE"] = "0"
        os.environ.pop("PROXSYNTH_EVIDENCE_DIR", None)
        reset_cache()

    def tearDown(self):
        self.db.expire_all()
        for k, v in getattr(self, "_saved_env", {}).items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        reset_cache()
        try:
            for proj in set(self._projects):
                ev_ids = [r.evidence_id for r in self.db.query(EvidenceRecord).filter(
                    EvidenceRecord.project == proj).all()]
                if ev_ids:
                    self.db.query(Finding).filter(Finding.evidence_id.in_(ev_ids)).delete(
                        synchronize_session=False)
                    self.db.query(EvidenceRecord).filter(
                        EvidenceRecord.evidence_id.in_(ev_ids)).delete(synchronize_session=False)
                self.db.query(ProtocolExchange).filter(
                    ProtocolExchange.project == proj).delete(synchronize_session=False)
                self.db.query(OTPointMap).filter(OTPointMap.project == proj).delete(
                    synchronize_session=False)
                self.db.query(OTFlow).filter(OTFlow.project == proj).delete(
                    synchronize_session=False)
                self.db.query(OTEndpoint).filter(OTEndpoint.project == proj).delete(
                    synchronize_session=False)
                self.db.query(OTDevice).filter(OTDevice.project == proj).delete(
                    synchronize_session=False)
                self.db.query(DomainCoverageCell).filter(
                    DomainCoverageCell.project == proj).delete(synchronize_session=False)
                self.db.query(EngagementScope).filter(
                    EngagementScope.project == proj).delete(synchronize_session=False)
            for cid in set(self._cve_ids):
                self.db.query(CveRecord).filter(CveRecord.cve_id == cid).delete(
                    synchronize_session=False)
            self.db.commit()
        except Exception:
            self.db.rollback()
        finally:
            self.db.close()
        for proj in set(self._projects):
            shutil.rmtree(EVIDENCE_ROOT / proj, ignore_errors=True)

    # ------------------------------------------------------------ Builders
    def test_builders_and_parsers(self):
        s7 = build_s7_iso_cotp_cr()
        self.assertEqual(len(s7), 22)
        self.assertEqual(s7[:4], b"\x03\x00\x00\x16")
        self.assertEqual(s7[4], 0x11)
        self.assertEqual(s7[5], 0xE0)

        dnp3 = build_dnp3_link_status_request()
        self.assertEqual(len(dnp3), 10)
        self.assertEqual(dnp3[:8], bytes.fromhex("056405C900000100"))
        parsed_dnp3 = parse_dnp3_link_status(dnp3)
        self.assertTrue(parsed_dnp3["ok"])
        self.assertTrue(parsed_dnp3["crc_ok"])
        self.assertEqual(parsed_dnp3["function_code"], 9)

        whois = build_bacnet_whois()
        self.assertEqual(whois, bytes.fromhex("810A000801001008"))
        self.assertEqual(len(whois), 8)
        iam = parse_bacnet_iam(_bacnet_iam_bytes())
        self.assertTrue(iam["ok"])
        self.assertEqual(iam["object_instance"], 1234)
        self.assertEqual(iam["device_id"], "BACnet Device 1234")
        self.assertEqual(iam["max_apdu"], 480)
        self.assertEqual(iam["vendor_id"], 8)

        enip = build_enip_list_identity()
        self.assertEqual(len(enip), 24)
        self.assertEqual(enip[:2], b"\x63\x00")
        self.assertEqual(struct.unpack("<I", enip[16:20])[0], 0)
        parsed_enip = parse_enip_list_identity(_enip_identity_bytes())
        self.assertTrue(parsed_enip["ok"])
        self.assertEqual(parsed_enip["vendor_id"], 8)
        self.assertEqual(parsed_enip["device_type"], 14)
        self.assertEqual(parsed_enip["product_code"], 0x1234)
        self.assertEqual(parsed_enip["revision"], "21.11")
        self.assertEqual(parsed_enip["product_name"], "CompactLogix")
        self.assertEqual(parsed_enip["serial"], 0xDEADBEEF)

        hello = build_opcua_hello("opc.tcp://10.0.0.5:4840")
        self.assertEqual(hello[:4], b"HELF")
        self.assertEqual(struct.unpack("<I", hello[4:8])[0], len(hello))
        ack = b"ACKF" + struct.pack("<I", 28) + struct.pack("<III", 0, 65536, 65536) + b"\x00" * 8
        self.assertTrue(parse_opcua_ack(ack)["ok"])

    # ------------------------------------------------------------- Probes
    def test_fixture_probes_verified(self):
        cases = [
            ("s7", probe_s7, 102,
             {"ok": True, "device_id": "Siemens S7-1200", "firmware_version": "4.1",
              "module_type": "CPU 1214C", "order_number": "6ES7 214-1AG40-0XB0",
              "serial": "S1", "cves": ["CVE-2020-1234"]},
             {"IDENTIFICATION_EXPOSURE", "PLAINTEXT_PROTOCOL", "FIRMWARE_VERSION_CVE"}),
            ("dnp3", probe_dnp3, 20000,
             {"ok": True, "link_status": "online", "master": "10.50.0.2",
              "outstation": "10.50.0.3", "default_creds": True},
             {"IDENTIFICATION_EXPOSURE", "PLAINTEXT_PROTOCOL", "DEFAULT_CREDS"}),
            ("bacnet", probe_bacnet, 47808,
             {"ok": True, "device_id": "BACnet Device 1234", "vendor": "Acme",
              "model": "B-1", "unauth_read": True},
             {"IDENTIFICATION_EXPOSURE", "UNAUTH_READ", "PLAINTEXT_PROTOCOL"}),
            ("enip", probe_enip, 44818,
             {"ok": True, "vendor_id": 8, "product_name": "CompactLogix",
              "revision": "21.11", "device_type": "PLC", "unauth_read": True},
             {"IDENTIFICATION_EXPOSURE", "UNAUTH_READ", "PLAINTEXT_PROTOCOL"}),
            ("opcua", probe_opcua, 4840,
             {"ok": True, "endpoints": ["opc.tcp://10.50.0.5:4840"],
              "browse_count": 3, "security": "None", "unauth_read": True},
             {"IDENTIFICATION_EXPOSURE", "UNAUTH_READ", "PLAINTEXT_PROTOCOL"}),
        ]
        for idx, (name, fn, port, fixture, expected) in enumerate(cases):
            host = f"10.50.0.{10 + idx}"
            res = fn(self.project, host, port=port, fixture=fixture)
            self.assertEqual(res["status"], "DONE", f"{name}: {res}")
            ev_id = res["evidence_id"]
            self.assertTrue(ev_id, name)
            self.assertTrue(verify_evidence(ev_id)["valid"], name)
            cats = {f["category"] for f in res["findings"]}
            self.assertEqual(cats, expected, name)
            for f in res["findings"]:
                self.assertEqual(f.get("verdict"), "VERIFIED", f"{name}: {f}")

            self.db.expire_all()
            rows = self.db.query(Finding).filter(Finding.evidence_id == ev_id).all()
            self.assertTrue(rows, name)
            for row in rows:
                v = verify_finding(finding_id=row.id)
                self.assertEqual(v["verdict"], "VERIFIED", f"{name}: {row.category} {v}")
                self.assertEqual(v["oracle_name"], f"OT_{row.category}_ORACLE")
            dev = self.db.query(OTDevice).filter(
                OTDevice.project == self.project, OTDevice.ip == host).first()
            self.assertIsNotNone(dev, name)
            ep = self.db.query(OTEndpoint).filter(
                OTEndpoint.project == self.project, OTEndpoint.ip == host,
                OTEndpoint.port == port).first()
            self.assertIsNotNone(ep, name)
            cells = self.db.query(DomainCoverageCell).filter(
                DomainCoverageCell.project == self.project, DomainCoverageCell.domain == "OT",
                DomainCoverageCell.target_id == host).all()
            self.assertEqual(len(cells), 11, name)
            by_cat = {c.category: c for c in cells}
            for cat in expected:
                self.assertEqual(by_cat[cat].status, "VULNERABLE", f"{name}: {cat}")

    def test_probe_s7_matches_cve_record(self):
        rec = CveRecord(cve_id="CVE-2020-9999", vendor="Siemens", product="S7-1200",
                        severity="HIGH", summary="test S7 CVE")
        self.db.add(rec)
        self.db.commit()
        self._cve_ids.append("CVE-2020-9999")
        try:
            res = probe_s7(self.project, "10.50.0.60", port=102,
                           fixture={"ok": True, "device_id": "Siemens S7-1200",
                                    "firmware_version": "4.1"})
            self.assertEqual(res["status"], "DONE")
            cats = {f["category"] for f in res["findings"]}
            self.assertIn("FIRMWARE_VERSION_CVE", cats)
            for f in res["findings"]:
                self.assertEqual(f.get("verdict"), "VERIFIED", f)
        finally:
            self.db.query(CveRecord).filter(CveRecord.cve_id == "CVE-2020-9999").delete(
                synchronize_session=False)
            self.db.commit()

    def test_probes_scope_blocked(self):
        scope_policy.upsert_scope(self.project, allowed_ot_endpoints=["10.99.0.1:502"])
        before_ev = self.db.query(EvidenceRecord).filter(
            EvidenceRecord.project == self.project).count()
        blocked = [
            (probe_s7, 102, {"ok": True, "device_id": "X"}),
            (probe_dnp3, 20000, {"ok": True, "link_status": "online"}),
            (probe_bacnet, 47808, {"ok": True, "device_id": "BACnet Device 1"}),
            (probe_enip, 44818, {"ok": True, "product_name": "PLC"}),
            (probe_opcua, 4840, {"ok": True, "device_id": "OPC UA Server"}),
        ]
        for fn, port, fixture in blocked:
            res = fn(self.project, "10.99.0.9", port=port, fixture=fixture)
            self.assertEqual(res["status"], "OUT_OF_SCOPE", fn.__name__)
            self.assertEqual(res["evidence_id"], "")
            self.assertEqual(res["findings"], [])
        creds = check_default_creds(self.project, "10.99.0.9", port=80,
                                    fixture={"ok": True, "default_creds": True})
        self.assertEqual(creds["status"], "OUT_OF_SCOPE")
        after_ev = self.db.query(EvidenceRecord).filter(
            EvidenceRecord.project == self.project).count()
        self.assertEqual(before_ev, after_ev)
        self.assertEqual(self.db.query(OTDevice).filter(
            OTDevice.project == self.project).count(), 0)

    def test_probes_offline_skipped(self):
        os.environ["PROXSYNTH_OT_LIVE"] = "0"
        os.environ["PROXSYNTH_LIVE"] = "0"
        for fn, port in ((probe_s7, 102), (probe_dnp3, 20000),
                         (probe_bacnet, 47808), (probe_enip, 44818),
                         (probe_opcua, 4840)):
            res = fn(self.project, "10.50.0.99", port=port, fixture=None)
            self.assertEqual(res["status"], "SKIPPED_OFFLINE", fn.__name__)
            self.assertEqual(res["evidence_id"], "")
            self.assertEqual(res["findings"], [])
        creds = check_default_creds(self.project, "10.50.0.99", fixture=None)
        self.assertEqual(creds["status"], "SKIPPED_OFFLINE")
        self.assertEqual(creds["evidence_id"], "")

    # -------------------------------------------------- Default credentials
    def test_check_default_creds_fixture_redacts_password(self):
        raw_password = "S3cr3tRawPass!"
        res = check_default_creds(
            self.project, "10.50.0.20", port=80, scheme="http",
            fixture={"ok": True, "default_creds": True, "username": "admin",
                     "password": raw_password},
            vendor="siemens",
        )
        self.assertEqual(res["status"], "DONE")
        self.assertTrue(res["default_creds"])
        self.assertEqual(res["username"], "admin")
        expected_prefix = hashlib.sha256(raw_password.encode()).hexdigest()[:12]
        self.assertEqual(res["password_sha256_prefix"], expected_prefix)
        self.assertEqual({f["category"] for f in res["findings"]}, {"DEFAULT_CREDS"})
        for f in res["findings"]:
            self.assertEqual(f.get("verdict"), "VERIFIED")

        self.db.expire_all()
        ev = self.db.query(EvidenceRecord).filter(
            EvidenceRecord.evidence_id == res["evidence_id"]).first()
        self.assertIsNotNone(ev)
        self.assertNotIn(raw_password, ev.summary_json or "")
        self.assertNotIn(raw_password, ev.raw_excerpt or "")
        try:
            with open(ev.path, "r", encoding="utf-8") as fh:
                content = fh.read()
            self.assertNotIn(raw_password, content)
        except OSError:
            pass
        rows = self.db.query(Finding).filter(Finding.evidence_id == ev.evidence_id).all()
        self.assertTrue(rows)
        for row in rows:
            self.assertEqual(verify_finding(finding_id=row.id)["verdict"], "VERIFIED")
        cell = self.db.query(DomainCoverageCell).filter(
            DomainCoverageCell.project == self.project, DomainCoverageCell.domain == "OT",
            DomainCoverageCell.target_id == "10.50.0.20",
            DomainCoverageCell.category == "DEFAULT_CREDS").first()
        self.assertIsNotNone(cell)
        self.assertEqual(cell.status, "VULNERABLE")

    # -------------------------------------------------------- Roles / audit
    def test_execute_role_protocol_ident_s7_fixture(self):
        res = asyncio.run(execute_role(
            "ot:protocol_ident",
            {"host": "10.50.0.30", "protocol": "s7",
             "fixture": {"ok": True, "device_id": "Siemens S7-1200",
                         "firmware_version": "4.1", "module_type": "CPU 1214C"}},
            self.project, "camp-ot-role",
        ))
        self.assertEqual(res["status"], "DONE")
        self.assertEqual(res["role"], "ot:protocol_ident")
        cats = {f["category"] for f in res["findings"]}
        self.assertIn("IDENTIFICATION_EXPOSURE", cats)
        self.assertIn("PLAINTEXT_PROTOCOL", cats)
        self.assertTrue(res["evidence_id"])
        for f in res["findings"]:
            self.assertEqual(f.get("verdict"), "VERIFIED", f)

    def test_execute_role_protocol_ident_nested_fixtures(self):
        res = asyncio.run(execute_role(
            "ot:protocol_ident",
            {"host": "10.50.0.31", "fixture": {
                "modbus": {"device_id": "Schneider TM241", "registers": {0: 5},
                           "unauth_read": True},
                "bacnet": {"ok": True, "device_id": "BACnet Device 9",
                           "unauth_read": True},
            }},
            self.project, "camp-ot-role2",
        ))
        self.assertEqual(res["status"], "DONE")
        self.assertEqual(res["role"], "ot:protocol_ident")
        cats = {f["category"] for f in res["findings"]}
        self.assertIn("UNAUTH_READ", cats)
        self.assertIn("IDENTIFICATION_EXPOSURE", cats)
        self.assertIn("modbus", res.get("probes", {}))
        self.assertIn("bacnet", res.get("probes", {}))
        for f in res["findings"]:
            self.assertEqual(f.get("verdict"), "VERIFIED", f)

    def test_audit_device_extended_protocol_fixtures(self):
        host = "10.50.0.40"
        fixture = {
            "device_id": "Siemens S7-1200",
            "firmware_version": "4.1",
            "vendor": "Siemens",
            "registers": {0: 11},
            "unauth_read": True,
            "default_creds": True,
            "s7": {"ok": True, "device_id": "Siemens S7-1200",
                   "firmware_version": "4.1", "module_type": "CPU 1214C"},
            "bacnet": {"ok": True, "device_id": "BACnet Device 1234",
                       "vendor": "Acme", "unauth_read": True},
            "default_creds_http": {"ok": True, "default_creds": True,
                                   "username": "admin",
                                   "password": "S3cr3tRawPass!"},
        }
        res = audit_device(self.project, host, port=502, fixture=fixture)
        self.assertEqual(res["status"], "DONE")
        cats = {f["category"] for f in res["findings"]}
        for cat in ("IDENTIFICATION_EXPOSURE", "UNAUTH_READ", "PLAINTEXT_PROTOCOL",
                    "DEFAULT_CREDS"):
            self.assertIn(cat, cats)
        for f in res["findings"]:
            self.assertEqual(f.get("verdict"), "VERIFIED", f)
        self.db.expire_all()
        evs = self.db.query(EvidenceRecord).filter(
            EvidenceRecord.project == self.project).all()
        for ev in evs:
            self.assertNotIn("S3cr3tRawPass!", ev.summary_json or "")
            self.assertNotIn("S3cr3tRawPass!", ev.raw_excerpt or "")

    def test_execute_role_read_audit_with_http_creds(self):
        res = asyncio.run(execute_role(
            "ot:read_audit",
            {"host": "10.50.0.41", "http_port": 8080, "scheme": "http",
             "http_fixture": {"ok": True, "default_creds": True,
                              "username": "admin"},
             "fixture": {"device_id": "Schneider TM241",
                         "registers": {0: 1}, "unauth_read": True}},
            self.project, "camp-ot-read",
        ))
        self.assertEqual(res["status"], "DONE")
        self.assertEqual(res["role"], "ot:read_audit")
        cats = {f["category"] for f in res["findings"]}
        self.assertIn("UNAUTH_READ", cats)
        self.assertIn("DEFAULT_CREDS", cats)
        self.assertTrue(res.get("creds_evidence_id"))
        for f in res["findings"]:
            self.assertEqual(f.get("verdict"), "VERIFIED", f)

    def test_execute_role_cve_audit_offline_and_fixture(self):
        off = asyncio.run(execute_role("ot:cve_audit", {"host": "10.50.0.42"},
                                       self.project))
        self.assertEqual(off["status"], "SKIPPED_OFFLINE")
        res = asyncio.run(execute_role(
            "ot:cve_audit",
            {"host": "10.50.0.42", "fixture": {
                "device_id": "Siemens S7-1200", "firmware_version": "4.1",
                "cves": ["CVE-2020-5555"]}},
            self.project, "camp-cve",
        ))
        self.assertEqual(res["status"], "DONE")
        cats = {f["category"] for f in res["findings"]}
        self.assertIn("FIRMWARE_VERSION_CVE", cats)
        for f in res["findings"]:
            self.assertEqual(f.get("verdict"), "VERIFIED", f)


if __name__ == "__main__":
    unittest.main()
