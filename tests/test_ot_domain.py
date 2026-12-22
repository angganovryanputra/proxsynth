"""Regression tests for the OT domain pack (PCAP parser, Modbus discovery,
guarded writes, Purdue mapping, oracle verification, planning, roles)."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import struct
import tempfile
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
)
from backend import scope_policy
from backend.tool_provisioner import reset_cache
from backend.ot_pcap import pcap_parse_fallback, analyze_pcap, function_code_name
from backend.domain_ot import (
    CATEGORIES,
    modbus_raw_fallback,
    discover_modbus,
    write_register,
    audit_device,
    map_purdue,
    execute_role,
    build_plan,
)
from backend.evidence_store import verify_evidence
from backend.oracles.registry import verify_finding, registered_oracles


# ---------------------------------------------------------------------------
# PCAP builder helpers
# ---------------------------------------------------------------------------

def _mac(s: str) -> bytes:
    return bytes.fromhex(s.replace(":", ""))


def _ip(s: str) -> bytes:
    return socket.inet_aton(s)


def _mbap(unit_id: int, pdu: bytes, tx: int = 1) -> bytes:
    return struct.pack(">HHHB", tx, 0, len(pdu) + 1, unit_id) + pdu


def _eth(dst_mac: str, src_mac: str, ethertype: int, payload: bytes) -> bytes:
    return _mac(dst_mac) + _mac(src_mac) + struct.pack(">H", ethertype) + payload


def _tcp_frame(src_ip: str, dst_ip: str, sport: int, dport: int,
               payload: bytes, src_mac: str, dst_mac: str) -> bytes:
    tcp = struct.pack(">HHIIBBHHH", sport, dport, 1, 0, 5 << 4, 0x18, 1024, 0, 0) + payload
    total = 20 + len(tcp)
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, total, 1, 0, 64, 6, 0,
                     _ip(src_ip), _ip(dst_ip))
    return _eth(dst_mac, src_mac, 0x0800, ip + tcp)


def _arp_reply(spa: str, sha: str, tpa: str, tha: str = "ff:ff:ff:ff:ff:ff") -> bytes:
    arp = struct.pack(">HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 2,
                      _mac(sha), _ip(spa), _mac(tha), _ip(tpa))
    return _eth("ff:ff:ff:ff:ff:ff", sha, 0x0806, arp)


def _pcap_bytes(frames) -> bytes:
    out = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    base_ts = 1700000000
    for idx, frame in enumerate(frames):
        out += struct.pack("<IIII", base_ts + idx, 1000 * idx, len(frame), len(frame))
        out += frame
    return bytes(out)


def _build_modbus_pcap() -> bytes:
    client_mac = "00:0c:29:aa:bb:cc"
    plc_mac = "00:80:f4:00:00:01"
    # 1) Read Holding Registers (fc 3) client -> PLC:502
    fc3_pdu = struct.pack(">BHH", 3, 0, 2)
    f1 = _tcp_frame("192.168.1.10", "192.168.1.20", 44444, 502,
                    _mbap(1, fc3_pdu), client_mac, plc_mac)
    # 2) Write Single Register (fc 6) client -> broadcast:502
    fc6_pdu = struct.pack(">BHH", 6, 10, 1234)
    f2 = _tcp_frame("192.168.1.10", "192.168.1.255", 44445, 502,
                    _mbap(1, fc6_pdu), client_mac, "ff:ff:ff:ff:ff:ff")
    # 3) ARP replies: same IP with two different MACs -> spoof indication
    f3 = _arp_reply("192.168.1.1", "aa:aa:aa:aa:aa:01", "192.168.1.10")
    f4 = _arp_reply("192.168.1.1", "bb:bb:bb:bb:bb:02", "192.168.1.10")
    return _pcap_bytes([f1, f2, f3, f4])


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class TestOTDomain(unittest.TestCase):
    def setUp(self):
        init_db()
        self.db = SessionLocal()
        self.project = f"test_ot_{self._testMethodName}_{uuid.uuid4().hex[:6]}".lower()
        os.environ["PROXSYNTH_TOOL_PROVIDER"] = "mock"
        os.environ["PROXSYNTH_OT_LIVE"] = "0"
        reset_cache()
        self._tmp_files = []

    def tearDown(self):
        self.db.expire_all()
        # Clean project-scoped rows (best-effort).
        from backend.database import EngagementScope
        try:
            for proj in (self.project, self.project + "_pcap"):
                ev_ids = [r.evidence_id for r in self.db.query(EvidenceRecord).filter(
                    EvidenceRecord.project == proj).all()]
                if ev_ids:
                    self.db.query(Finding).filter(Finding.evidence_id.in_(ev_ids)).delete(
                        synchronize_session=False)
                    self.db.query(EvidenceRecord).filter(
                        EvidenceRecord.evidence_id.in_(ev_ids)).delete(synchronize_session=False)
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
            self.db.commit()
        except Exception:
            self.db.rollback()
        finally:
            self.db.close()
        for p in self._tmp_files:
            try:
                os.unlink(p)
            except Exception:
                pass

    def _write_pcap(self) -> str:
        fd, path = tempfile.mkstemp(suffix=".pcap", prefix="ot_test_")
        with os.fdopen(fd, "wb") as fh:
            fh.write(_build_modbus_pcap())
        self._tmp_files.append(path)
        return path

    # ------------------------------------------------------------------ PCAP
    def test_pcap_parse_fallback_modbus_and_arp(self):
        path = self._write_pcap()
        packets = pcap_parse_fallback(path)
        self.assertGreaterEqual(len(packets), 2)
        modbus = [p for p in packets if p.get("function_code") is not None]
        fcs = {p["function_code"] for p in modbus}
        self.assertIn(3, fcs)
        self.assertIn(6, fcs)
        fc3 = next(p for p in modbus if p["function_code"] == 3)
        self.assertEqual(fc3["dport"], 502)
        self.assertEqual(fc3["src"], "192.168.1.10")
        self.assertEqual(fc3["dst"], "192.168.1.20")
        self.assertEqual(fc3["register"], 0)
        self.assertEqual(fc3["value"], 2)
        fc6 = next(p for p in modbus if p["function_code"] == 6)
        self.assertEqual(fc6["dst"], "192.168.1.255")
        self.assertEqual(fc6["register"], 10)
        self.assertEqual(fc6["value"], 1234)
        arp = [p for p in packets if p.get("proto") == "ARP"]
        self.assertEqual(len(arp), 2)
        self.assertTrue(all(p.get("arp_op") == 2 for p in arp))
        self.assertEqual(function_code_name(3), "Read Holding Registers")
        self.assertEqual(function_code_name(6), "Write Single Register")
        self.assertEqual(function_code_name(16), "Write Multiple Registers")
        self.assertEqual(function_code_name(43), "Read Device Identification")

    def test_analyze_pcap_full(self):
        path = self._write_pcap()
        res = analyze_pcap(path, self.project, campaign_id="camp-ot-1")
        self.assertEqual(res["status"], "DONE")
        self.assertGreaterEqual(res["devices"], 2)
        self.assertGreaterEqual(res["flows"], 1)
        self.assertIn("broadcast_write", res["anomalies"])
        self.assertIn("arp_spoof_indication", res["anomalies"])

        ev_id = res["evidence_id"]
        self.assertTrue(ev_id)
        self.assertTrue(verify_evidence(ev_id)["valid"])

        # DB inventory
        self.db.expire_all()
        devices = self.db.query(OTDevice).filter(OTDevice.project == self.project).all()
        self.assertTrue(any(d.ip == "192.168.1.20" for d in devices))
        self.assertTrue(any(d.ip == "192.168.1.10" for d in devices))
        plc = next(d for d in devices if d.ip == "192.168.1.20")
        self.assertIn("MODBUS", plc.to_dict()["protocols"])
        endpoints = self.db.query(OTEndpoint).filter(
            OTEndpoint.project == self.project, OTEndpoint.port == 502).all()
        self.assertTrue(endpoints)
        flows = self.db.query(OTFlow).filter(OTFlow.project == self.project).all()
        self.assertTrue(flows)
        self.assertTrue(any(3 in f.to_dict()["function_codes"] for f in flows))
        self.assertTrue(any(6 in f.to_dict()["function_codes"] for f in flows))

        # Findings + oracle verification
        findings = self.db.query(Finding).filter(
            Finding.evidence_id == ev_id, Finding.platform == "OT").all()
        cats = {f.category for f in findings}
        self.assertIn("PCAP_ANOMALY", cats)
        self.assertIn("UNAUTH_READ", cats)
        self.assertIn("UNSAFE_FUNCTION_CODE", cats)
        self.assertIn("PLAINTEXT_PROTOCOL", cats)
        for f in findings:
            v = verify_finding(finding_id=f.id)
            self.assertEqual(v["verdict"], "VERIFIED", f"category={f.category} res={v}")
            self.assertEqual(v["oracle_name"], f"OT_{f.category}_ORACLE")

        # Cells: all 11 seeded, vulnerable ones marked
        pcap_key = os.path.basename(path)
        cells = self.db.query(DomainCoverageCell).filter(
            DomainCoverageCell.project == self.project,
            DomainCoverageCell.domain == "OT",
            DomainCoverageCell.target_kind == "pcap",
            DomainCoverageCell.target_id == pcap_key,
        ).all()
        self.assertEqual(len(cells), 11)
        by_cat = {c.category: c for c in cells}
        self.assertEqual(set(by_cat.keys()), set(CATEGORIES))
        for cat in ("PCAP_ANOMALY", "UNAUTH_READ", "UNSAFE_FUNCTION_CODE", "PLAINTEXT_PROTOCOL"):
            self.assertEqual(by_cat[cat].status, "VULNERABLE", cat)
            self.assertEqual(by_cat[cat].evidence_id, ev_id)

    def test_analyze_pcap_fixture_packets_no_file(self):
        packets = [
            {"src": "10.0.0.1", "dst": "10.0.0.2", "proto": "TCP", "sport": 45000,
             "dport": 502, "function_code": 3, "register": 0, "value": 1,
             "src_mac": "00:0c:29:01:02:03", "dst_mac": "00:80:f4:01:02:03"},
            {"src": "10.0.0.1", "dst": "10.0.0.255", "proto": "TCP", "sport": 45001,
             "dport": 502, "function_code": 6, "register": 5, "value": 99,
             "src_mac": "00:0c:29:01:02:03", "dst_mac": "ff:ff:ff:ff:ff:ff"},
        ]
        res = analyze_pcap("fixture.pcap", self.project, fixture_packets=packets)
        self.assertEqual(res["status"], "DONE")
        self.assertIn("broadcast_write", res["anomalies"])
        self.assertGreaterEqual(res["devices"], 2)
        self.assertTrue(verify_evidence(res["evidence_id"])["valid"])

    # --------------------------------------------------------------- Modbus
    def test_modbus_raw_fallback_offline_safe(self):
        res = modbus_raw_fallback("127.0.0.1", port=1, timeout=0.2)
        self.assertIsInstance(res, dict)
        self.assertFalse(res["ok"])
        self.assertEqual(res["function_code"], 3)
        self.assertIn("error", res)

    def test_discover_modbus_fixture(self):
        host = "10.20.0.5"
        fixture = {
            "device_id": "Schneider TM241",
            "firmware_version": "2.1",
            "registers": {0: 100, 1: 200},
            "unauth_read": True,
        }
        res = discover_modbus(self.project, host, port=502, fixture=fixture,
                              campaign_id="camp-modbus")
        self.assertEqual(res["status"], "DONE")
        self.assertTrue(verify_evidence(res["evidence_id"])["valid"])

        self.db.expire_all()
        dev = self.db.query(OTDevice).filter(
            OTDevice.project == self.project, OTDevice.ip == host).first()
        self.assertIsNotNone(dev)
        self.assertIn("Schneider", dev.model)
        self.assertEqual(dev.firmware_version, "2.1")
        ep = self.db.query(OTEndpoint).filter(
            OTEndpoint.project == self.project, OTEndpoint.ip == host,
            OTEndpoint.port == 502).first()
        self.assertIsNotNone(ep)
        points = self.db.query(OTPointMap).filter(
            OTPointMap.project == self.project, OTPointMap.device_id == dev.id).all()
        self.assertEqual(len(points), 2)
        self.assertEqual({p.observed_value for p in points}, {"100", "200"})

        cats = {f["category"] for f in res["findings"]}
        self.assertIn("IDENTIFICATION_EXPOSURE", cats)
        self.assertIn("UNAUTH_READ", cats)
        self.assertIn("PLAINTEXT_PROTOCOL", cats)
        for f in res["findings"]:
            self.assertEqual(f.get("verdict"), "VERIFIED", f)

        findings = self.db.query(Finding).filter(
            Finding.evidence_id == res["evidence_id"]).all()
        self.assertTrue(any(f.category == "UNAUTH_READ" for f in findings))
        v = verify_finding(finding_id=next(f for f in findings if f.category == "UNAUTH_READ").id)
        self.assertEqual(v["verdict"], "VERIFIED")

        cells = self.db.query(DomainCoverageCell).filter(
            DomainCoverageCell.project == self.project, DomainCoverageCell.domain == "OT",
            DomainCoverageCell.target_id == host).all()
        self.assertEqual(len(cells), 11)
        self.assertEqual({c.category: c.status for c in cells}["UNAUTH_READ"], "VULNERABLE")

    def test_discover_modbus_offline_skipped(self):
        res = discover_modbus(self.project, "10.20.0.99", port=502, fixture=None)
        self.assertEqual(res["status"], "SKIPPED_OFFLINE")

    def test_write_policy_default_denied_then_allowlisted(self):
        host = "10.20.0.5"
        # Default policy is read_only -> DENIED before any state/evidence.
        denied = write_register(self.project, host, port=502, address=1, value=20,
                                fixture={"before": 10, "after": 20})
        self.assertEqual(denied["status"], "DENIED")
        self.assertEqual(self.db.query(EvidenceRecord).filter(
            EvidenceRecord.project == self.project).count(), 0)
        self.assertEqual(self.db.query(OTDevice).filter(
            OTDevice.project == self.project).count(), 0)
        self.assertEqual(self.db.query(OTPointMap).filter(
            OTPointMap.project == self.project).count(), 0)

        scope_policy.upsert_scope(
            self.project,
            ot_write_policy="allowlist",
            allowed_ot_endpoints=[f"{host}:502"],
            ot_register_ranges=[{"function": "holding_register", "start": 0, "end": 10}],
        )
        ok = write_register(self.project, host, port=502, address=1, value=20,
                            fixture={"before": 10, "after": 20})
        self.assertEqual(ok["status"], "DONE")
        ev_id = ok["evidence_id"]
        self.assertTrue(verify_evidence(ev_id)["valid"])
        self.assertTrue(ok.get("finding_id"))
        self.db.expire_all()
        finding = self.db.query(Finding).filter(Finding.id == ok["finding_id"]).first()
        self.assertEqual(finding.category, "UNAUTH_WRITE")
        self.assertEqual(finding.platform, "OT")
        v = verify_finding(finding_id=finding.id)
        self.assertEqual(v["verdict"], "VERIFIED")
        self.assertEqual(v["oracle_name"], "OT_UNAUTH_WRITE_ORACLE")
        pm = self.db.query(OTPointMap).filter(
            OTPointMap.project == self.project,
            OTPointMap.address_start <= 1,
            OTPointMap.address_end >= 1,
        ).first()
        self.assertIsNotNone(pm)
        self.assertEqual(pm.observed_value, "20")
        self.assertTrue(pm.scope_allowed)
        cell = self.db.query(DomainCoverageCell).filter(
            DomainCoverageCell.project == self.project, DomainCoverageCell.domain == "OT",
            DomainCoverageCell.target_id == host, DomainCoverageCell.category == "UNAUTH_WRITE",
        ).first()
        self.assertEqual(cell.status, "VULNERABLE")

        # Register outside allowlist range -> DENIED and no new evidence.
        ev_count = self.db.query(EvidenceRecord).filter(
            EvidenceRecord.project == self.project).count()
        out = write_register(self.project, host, port=502, address=50, value=1,
                             fixture={"before": 0, "after": 1})
        self.assertEqual(out["status"], "DENIED")
        self.assertIn("register", out["reason"].lower())
        self.assertEqual(self.db.query(EvidenceRecord).filter(
            EvidenceRecord.project == self.project).count(), ev_count)

    def test_audit_device_extended_categories(self):
        host = "10.20.0.7"
        fixture = {
            "device_id": "Siemens S7-1200",
            "firmware_version": "4.1",
            "vendor": "Siemens",
            "registers": {0: 11},
            "unauth_read": True,
            "default_creds": True,
            "unsafe_function_code": 16,
            "cves": ["CVE-2020-1234"],
            "services": [502, 3389, 445],
            "safety_function": False,
        }
        res = audit_device(self.project, host, port=502, fixture=fixture)
        self.assertEqual(res["status"], "DONE")
        cats = {f["category"] for f in res["findings"]}
        for cat in ("IDENTIFICATION_EXPOSURE", "UNAUTH_READ", "PLAINTEXT_PROTOCOL",
                    "DEFAULT_CREDS", "UNSAFE_FUNCTION_CODE", "FIRMWARE_VERSION_CVE",
                    "ENGINEERING_STATION_EXPOSURE", "SAFETY_FUNCTION_DESIGN"):
            self.assertIn(cat, cats)
        for f in res["findings"]:
            self.assertEqual(f.get("verdict"), "VERIFIED", f"category={f['category']} f={f}")

    # --------------------------------------------------------------- Purdue
    def test_map_purdue_detects_l1_to_l3_violation(self):
        l1_ip, l3_ip = "10.30.0.10", "10.30.0.30"
        d1 = OTDevice(project=self.project, ip=l1_ip, services_json=json.dumps([502]),
                      protocols=json.dumps(["MODBUS"]))
        d3 = OTDevice(project=self.project, ip=l3_ip, services_json=json.dumps([3389, 445]),
                      protocols=json.dumps(["TCP"]))
        self.db.add_all([d1, d3])
        self.db.commit()
        flow = OTFlow(project=self.project, src=l1_ip, dst=l3_ip, protocol="MODBUS",
                      function_codes=json.dumps([3]), packet_count=5)
        self.db.add(flow)
        self.db.commit()

        res = map_purdue(self.project, campaign_id="camp-purdue")
        self.assertEqual(res["levels"].get(l1_ip), "L1")
        self.assertEqual(res["levels"].get(l3_ip), "L3")
        self.assertEqual(len(res["violations"]), 1)
        self.assertEqual(res["violations"][0]["src"], l1_ip)
        self.assertEqual(res["violations"][0]["dst"], l3_ip)
        self.assertTrue(any(f["category"] == "PURDUE_SEGMENTATION" for f in res["findings"]))
        ev_id = res["findings"][0]["evidence_id"]
        self.assertTrue(verify_evidence(ev_id)["valid"])

        self.db.expire_all()
        self.assertEqual(self.db.query(OTDevice).filter(
            OTDevice.project == self.project, OTDevice.ip == l1_ip).first().purdue_level, "L1")
        self.assertEqual(self.db.query(OTDevice).filter(
            OTDevice.project == self.project, OTDevice.ip == l3_ip).first().purdue_level, "L3")
        f = self.db.query(Finding).filter(Finding.evidence_id == ev_id).first()
        self.assertEqual(f.category, "PURDUE_SEGMENTATION")
        self.assertEqual(verify_finding(finding_id=f.id)["verdict"], "VERIFIED")

    # -------------------------------------------------------------- Planning
    def test_build_plan_pcap_and_device_seeds_cells_and_roles(self):
        pcap_target = os.path.join("C:\\evidence", "plant_floor.pcap")
        specs = build_plan(self.project, "camp-pcap", pcap_target)
        self.assertEqual(len(specs), 7)
        roles = {s["role"] for s in specs}
        self.assertEqual(roles, {
            "ot:inventory", "ot:protocol_ident", "ot:read_audit", "ot:write_audit",
            "ot:topology", "ot:cve_audit", "ot:pcap_analysis",
        })
        pcap_cells = self.db.query(DomainCoverageCell).filter(
            DomainCoverageCell.project == self.project, DomainCoverageCell.domain == "OT",
            DomainCoverageCell.target_kind == "pcap",
            DomainCoverageCell.target_id == "plant_floor.pcap").all()
        self.assertEqual(len(pcap_cells), 11)
        self.assertEqual({c.category for c in pcap_cells}, set(CATEGORIES))
        dev = self.db.query(OTDevice).filter(
            OTDevice.project == self.project, OTDevice.ip == "pcap:plant_floor.pcap").first()
        self.assertIsNotNone(dev)
        pcap_analysis = next(s for s in specs if s["role"] == "ot:pcap_analysis")
        self.assertEqual(pcap_analysis["inputs"]["pcap_path"], pcap_target)

        specs2 = build_plan(self.project, "camp-dev", "ot://10.20.0.6:502")
        self.assertEqual(len(specs2), 7)
        dev_cells = self.db.query(DomainCoverageCell).filter(
            DomainCoverageCell.project == self.project, DomainCoverageCell.domain == "OT",
            DomainCoverageCell.target_kind == "device",
            DomainCoverageCell.target_id == "10.20.0.6").all()
        self.assertEqual(len(dev_cells), 11)
        dev2 = self.db.query(OTDevice).filter(
            OTDevice.project == self.project, OTDevice.ip == "10.20.0.6").first()
        self.assertIsNotNone(dev2)

    # ----------------------------------------------------------------- Scope
    def test_scope_endpoint_allowlist_blocks_other_host(self):
        scope_policy.upsert_scope(self.project, allowed_ot_endpoints=["10.20.0.5:502"])
        ok = scope_policy.check(self.project, "10.20.0.5", "ot", port=502)
        self.assertTrue(ok["allowed"])
        bad = scope_policy.check(self.project, "10.20.0.6", "ot", port=502)
        self.assertFalse(bad["allowed"])
        self.assertIn("OUT_OF_SCOPE", bad["reason"])

        res = discover_modbus(self.project, "10.20.0.6", port=502,
                              fixture={"device_id": "X", "unauth_read": True})
        self.assertEqual(res["status"], "OUT_OF_SCOPE")
        self.assertEqual(self.db.query(OTDevice).filter(
            OTDevice.project == self.project).count(), 0)

    # ----------------------------------------------------------------- Roles
    def test_execute_role_pcap_analysis_and_read_audit_offline(self):
        path = self._write_pcap()
        proj_pcap = self.project + "_pcap"
        res = asyncio.run(execute_role(
            "ot:pcap_analysis", {"pcap_path": path}, proj_pcap, "camp-role"))
        self.assertEqual(res["status"], "DONE")
        self.assertEqual(res["role"], "ot:pcap_analysis")
        self.assertIn("broadcast_write", res["anomalies"])
        self.assertTrue(verify_evidence(res["evidence_id"])["valid"])

        skipped = asyncio.run(execute_role("ot:pcap_analysis", {}, self.project))
        self.assertEqual(skipped["status"], "SKIPPED_OFFLINE")

        audit = asyncio.run(execute_role(
            "ot:read_audit",
            {"host": "10.20.0.8", "fixture": {
                "device_id": "Schneider TM241", "firmware_version": "2.1",
                "registers": {0: 100}, "unauth_read": True}},
            self.project, "camp-role-audit"))
        self.assertEqual(audit["status"], "DONE")
        self.assertEqual(audit["role"], "ot:read_audit")
        self.assertTrue(any(f["category"] == "UNAUTH_READ" for f in audit["findings"]))

        offline = asyncio.run(execute_role("ot:read_audit", {}, self.project))
        self.assertEqual(offline["status"], "SKIPPED_OFFLINE")

    # --------------------------------------------------------------- Oracles
    def test_oracles_registered_for_all_ot_categories(self):
        reg = registered_oracles()
        for cat in CATEGORIES:
            self.assertIn(f"OT:{cat}", reg, cat)
        self.assertIn("OT:*", reg)


if __name__ == "__main__":
    unittest.main()
