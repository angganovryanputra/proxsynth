"""Tests for the NETWORK domain pack, its deterministic oracle, and offline flow."""

from __future__ import annotations

import asyncio
import os
import shutil
import unittest

from backend import scope_policy, tool_provisioner
from backend.coverage_taxonomy import DOMAIN_CATEGORIES
from backend.database import (
    DomainCoverageCell,
    EngagementScope,
    EvidenceRecord,
    Finding,
    ProtocolExchange,
    SessionLocal,
    TargetAsset,
    TargetService,
    init_db,
)
from backend.domain_network import (
    CATEGORIES,
    audit_service,
    build_plan,
    execute_role,
    parse_dig_axfr,
    parse_nmap_xml,
    parse_showmount,
    parse_snmp_sysdescr,
    smb_negotiate_fallback,
    tls_handshake_fallback,
)
from backend.evidence_store import EVIDENCE_ROOT, store_blob, verify_evidence
from backend.finding_store import record_finding
from backend.oracles.network_oracle import (
    NETWORK_CATEGORIES,
    evaluate_network_summary,
    network_oracle_names,
)
from backend.oracles.registry import registered_oracles, verify_finding

PROJECT = "test_net_domain_proj"

NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sV -oX - 10.10.0.5">
  <host starttime="1" endtime="2">
    <status state="up" reason="syn-ack"/>
    <address addr="10.10.0.5" addrtype="ipv4"/>
    <hostnames><hostname name="lab-web.local" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="8.2p1" extrainfo="Ubuntu Linux"/>
        <script id="banner" output="SSH-2.0-OpenSSH_8.2p1"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open" reason="syn-ack"/>
        <service name="https" product="nginx" version="1.18.0"/>
      </port>
      <port protocol="tcp" portid="8080">
        <state state="closed" reason="reset"/>
        <service name="http-proxy" product="unknown" version=""/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


class TestNetworkDomain(unittest.TestCase):
    def setUp(self):
        init_db()
        os.environ["PROXSYNTH_TOOL_PROVIDER"] = "mock"
        os.environ.pop("PROXSYNTH_LIVE", None)
        tool_provisioner.reset_cache()
        self._cleanup()

    def tearDown(self):
        self._cleanup()

    def _cleanup(self):
        db = SessionLocal()
        try:
            ev_ids = [
                e.evidence_id
                for e in db.query(EvidenceRecord).filter(EvidenceRecord.project == PROJECT).all()
            ]
            if ev_ids:
                db.query(Finding).filter(Finding.evidence_id.in_(ev_ids)).delete(
                    synchronize_session=False
                )
            db.query(ProtocolExchange).filter(ProtocolExchange.project == PROJECT).delete(
                synchronize_session=False
            )
            db.query(DomainCoverageCell).filter(DomainCoverageCell.project == PROJECT).delete(
                synchronize_session=False
            )
            asset_ids = [
                a.id for a in db.query(TargetAsset).filter(TargetAsset.project == PROJECT).all()
            ]
            if asset_ids:
                db.query(TargetService).filter(TargetService.asset_id.in_(asset_ids)).delete(
                    synchronize_session=False
                )
            db.query(TargetAsset).filter(TargetAsset.project == PROJECT).delete(
                synchronize_session=False
            )
            db.query(EvidenceRecord).filter(EvidenceRecord.project == PROJECT).delete(
                synchronize_session=False
            )
            db.query(EngagementScope).filter(EngagementScope.project == PROJECT).delete(
                synchronize_session=False
            )
            db.commit()
        finally:
            db.close()
        try:
            shutil.rmtree(EVIDENCE_ROOT / PROJECT, ignore_errors=True)
        except Exception:
            pass

    # ------------------------------------------------------------------ parsers
    def test_parse_nmap_xml(self):
        parsed = parse_nmap_xml(NMAP_XML)
        self.assertEqual(len(parsed), 2, "only open ports should be parsed")
        by_port = {p["port"]: p for p in parsed}
        self.assertIn(22, by_port)
        self.assertIn(443, by_port)
        ssh = by_port[22]
        self.assertEqual(ssh["host"], "lab-web.local")
        self.assertEqual(ssh["ip"], "10.10.0.5")
        self.assertEqual(ssh["protocol"], "tcp")
        self.assertEqual(ssh["transport"], "tcp")
        self.assertEqual(ssh["service"], "ssh")
        self.assertEqual(ssh["product"], "OpenSSH")
        self.assertEqual(ssh["version"], "8.2p1")
        self.assertIn("SSH-2.0", ssh["banner"])
        self.assertEqual(by_port[443]["service"], "https")
        self.assertEqual(by_port[443]["product"], "nginx")
        self.assertEqual(by_port[443]["version"], "1.18.0")
        self.assertEqual(parse_nmap_xml("not xml"), [])

    def test_parse_text_helpers(self):
        self.assertEqual(
            parse_snmp_sysdescr("SNMPv2-MIB::sysDescr.0 = STRING: Linux router 5.4.0"),
            "Linux router 5.4.0",
        )
        exports = parse_showmount(
            "Export list for 10.10.0.5:\n/export 10.10.0.0/24\n/data *\n"
        )
        self.assertEqual(exports, ["/export 10.10.0.0/24", "/data *"])
        records = parse_dig_axfr(
            "; <<>> DiG AXFR <<>>\n"
            "example.com. 3600 IN SOA ns1.example.com. admin.example.com. 1 2 3 4 5\n"
            "example.com. 3600 IN NS ns1.example.com.\n"
        )
        self.assertEqual(len(records), 2)
        self.assertTrue(any("IN NS" in r for r in records))

    # ------------------------------------------------------------------ oracle registration
    def test_all_network_oracles_registered(self):
        self.assertEqual(CATEGORIES, list(DOMAIN_CATEGORIES["NETWORK"]))
        self.assertEqual(CATEGORIES, NETWORK_CATEGORIES)
        self.assertEqual(len(CATEGORIES), 13)
        reg = registered_oracles()
        for name in network_oracle_names():
            self.assertIn(name, set(reg.values()), f"oracle {name} not registered")
        self.assertIn("NETWORK:TLS_WEAK", reg)
        self.assertIn("NETWORK:*", reg)

    # ------------------------------------------------------------------ positive fixture audit
    def test_audit_service_tls_positive_offline(self):
        fixture = {
            "category": "TLS_WEAK",
            "finding": True,
            "summary": {"tls_version": "TLSv1.0", "tls_weak": True, "cipher": "RC4-SHA"},
            "raw": "TLSv1.0 negotiated with RC4-SHA",
        }
        res = audit_service(
            PROJECT,
            "10.10.0.5",
            port=443,
            service="https",
            category="TLS_WEAK",
            campaign_id="camp-pos",
            fixture=fixture,
        )
        self.assertEqual(res["status"], "DONE")
        self.assertEqual(res["verdict"], "VERIFIED")
        self.assertEqual(len(res["findings"]), 1)
        self.assertGreaterEqual(res["cells_updated"], 1)
        evidence_id = res["evidence_id"]
        self.assertTrue(evidence_id)
        self.assertTrue(verify_evidence(evidence_id)["valid"])

        db = SessionLocal()
        try:
            ev = db.query(EvidenceRecord).filter(EvidenceRecord.evidence_id == evidence_id).first()
            self.assertIsNotNone(ev)
            self.assertEqual(ev.platform, "NETWORK")
            self.assertIn(ev.kind, ("PROTOCOL_EXCHANGE", "TOOL_OUTPUT"))
            self.assertEqual(ev.target_ref, "10.10.0.5:443")

            fid = res["findings"][0]["id"]
            finding = db.query(Finding).filter(Finding.id == fid).first()
            self.assertIsNotNone(finding)
            self.assertEqual(finding.platform, "NETWORK")
            self.assertEqual(finding.category, "TLS_WEAK")
            self.assertEqual(finding.evidence_id, evidence_id)

            ver = verify_finding(finding_id=fid)
            self.assertEqual(ver["verdict"], "VERIFIED")
            self.assertEqual(ver["oracle_name"], "NETWORK_TLS_WEAK_ORACLE")
            db.expire_all()
            finding = db.query(Finding).filter(Finding.id == fid).first()
            self.assertEqual(finding.verification_status, "VERIFIED_BY_ORACLE")

            cell = (
                db.query(DomainCoverageCell)
                .filter(
                    DomainCoverageCell.project == PROJECT,
                    DomainCoverageCell.domain == "NETWORK",
                    DomainCoverageCell.target_id == "10.10.0.5",
                    DomainCoverageCell.category == "TLS_WEAK",
                )
                .first()
            )
            self.assertIsNotNone(cell)
            self.assertEqual(cell.status, "VULNERABLE")
            self.assertEqual(cell.evidence_id, evidence_id)
        finally:
            db.close()

    # ------------------------------------------------------------------ negative fixture audit
    def test_audit_service_negative_fixture_refuted(self):
        fixture = {
            "category": "TLS_WEAK",
            "finding": False,
            "summary": {"tls_version": "TLSv1.3", "tls_weak": False},
            "raw": "TLSv1.3 negotiated with TLS_AES_256_GCM_SHA384",
        }
        res = audit_service(
            PROJECT,
            "10.10.0.5",
            port=443,
            service="https",
            category="TLS_WEAK",
            campaign_id="camp-neg",
            fixture=fixture,
        )
        self.assertEqual(res["status"], "DONE")
        self.assertEqual(res["verdict"], "REFUTED")
        self.assertEqual(res["findings"], [])
        self.assertTrue(res["evidence_id"])
        self.assertTrue(verify_evidence(res["evidence_id"])["valid"])

        db = SessionLocal()
        try:
            self.assertIsNone(
                db.query(Finding).filter(Finding.evidence_id == res["evidence_id"]).first()
            )
            cell = (
                db.query(DomainCoverageCell)
                .filter(
                    DomainCoverageCell.project == PROJECT,
                    DomainCoverageCell.domain == "NETWORK",
                    DomainCoverageCell.target_id == "10.10.0.5",
                    DomainCoverageCell.category == "TLS_WEAK",
                )
                .first()
            )
            self.assertIsNotNone(cell)
            self.assertEqual(cell.status, "TESTED")
            self.assertEqual(cell.evidence_id, res["evidence_id"])
        finally:
            db.close()

    def test_negative_evidence_oracle_returns_refuted(self):
        ev = store_blob(
            project=PROJECT,
            kind="TOOL_OUTPUT",
            content='{"tls_weak": false, "verified": false}',
            filename="neg_tls.json",
            campaign_id="camp-neg2",
            platform="NETWORK",
            target_ref="10.10.0.5:443",
            summary={"category": "TLS_WEAK", "tls_weak": False, "verified": False},
            tool="fixture",
        )
        rec = record_finding(
            project=PROJECT,
            title="Negative TLS check",
            severity="MEDIUM",
            category="TLS_WEAK",
            platform="NETWORK",
            evidence_id=ev["evidence_id"],
        )
        self.assertEqual(rec["status"], "created")
        ver = verify_finding(finding_id=rec["finding"]["id"])
        self.assertEqual(ver["verdict"], "REFUTED")
        self.assertEqual(ver["oracle_name"], "NETWORK_TLS_WEAK_ORACLE")
        db = SessionLocal()
        try:
            finding = db.query(Finding).filter(Finding.id == rec["finding"]["id"]).first()
            self.assertEqual(finding.verification_status, "FALSE_POSITIVE")
        finally:
            db.close()

    def test_oracle_evaluates_category_specific_indicators(self):
        self.assertEqual(
            evaluate_network_summary("SMB_SIGNING", {"smb_signing": "disabled"})[0],
            "VERIFIED",
        )
        self.assertEqual(
            evaluate_network_summary("SMB_SIGNING", {"smb_signing": "required"})[0],
            "REFUTED",
        )
        self.assertEqual(
            evaluate_network_summary("SNMP_COMMUNITY", {"snmp_community_readable": True})[0],
            "VERIFIED",
        )
        self.assertEqual(
            evaluate_network_summary("DNS_ZONE_TRANSFER", {"axfr_records": ["a IN A 1.2.3.4"]})[0],
            "VERIFIED",
        )
        self.assertEqual(
            evaluate_network_summary("DNS_ZONE_TRANSFER", {"axfr_records": []})[0],
            "REFUTED",
        )
        self.assertEqual(
            evaluate_network_summary("SNMP_COMMUNITY", {"unrelated": 1})[0],
            "INCONCLUSIVE",
        )

    # ------------------------------------------------------------------ scope enforcement
    def test_scope_blocks_out_of_scope_host(self):
        scope_policy.upsert_scope(PROJECT, allowed_cidrs=["10.10.0.0/24"])
        db = SessionLocal()
        try:
            findings_before = db.query(Finding).count()
        finally:
            db.close()
        res = audit_service(
            PROJECT,
            "192.168.1.5",
            port=443,
            service="https",
            category="TLS_WEAK",
            campaign_id="camp-scope",
            fixture={"category": "TLS_WEAK", "finding": True, "summary": {"tls_weak": True}, "raw": "x"},
        )
        self.assertEqual(res["status"], "SKIPPED_OUT_OF_SCOPE")
        self.assertEqual(res["findings"], [])
        self.assertEqual(res["evidence_id"], "")
        db = SessionLocal()
        try:
            self.assertEqual(
                db.query(EvidenceRecord)
                .filter(EvidenceRecord.project == PROJECT)
                .filter(EvidenceRecord.target_ref.like("%192.168.1.5%"))
                .count(),
                0,
            )
            self.assertEqual(db.query(Finding).count(), findings_before)
            cell = (
                db.query(DomainCoverageCell)
                .filter(
                    DomainCoverageCell.project == PROJECT,
                    DomainCoverageCell.domain == "NETWORK",
                    DomainCoverageCell.target_id == "192.168.1.5",
                    DomainCoverageCell.category == "TLS_WEAK",
                )
                .first()
            )
            self.assertIsNotNone(cell)
            self.assertEqual(cell.status, "SKIPPED_OUT_OF_SCOPE")
        finally:
            db.close()

    # ------------------------------------------------------------------ offline without fixture
    def test_audit_service_without_fixture_skips_offline(self):
        res = audit_service(PROJECT, "10.10.0.5", port=443, category="TLS_WEAK")
        self.assertEqual(res["status"], "SKIPPED_OFFLINE")
        self.assertEqual(res["cells_updated"], 0)
        db = SessionLocal()
        try:
            self.assertEqual(
                db.query(EvidenceRecord).filter(EvidenceRecord.project == PROJECT).count(), 0
            )
            cell = (
                db.query(DomainCoverageCell)
                .filter(
                    DomainCoverageCell.project == PROJECT,
                    DomainCoverageCell.target_id == "10.10.0.5",
                    DomainCoverageCell.category == "TLS_WEAK",
                )
                .first()
            )
            self.assertIsNotNone(cell)
            self.assertEqual(cell.status, "UNTESTED")
        finally:
            db.close()

    # ------------------------------------------------------------------ execute_role discover
    def test_execute_role_net_discover_with_nmap_xml(self):
        res = asyncio.run(
            execute_role("net:discover", {"nmap_xml": NMAP_XML}, PROJECT, "camp-discovery")
        )
        self.assertEqual(res["status"], "DONE")
        self.assertEqual(res["role"], "net:discover")
        self.assertGreaterEqual(res["services"], 2)
        self.assertGreaterEqual(res["cells_updated"], 2)
        self.assertTrue(res["evidence_ids"])

        db = SessionLocal()
        try:
            asset = (
                db.query(TargetAsset)
                .filter(TargetAsset.project == PROJECT, TargetAsset.host == "lab-web.local")
                .first()
            )
            self.assertIsNotNone(asset)
            self.assertEqual(asset.asset_type, "NETWORK")
            self.assertEqual(asset.platform, "NETWORK")
            services = db.query(TargetService).filter(TargetService.asset_id == asset.id).all()
            by_port = {s.port: s for s in services}
            self.assertIn(22, by_port)
            self.assertIn(443, by_port)
            self.assertEqual(by_port[22].service_name, "ssh")
            self.assertEqual(by_port[22].product, "OpenSSH")
            self.assertEqual(by_port[22].version, "8.2p1")
            self.assertEqual(by_port[443].product, "nginx")

            cells = (
                db.query(DomainCoverageCell)
                .filter(
                    DomainCoverageCell.project == PROJECT,
                    DomainCoverageCell.target_id == "lab-web.local",
                )
                .all()
            )
            by_cat = {c.category: c for c in cells}
            self.assertEqual(by_cat["SERVICE_EXPOSURE"].status, "VULNERABLE")
            self.assertTrue(by_cat["SERVICE_EXPOSURE"].evidence_id)
            self.assertEqual(by_cat["UDP_EXPOSURE"].status, "TESTED")
            self.assertTrue(by_cat["UDP_EXPOSURE"].evidence_id)

            ev = (
                db.query(EvidenceRecord)
                .filter(EvidenceRecord.evidence_id == res["evidence_ids"][0])
                .first()
            )
            self.assertIsNotNone(ev)
            self.assertEqual(ev.platform, "NETWORK")
            self.assertEqual(ev.kind, "TOOL_OUTPUT")
            self.assertTrue(verify_evidence(ev.evidence_id)["valid"])
        finally:
            db.close()

    def test_execute_role_service_and_tls_and_zone_offline(self):
        tls_res = asyncio.run(
            execute_role(
                "net:tls_audit",
                {
                    "host": "10.10.0.7",
                    "fixture": {
                        "category": "TLS_WEAK",
                        "finding": True,
                        "summary": {"tls_weak": True, "tls_version": "TLSv1.0"},
                        "raw": "weak tls",
                    },
                },
                PROJECT,
                "camp-tls",
            )
        )
        self.assertEqual(tls_res["status"], "DONE")
        self.assertEqual(tls_res["verdict"], "VERIFIED")

        zone_res = asyncio.run(
            execute_role(
                "net:zone_audit",
                {
                    "host": "example.test",
                    "fixture": {
                        "category": "DNS_ZONE_TRANSFER",
                        "finding": True,
                        "summary": {"axfr_records": ["example.test. IN NS ns1.example.test."]},
                        "raw": "AXFR succeeded",
                    },
                },
                PROJECT,
                "camp-zone",
            )
        )
        self.assertEqual(zone_res["status"], "DONE")
        self.assertEqual(zone_res["verdict"], "VERIFIED")

        svc_res = asyncio.run(
            execute_role(
                "net:service_audit",
                {
                    "host": "10.10.0.8",
                    "port": 445,
                    "service": "smb",
                    "category": "SMB_SIGNING",
                    "fixture": {
                        "category": "SMB_SIGNING",
                        "finding": True,
                        "summary": {"smb_signing": "disabled"},
                        "raw": "SMB2 negotiate signing disabled",
                    },
                },
                PROJECT,
                "camp-smb",
            )
        )
        self.assertEqual(svc_res["status"], "DONE")
        self.assertEqual(svc_res["verdict"], "VERIFIED")

    # ------------------------------------------------------------------ build_plan
    def test_build_plan_returns_roles_and_seeds_cells(self):
        plan1 = build_plan(PROJECT, "camp-plan", "10.10.0.6")
        self.assertIsInstance(plan1, list)
        roles = {s["role"] for s in plan1}
        self.assertIn("net:discover", roles)
        self.assertIn("net:service_audit", roles)
        self.assertIn("net:tls_audit", roles)
        self.assertIn("net:zone_audit", roles)
        dedupe_keys = [s["dedupe_key"] for s in plan1]
        self.assertEqual(len(dedupe_keys), len(set(dedupe_keys)))
        self.assertTrue(all(s.get("objective") for s in plan1))
        self.assertTrue(all(isinstance(s.get("priority"), int) for s in plan1))

        plan2 = build_plan(PROJECT, "camp-plan", "10.10.0.6")
        self.assertEqual(dedupe_keys, [s["dedupe_key"] for s in plan2])

        db = SessionLocal()
        try:
            asset = (
                db.query(TargetAsset)
                .filter(TargetAsset.project == PROJECT, TargetAsset.host == "10.10.0.6")
                .first()
            )
            self.assertIsNotNone(asset)
            self.assertEqual(asset.asset_type, "NETWORK")
            self.assertEqual(asset.platform, "NETWORK")
            cells = (
                db.query(DomainCoverageCell)
                .filter(
                    DomainCoverageCell.project == PROJECT,
                    DomainCoverageCell.domain == "NETWORK",
                    DomainCoverageCell.target_id == "10.10.0.6",
                    DomainCoverageCell.target_kind == "host",
                )
                .all()
            )
            self.assertEqual(len(cells), len(CATEGORIES))
            self.assertEqual({c.category for c in cells}, set(CATEGORIES))
        finally:
            db.close()

    # ------------------------------------------------------------------ offline fallback safety
    def test_fallbacks_are_offline_safe(self):
        smb = smb_negotiate_fallback("127.0.0.1", port=1, timeout=0.2)
        self.assertFalse(smb["ok"])
        self.assertIn("smb_signing", smb)
        tls = tls_handshake_fallback("127.0.0.1", port=1)
        self.assertFalse(tls["ok"])
        self.assertFalse(tls["tls_weak"])


if __name__ == "__main__":
    unittest.main()
