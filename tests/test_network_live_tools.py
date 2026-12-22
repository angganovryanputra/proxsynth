"""Tests for tool-first NETWORK live probes (worker_exec/tool_provisioner mocked)."""

from __future__ import annotations

import json
import os
import shutil
import unittest
import uuid
from unittest.mock import patch

from backend import scope_policy, tool_provisioner
from backend.database import (
    DomainCoverageCell,
    EngagementScope,
    EvidenceRecord,
    Finding,
    ProtocolExchange,
    SessionLocal,
    init_db,
)
from backend.domain_network import (
    _live_probe,
    _parse_testssl_json,
    audit_service,
)
from backend.evidence_store import EVIDENCE_ROOT
from backend.oracles.registry import verify_finding


def _fake_result(stdout="", stderr="", ok=True, returncode=0, argv=None):
    return {
        "ok": ok,
        "returncode": returncode,
        "stdout": stdout,
        "stderr": stderr,
        "provider": "docker",
        "argv": argv or [],
        "duration_ms": 3,
    }


class TestNetworkLiveTools(unittest.TestCase):
    def setUp(self):
        init_db()
        self.project = f"test_net_live_{uuid.uuid4().hex[:8]}"
        self._env = {
            k: os.environ.get(k)
            for k in (
                "PROXSYNTH_LIVE",
                "PROXSYNTH_NETWORK_LIVE",
                "PROXSYNTH_TOOL_PROVIDER",
                "PROXSYNTH_CLI_SCOPE_ENFORCE",
            )
        }
        os.environ["PROXSYNTH_LIVE"] = "1"
        os.environ.pop("PROXSYNTH_NETWORK_LIVE", None)
        os.environ["PROXSYNTH_TOOL_PROVIDER"] = "mock"
        tool_provisioner.reset_cache()
        self._cleanup()

    def tearDown(self):
        for k, v in self._env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        tool_provisioner.reset_cache()
        self._cleanup()

    def _cleanup(self):
        db = SessionLocal()
        try:
            ev_ids = [
                e.evidence_id
                for e in db.query(EvidenceRecord).filter(EvidenceRecord.project == self.project).all()
            ]
            if ev_ids:
                db.query(Finding).filter(Finding.evidence_id.in_(ev_ids)).delete(
                    synchronize_session=False
                )
            db.query(ProtocolExchange).filter(ProtocolExchange.project == self.project).delete(
                synchronize_session=False
            )
            db.query(DomainCoverageCell).filter(DomainCoverageCell.project == self.project).delete(
                synchronize_session=False
            )
            db.query(EvidenceRecord).filter(EvidenceRecord.project == self.project).delete(
                synchronize_session=False
            )
            db.query(EngagementScope).filter(EngagementScope.project == self.project).delete(
                synchronize_session=False
            )
            db.commit()
        finally:
            db.close()
        shutil.rmtree(EVIDENCE_ROOT / self.project, ignore_errors=True)

    # ---------------------------------------------------------------- SMB
    def test_smb_signing_uses_nxc_and_oracle_verifies(self):
        calls = []
        fixture = (
            "SMB 10.0.0.5 445 DC01 [*] Windows Server 2022 Build 20348 (name:DC01) "
            "(domain:LAB)\nSMB signing:False\n"
        )

        def fake_run(argv, timeout=30, **kwargs):
            calls.append(list(argv))
            return _fake_result(stdout=fixture, argv=argv)

        ready = {"status": "ready", "path": "/usr/bin/nxc"}
        with patch("backend.tool_provisioner.ensure", return_value=ready) as p_ensure, \
                patch("backend.worker_exec.run", side_effect=fake_run):
            summary, positive, _raw = _live_probe(
                "10.0.0.5", 445, "smb", "SMB_SIGNING", project=self.project
            )
            self.assertEqual(summary["smb_signing"], "disabled")
            self.assertIs(summary["signing_required"], False)
            self.assertIs(summary["verified"], True)
            self.assertTrue(positive)
            self.assertEqual(calls[0][0], "nxc")
            self.assertIn("smb", calls[0])
            p_ensure.assert_any_call("net.smb", project=self.project)

            res = audit_service(
                self.project, "10.0.0.5", port=445, service="smb",
                category="SMB_SIGNING", campaign_id="live-smb",
            )
            self.assertEqual(res["status"], "DONE")
            self.assertEqual(res["verdict"], "VERIFIED")
            ver = verify_finding(finding_id=res["finding_id"])
            self.assertEqual(ver["verdict"], "VERIFIED")
            self.assertEqual(ver["oracle_name"], "NETWORK_SMB_SIGNING_ORACLE")

    def test_smb_signing_required_is_refuted(self):
        fixture = "SMB 10.0.0.5 445 DC01 [*] Windows\nSMB signing:True\n"

        def fake_run(argv, timeout=30, **kwargs):
            return _fake_result(stdout=fixture, argv=argv)

        with patch("backend.tool_provisioner.ensure", return_value={"status": "ready"}), \
                patch("backend.worker_exec.run", side_effect=fake_run):
            summary, positive, _raw = _live_probe(
                "10.0.0.5", 445, "smb", "SMB_SIGNING", project=self.project
            )
        self.assertEqual(summary["smb_signing"], "enabled")
        self.assertIs(summary["signing_required"], True)
        self.assertIs(summary["verified"], False)
        self.assertFalse(positive)

    def test_null_session_smbclient_parses_shares(self):
        fixture = (
            "Anonymous login successful\n"
            "        Sharename       Type      Comment\n"
            "        ---------       ----      -------\n"
            "        IPC$            IPC       Remote IPC\n"
            "        data            Disk      Public\n"
        )

        def fake_run(argv, timeout=20, **kwargs):
            return _fake_result(stdout=fixture, argv=argv)

        with patch("backend.tool_provisioner.ensure", return_value={"status": "ready"}), \
                patch("backend.worker_exec.run", side_effect=fake_run) as p_run:
            summary, positive, _raw = _live_probe(
                "10.0.0.5", 445, "smb", "NULL_SESSION", project=self.project
            )
            argv = p_run.call_args[0][0]
            self.assertEqual(argv[0], "smbclient")
            self.assertIn("-N", argv)
        self.assertTrue(summary["null_session"])
        self.assertIn("IPC$", summary["shares"])
        self.assertTrue(summary["verified"])
        self.assertTrue(positive)

    def test_missing_tool_falls_back_to_python(self):
        fallback = {
            "ok": True,
            "smb_signing": "disabled",
            "signing_required": False,
            "signing_enabled": False,
            "signing_mode": 0,
        }
        with patch("backend.tool_provisioner.ensure", return_value={"status": "missing"}), \
                patch("backend.worker_exec.run", side_effect=AssertionError("worker must not run")), \
                patch("backend.domain_network.smb_negotiate_fallback", return_value=fallback) as p_fb:
            summary, positive, _raw = _live_probe(
                "10.0.0.5", 445, "smb", "SMB_SIGNING", project=self.project
            )
        p_fb.assert_called_once()
        self.assertEqual(summary["smb_signing"], "disabled")
        self.assertTrue(summary["verified"])
        self.assertTrue(positive)

    # ---------------------------------------------------------------- SNMP
    def test_snmp_community_snmpwalk_and_oracle(self):
        fixture = 'iso.3.6.1.2.1.1.1.0 = STRING: "Linux router 5.4.0"\n'

        def fake_run(argv, timeout=20, **kwargs):
            return _fake_result(stdout=fixture, argv=argv)

        with patch("backend.tool_provisioner.ensure", return_value={"status": "ready"}), \
                patch("backend.worker_exec.run", side_effect=fake_run) as p_run:
            summary, positive, _raw = _live_probe(
                "10.0.0.5", 161, "snmp", "SNMP_COMMUNITY", project=self.project
            )
            argv = p_run.call_args[0][0]
            self.assertEqual(argv[0], "snmpwalk")
            self.assertIn("-v2c", argv)
            self.assertIn("public", argv)

            res = audit_service(
                self.project, "10.0.0.5", port=161, service="snmp",
                category="SNMP_COMMUNITY", campaign_id="live-snmp",
            )
            self.assertEqual(res["status"], "DONE")
            self.assertEqual(res["verdict"], "VERIFIED")
            ver = verify_finding(finding_id=res["finding_id"])
            self.assertEqual(ver["verdict"], "VERIFIED")
        self.assertEqual(summary["sysdescr"], "Linux router 5.4.0")
        self.assertTrue(summary["snmp_community_readable"])
        self.assertTrue(summary["verified"])
        self.assertTrue(positive)

    # ---------------------------------------------------------------- NFS
    def test_nfs_export_showmount_and_oracle(self):
        fixture = "Export list for 10.0.0.5:\n/export 10.0.0.0/24\n/data *\n"

        def fake_run(argv, timeout=20, **kwargs):
            return _fake_result(stdout=fixture, argv=argv)

        with patch("backend.tool_provisioner.ensure", return_value={"status": "ready"}), \
                patch("backend.worker_exec.run", side_effect=fake_run) as p_run:
            summary, positive, _raw = _live_probe(
                "10.0.0.5", 2049, "nfs", "NFS_EXPORT", project=self.project
            )
            self.assertEqual(p_run.call_args[0][0][0], "showmount")
            res = audit_service(
                self.project, "10.0.0.5", port=2049, service="nfs",
                category="NFS_EXPORT", campaign_id="live-nfs",
            )
            self.assertEqual(res["status"], "DONE")
            self.assertEqual(res["verdict"], "VERIFIED")
            self.assertEqual(verify_finding(finding_id=res["finding_id"])["verdict"], "VERIFIED")
        self.assertEqual(summary["nfs_exports"], ["/export 10.0.0.0/24", "/data *"])
        self.assertTrue(summary["verified"])
        self.assertTrue(positive)

    # ---------------------------------------------------------------- AXFR
    def test_dns_axfr_dig_and_oracle(self):
        fixture = (
            "; <<>> DiG AXFR <<>>\n"
            "example.test. 3600 IN SOA ns1.example.test. admin.example.test. 1 2 3 4 5\n"
            "example.test. 3600 IN NS ns1.example.test.\n"
        )

        def fake_run(argv, timeout=20, **kwargs):
            return _fake_result(stdout=fixture, argv=argv)

        with patch("backend.tool_provisioner.ensure", return_value={"status": "ready"}), \
                patch("backend.worker_exec.run", side_effect=fake_run) as p_run:
            summary, positive, _raw = _live_probe(
                "example.test", 53, "dns", "DNS_ZONE_TRANSFER", project=self.project
            )
            argv = p_run.call_args[0][0]
            self.assertEqual(argv[0], "dig")
            self.assertIn("AXFR", argv)
            res = audit_service(
                self.project, "example.test", port=53, service="dns",
                category="DNS_ZONE_TRANSFER", campaign_id="live-axfr",
            )
            self.assertEqual(res["status"], "DONE")
            self.assertEqual(res["verdict"], "VERIFIED")
            self.assertEqual(verify_finding(finding_id=res["finding_id"])["verdict"], "VERIFIED")
        self.assertEqual(len(summary["axfr_records"]), 2)
        self.assertTrue(summary["verified"])
        self.assertTrue(positive)

    # ---------------------------------------------------------------- TLS
    def test_parse_testssl_json_weak_and_strong(self):
        weak = _parse_testssl_json([
            {"id": "tls1", "severity": "HIGH", "finding": "deprecated"},
            {"id": "tls1_2", "severity": "OK", "finding": "TLSv1.2 is offered"},
        ])
        self.assertTrue(weak["ok"])
        self.assertTrue(weak["tls_weak"])
        self.assertEqual(weak["tls_version"], "TLSv1.0")

        strong = _parse_testssl_json(json.dumps([
            {"id": "tls1_3", "severity": "OK", "finding": "TLSv1.3 is offered"},
            {"id": "tls1_2", "severity": "OK", "finding": "TLSv1.2 is offered"},
        ]))
        self.assertTrue(strong["ok"])
        self.assertFalse(strong["tls_weak"])
        self.assertEqual(strong["tls_version"], "TLSv1.2")
        self.assertFalse(_parse_testssl_json("not json")["ok"])

    def test_tls_weak_testssl_jsonfile_and_oracle(self):
        payload = [
            {"id": "tls1", "severity": "HIGH", "finding": "deprecated"},
            {"id": "tls1_2", "severity": "OK", "finding": "TLSv1.2 is offered"},
        ]
        calls = []

        def fake_run(argv, timeout=60, **kwargs):
            calls.append(list(argv))
            if "--jsonfile" in argv:
                wp = argv[argv.index("--jsonfile") + 1]
                prefix = "/work/evidence/"
                if wp.startswith(prefix):
                    host_path = EVIDENCE_ROOT / wp[len(prefix):]
                    host_path.parent.mkdir(parents=True, exist_ok=True)
                    host_path.write_text(json.dumps(payload), encoding="utf-8")
            return _fake_result(argv=argv)

        with patch("backend.tool_provisioner.ensure", return_value={"status": "ready"}), \
                patch("backend.worker_exec.run", side_effect=fake_run):
            summary, positive, _raw = _live_probe(
                "10.0.0.6", 443, "https", "TLS_WEAK", project=self.project
            )
            self.assertEqual(calls[0][0], "testssl.sh")
            self.assertIn("--jsonfile", calls[0])
            res = audit_service(
                self.project, "10.0.0.6", port=443, service="https",
                category="TLS_WEAK", campaign_id="live-tls",
            )
            self.assertEqual(res["status"], "DONE")
            self.assertEqual(res["verdict"], "VERIFIED")
            self.assertEqual(verify_finding(finding_id=res["finding_id"])["verdict"], "VERIFIED")
        self.assertTrue(summary["tls_weak"])
        self.assertEqual(summary["tls_version"], "TLSv1.0")
        self.assertTrue(summary["verified"])
        self.assertTrue(positive)

    def test_tls_missing_tool_falls_back(self):
        fallback = {
            "ok": True,
            "tls_version": "TLSv1.0",
            "cipher": "RC4-SHA",
            "cipher_bits": 128,
            "tls_weak": True,
            "error": "",
        }
        with patch("backend.tool_provisioner.ensure", return_value={"status": "missing"}), \
                patch("backend.worker_exec.run", side_effect=AssertionError("worker must not run")), \
                patch("backend.domain_network.tls_handshake_fallback", return_value=fallback) as p_fb:
            summary, positive, _raw = _live_probe(
                "10.0.0.7", 443, "https", "TLS_WEAK", project=self.project
            )
        p_fb.assert_called_once()
        self.assertTrue(summary["tls_weak"])
        self.assertTrue(summary["verified"])
        self.assertTrue(positive)

    # ---------------------------------------------------------------- nmap categories
    def test_service_exposure_nmap_xml(self):
        xml = """<?xml version="1.0"?>
<nmaprun scanner="nmap">
  <host><status state="up"/><address addr="10.0.0.8" addrtype="ipv4"/>
    <ports><port protocol="tcp" portid="80"><state state="open"/>
      <service name="http" product="nginx" version="1.25"/></port></ports>
  </host>
</nmaprun>"""

        def fake_run(argv, timeout=40, **kwargs):
            return _fake_result(stdout=xml, argv=argv)

        with patch("backend.tool_provisioner.ensure", return_value={"status": "ready"}), \
                patch("backend.worker_exec.run", side_effect=fake_run) as p_run:
            summary, positive, _raw = _live_probe(
                "10.0.0.8", 80, "http", "SERVICE_EXPOSURE", project=self.project
            )
            argv = p_run.call_args[0][0]
            self.assertEqual(argv[0], "nmap")
            self.assertIn("-oX", argv)
        self.assertEqual(summary["open_ports"], [80])
        self.assertTrue(summary["verified"])
        self.assertTrue(positive)

    # ---------------------------------------------------------------- scope
    def test_live_probe_out_of_scope_makes_no_tool_calls(self):
        scope_policy.upsert_scope(self.project, allowed_cidrs=["10.10.0.0/24"])
        with patch("backend.tool_provisioner.ensure") as p_ensure, \
                patch("backend.worker_exec.run") as p_run:
            summary, positive, _raw = _live_probe(
                "192.168.9.9", 445, "smb", "SMB_SIGNING", project=self.project
            )
            p_ensure.assert_not_called()
            p_run.assert_not_called()
        self.assertFalse(positive)
        self.assertFalse(summary["verified"])
        self.assertTrue(summary.get("skipped_out_of_scope"))


if __name__ == "__main__":
    unittest.main()
