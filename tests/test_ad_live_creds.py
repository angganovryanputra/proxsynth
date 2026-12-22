"""Regression tests for live AD credential resolution, secret-safe execution,
Kerberos ccache handling and controlled ACL write verification."""

from __future__ import annotations

import base64
import json
import os
import shutil
import unittest
import uuid
from unittest import mock

from sqlalchemy import func

from backend import oracles  # noqa: F401  (registers AD oracles)
from backend import worker_exec
from backend.ad_graph import (
    execute_role,
    redact_command_args,
    resolve_ad_credentials,
    verify_acl_edge_live,
)
from backend.coverage_taxonomy import std_control
from backend.database import (
    ADCertificateTemplate,
    ADDomainInfo,
    ADEdge,
    ADObject,
    ActiveSession,
    DomainCoverageCell,
    EngagementScope,
    EvidenceRecord,
    Finding,
    ProtocolExchange,
    SessionLocal,
    ToolCapability,
    init_db,
)
from backend.evidence_store import EVIDENCE_ROOT, verify_evidence
from backend.finding_store import record_finding
from backend.oracles.registry import verify_finding
from backend.scope_policy import upsert_scope
from backend.tool_provisioner import reset_cache

ASREP_SAMPLE = "$krb5asrep$23$svc@CORP.LAB:abcdef0123456789abcdef0123456789"
KERB_SAMPLE = "$krb5tgs$23$*svc_sql$CORP.LAB$MSSQLSvc/dc.corp.lab:1433*$ABCDEF0123456789"

_ENV_KEYS = (
    "PROXSYNTH_TOOL_PROVIDER",
    "PROXSYNTH_LIVE",
    "PROXSYNTH_AD_USER",
    "PROXSYNTH_AD_PASS",
    "PROXSYNTH_AD_DOMAIN",
    "PROXSYNTH_AD_DC",
    "PROXSYNTH_AD_CCACHE",
    "PROXSYNTH_AD_LIVE_WRITE",
)


def execute_role_api(role, inputs, project):
    import asyncio

    return asyncio.run(execute_role(role=role, inputs=inputs, project=project, campaign_id="camp1"))


class TestAdLiveCreds(unittest.TestCase):
    def setUp(self):
        init_db()
        self._saved_env = {k: os.environ.get(k) for k in _ENV_KEYS}
        for k in (
            "PROXSYNTH_LIVE",
            "PROXSYNTH_AD_USER",
            "PROXSYNTH_AD_PASS",
            "PROXSYNTH_AD_DOMAIN",
            "PROXSYNTH_AD_DC",
            "PROXSYNTH_AD_CCACHE",
            "PROXSYNTH_AD_LIVE_WRITE",
        ):
            os.environ.pop(k, None)
        os.environ["PROXSYNTH_TOOL_PROVIDER"] = "mock"
        reset_cache()
        self.project = f"test_ad_live_{uuid.uuid4().hex[:10]}"
        out_root = EVIDENCE_ROOT / "_worker_out"
        self._worker_out_before = {p.name for p in out_root.iterdir()} if out_root.exists() else set()

    def tearDown(self):
        try:
            self._cleanup()
        finally:
            for k, v in self._saved_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
            reset_cache()

    def _cleanup(self):
        proj = self.project.strip().lower()
        db = SessionLocal()
        try:
            db.expire_all()
            ev_ids = [
                r.evidence_id
                for r in db.query(EvidenceRecord).filter(EvidenceRecord.project == proj).all()
            ]
            if ev_ids:
                db.query(Finding).filter(Finding.evidence_id.in_(ev_ids)).delete(synchronize_session=False)
            db.query(ProtocolExchange).filter(ProtocolExchange.project == proj).delete(synchronize_session=False)
            db.query(EvidenceRecord).filter(EvidenceRecord.project == proj).delete(synchronize_session=False)
            db.query(ADObject).filter(ADObject.project == proj).delete(synchronize_session=False)
            db.query(ADEdge).filter(ADEdge.project == proj).delete(synchronize_session=False)
            db.query(ADCertificateTemplate).filter(ADCertificateTemplate.project == proj).delete(synchronize_session=False)
            db.query(ADDomainInfo).filter(ADDomainInfo.project == proj).delete(synchronize_session=False)
            db.query(DomainCoverageCell).filter(DomainCoverageCell.project == proj).delete(synchronize_session=False)
            db.query(EngagementScope).filter(EngagementScope.project == proj).delete(synchronize_session=False)
            db.query(ActiveSession).filter(func.lower(ActiveSession.project) == proj).delete(synchronize_session=False)
            db.query(ToolCapability).filter(ToolCapability.project == proj).delete(synchronize_session=False)
            db.commit()
        finally:
            db.close()
        try:
            shutil.rmtree(EVIDENCE_ROOT / proj, ignore_errors=True)
        except Exception:
            pass
        out_root = EVIDENCE_ROOT / "_worker_out"
        if out_root.exists():
            for p in list(out_root.iterdir()):
                if p.name not in self._worker_out_before:
                    if p.is_dir():
                        shutil.rmtree(p, ignore_errors=True)
                    else:
                        try:
                            p.unlink()
                        except Exception:
                            pass

    # ------------------------------------------------------------- credentials
    def test_resolve_credentials_inputs_env_vault(self):
        res = resolve_ad_credentials(
            self.project,
            "corp.lab",
            {"username": "alice", "password": "InpPass1!", "domain": "corp.lab", "dc_ip": "10.0.0.5"},
        )
        self.assertEqual(res["username"], "alice")
        self.assertEqual(res["password"], "InpPass1!")
        self.assertEqual(res["domain"], "corp.lab")
        self.assertEqual(res["dc"], "10.0.0.5")
        self.assertEqual(res["source"], "inputs")
        self.assertEqual(res["ticket_path"], "")

        env = {
            "PROXSYNTH_AD_USER": "envuser",
            "PROXSYNTH_AD_PASS": "EnvPass2!",
            "PROXSYNTH_AD_DOMAIN": "corp.lab",
            "PROXSYNTH_AD_DC": "10.0.0.6",
        }
        with mock.patch.dict(os.environ, env, clear=False):
            res_env = resolve_ad_credentials(self.project, "corp.lab", {})
        self.assertEqual(res_env["username"], "envuser")
        self.assertEqual(res_env["password"], "EnvPass2!")
        self.assertEqual(res_env["domain"], "corp.lab")
        self.assertEqual(res_env["dc"], "10.0.0.6")
        self.assertEqual(res_env["source"], "env")

        db = SessionLocal()
        try:
            row = ActiveSession(
                project=self.project.upper(),
                domain="corp.lab",
                identity_role="primary",
                is_active=True,
            )
            row.set_encrypted_state({"username": "svc", "password": "Sup3rSecret!", "source": "MANUAL"})
            db.add(row)
            db.commit()
        finally:
            db.close()
        res_vault = resolve_ad_credentials(self.project, "corp.lab", {})
        self.assertEqual(res_vault["username"], "svc")
        self.assertEqual(res_vault["password"], "Sup3rSecret!")
        self.assertEqual(res_vault["source"], "vault")

    def test_resolve_credentials_vault_basic_auth_and_domain_suffix(self):
        token = base64.b64encode(b"bob:B0bSecret!").decode("ascii")
        db = SessionLocal()
        try:
            row = ActiveSession(
                project=self.project,
                domain="dc.sub.lab",
                identity_role="primary",
                is_active=True,
            )
            row.set_encrypted_state({
                "auth_headers": {"Authorization": f"Basic {token}"},
                "source": "BROWSER",
            })
            db.add(row)
            db.commit()
        finally:
            db.close()
        res = resolve_ad_credentials(self.project, "sub.lab", {})
        self.assertEqual(res["username"], "bob")
        self.assertEqual(res["password"], "B0bSecret!")
        self.assertEqual(res["source"], "vault")

        db = SessionLocal()
        try:
            db.query(ActiveSession).filter(
                func.lower(ActiveSession.project) == self.project.lower()
            ).update({"is_active": False})
            db.commit()
        finally:
            db.close()
        res_inactive = resolve_ad_credentials(self.project, "sub.lab", {})
        self.assertEqual(res_inactive["username"], "")
        self.assertEqual(res_inactive["password"], "")

    def test_redact_command_args_masks_secrets(self):
        args = [
            "impacket-GetUserSPNs",
            "corp.lab/alice:SuperSecret!",
            "-p",
            "AnotherSecret",
            "--password=ThirdSecret",
        ]
        red = redact_command_args(args, secrets=["SuperSecret!"])
        joined = " ".join(red)
        self.assertNotIn("SuperSecret!", joined)
        self.assertNotIn("AnotherSecret", joined)
        self.assertNotIn("ThirdSecret", joined)
        dv = " ".join(redact_command_args(["nxc", "smb", "dc", "-u", "alice", "-p", "PlainPass123"]))
        self.assertNotIn("PlainPass123", dv)

    # --------------------------------------------------------------- live mock
    def _fake_runner(self, calls):
        def _run(argv, **kwargs):
            calls.append({"argv": list(argv), "kwargs": dict(kwargs)})
            joined = " ".join(str(a) for a in argv)
            stdout = ""
            if '"dig"' in joined or joined.startswith("dig "):
                stdout = "0 100 389 dc01.corp.lab.\n"
            elif "ldapsearch" in joined:
                if "(objectClass=user)" in joined:
                    stdout = "sAMAccountName: alice\nsAMAccountName: bob\n"
                else:
                    stdout = (
                        "dn:\ndn:\nrootDomainNamingContext: DC=corp,DC=lab\n"
                        "namingContexts: DC=corp,DC=lab\n"
                    )
            elif "nxc" in joined:
                stdout = (
                    "SMB 10.0.0.5 445 DC01 [*] Windows Server 2022\n"
                    "SMB 10.0.0.5 445 DC01 [+] corp.lab\\alice\n"
                    "signing:False\n"
                    "Minimum password length: 7\n"
                    "Password complexity: Enabled\n"
                    "Lockout threshold: 0\n"
                    "Maximum password age: 42 days\n"
                )
            elif "impacket-GetNPUsers" in joined:
                stdout = f"some banner\n{ASREP_SAMPLE}\n"
            elif "impacket-GetUserSPNs" in joined:
                stdout = f"some banner\n{KERB_SAMPLE}\n"
            elif "bloodhound-python" in joined:
                stdout = ""
            elif "certipy" in joined:
                stdout = ""
            return {
                "ok": True,
                "returncode": 0,
                "stdout": stdout,
                "stderr": "",
                "provider": "docker",
                "argv": list(argv),
                "duration_ms": 0,
            }
        return _run

    def _provider_stub(self):
        return {
            "capability_id": "x",
            "status": "ready",
            "binary": "x",
            "version": "1.0",
            "path": "/usr/bin/x",
            "source": "mock",
        }

    def test_live_collect_docker_secret_env_and_parsers(self):
        os.environ["PROXSYNTH_LIVE"] = "1"
        calls = []
        password = "S3cretP@ss!"
        inputs = {
            "domain": "corp.lab",
            "username": "alice",
            "password": password,
            "dc_ip": "10.0.0.5",
        }
        with mock.patch("backend.worker_exec.resolve_provider", return_value="docker"), \
                mock.patch("backend.tool_provisioner.ensure", return_value=self._provider_stub()), \
                mock.patch("backend.worker_exec.run", side_effect=self._fake_runner(calls)):
            res_anon = execute_role_api("ad:anon_enum", inputs, self.project)
            res_roast = execute_role_api("ad:roast_audit", inputs, self.project)

        self.assertEqual(res_anon["status"], "DONE")
        anon_cats = {f["category"] for f in res_anon["findings"]}
        self.assertTrue(
            {"ANON_LDAP_ENUM", "USERNAME_ENUM", "PASSWORD_POLICY", "SMB_SIGNING_RELAY"} <= anon_cats,
            anon_cats,
        )
        self.assertTrue(all(f["oracle_verdict"] == "VERIFIED" for f in res_anon["findings"]))

        self.assertEqual(res_roast["status"], "DONE")
        roast_cats = {f["category"] for f in res_roast["findings"]}
        self.assertTrue({"ASREP_ROASTABLE", "KERBEROASTABLE"} <= roast_cats, roast_cats)
        self.assertTrue(all(f["oracle_verdict"] == "VERIFIED" for f in res_roast["findings"]))

        self.assertTrue(calls)
        secret_calls = []
        for c in calls:
            for arg in c["argv"]:
                self.assertNotIn(password, str(arg))
            env = c["kwargs"].get("env")
            if isinstance(env, dict):
                other_env = {k: v for k, v in env.items() if k != "PROXSYNTH_AD_PASS"}
                self.assertNotIn(password, json.dumps(other_env))
                if env.get("PROXSYNTH_AD_PASS") == password:
                    secret_calls.append(c)
        self.assertTrue(secret_calls, "expected docker calls carrying PROXSYNTH_AD_PASS env")
        scripts = [
            c["argv"][2]
            for c in secret_calls
            if len(c["argv"]) >= 3 and c["argv"][:2] == ["sh", "-lc"]
        ]
        self.assertTrue(scripts)
        self.assertTrue(all("$PROXSYNTH_AD_PASS" in s for s in scripts), scripts)
        self.assertTrue(any("nxc" in s and "-p" in s for s in scripts), scripts)
        self.assertTrue(any("impacket-GetUserSPNs" in s for s in scripts), scripts)
        self.assertTrue(any("impacket-GetNPUsers" in s for s in scripts), scripts)

        db = SessionLocal()
        try:
            evs = db.query(EvidenceRecord).filter(
                EvidenceRecord.project == self.project.strip().lower()
            ).all()
            self.assertTrue(evs)
            for ev in evs:
                blob = (ev.summary_json or "") + (ev.raw_excerpt or "")
                self.assertNotIn(password, blob)
        finally:
            db.close()

    def test_live_collect_kerberos_ccache_env_and_args(self):
        os.environ["PROXSYNTH_LIVE"] = "1"
        proj_dir = EVIDENCE_ROOT / self.project.strip().lower()
        proj_dir.mkdir(parents=True, exist_ok=True)
        ticket = proj_dir / "user.ccache"
        ticket.write_bytes(b"ccache-test-bytes")
        expected_worker = worker_exec.to_worker_path(str(ticket))
        self.assertTrue(expected_worker and expected_worker.startswith("/work/evidence/"))

        calls = []
        inputs = {
            "domain": "corp.lab",
            "username": "alice",
            "dc_ip": "10.0.0.5",
            "ticket_path": str(ticket),
        }
        with mock.patch("backend.worker_exec.resolve_provider", return_value="docker"), \
                mock.patch("backend.tool_provisioner.ensure", return_value=self._provider_stub()), \
                mock.patch("backend.worker_exec.run", side_effect=self._fake_runner(calls)):
            res = execute_role_api("ad:discover", inputs, self.project)

        self.assertEqual(res["status"], "DONE")
        kc_calls = [
            c
            for c in calls
            if isinstance(c["kwargs"].get("env"), dict)
            and c["kwargs"]["env"].get("KRB5CCNAME") == expected_worker
        ]
        self.assertTrue(kc_calls, "expected worker calls with KRB5CCNAME env")
        scripts = [
            c["argv"][2]
            for c in kc_calls
            if len(c["argv"]) >= 3 and c["argv"][:2] == ["sh", "-lc"]
        ]
        self.assertTrue(any("-k" in s and "-no-pass" in s for s in scripts), scripts)
        self.assertTrue(any("impacket" in s for s in scripts), scripts)
        all_scripts = [
            c["argv"][2]
            for c in calls
            if len(c["argv"]) >= 3 and c["argv"][:2] == ["sh", "-lc"]
        ]
        self.assertFalse(any("bloodhound-python" in s for s in all_scripts), all_scripts)

    # ------------------------------------------------------------- ACL verify
    def test_verify_acl_edge_live_scope_and_gates(self):
        os.environ["PROXSYNTH_AD_LIVE_WRITE"] = "1"
        upsert_scope(self.project, allowed_domains=["lab.local"])
        res = verify_acl_edge_live(
            self.project,
            "alice",
            "bob",
            "GenericAll",
            dc="dc.corp.example",
            allow_write=True,
            fixture={"before": "old", "after": "new"},
        )
        self.assertEqual(res["status"], "DENIED")
        self.assertIn("OUT_OF_SCOPE", res["reason"])
        self.assertEqual(res["evidence_id"], "")

        db = SessionLocal()
        try:
            db.query(EngagementScope).filter(
                EngagementScope.project == self.project.strip().lower()
            ).delete(synchronize_session=False)
            db.commit()
        finally:
            db.close()

        res_no_write = verify_acl_edge_live(
            self.project,
            "alice",
            "bob",
            "GenericAll",
            dc="dc.corp.lab",
            allow_write=False,
            fixture={"before": "old", "after": "new"},
        )
        self.assertEqual(res_no_write["status"], "UNVERIFIED")
        self.assertEqual(res_no_write["evidence_id"], "")

        os.environ.pop("PROXSYNTH_AD_LIVE_WRITE", None)
        res_env_off = verify_acl_edge_live(
            self.project,
            "alice",
            "bob",
            "GenericAll",
            dc="dc.corp.lab",
            allow_write=True,
            fixture={"before": "old", "after": "new"},
        )
        self.assertEqual(res_env_off["status"], "UNVERIFIED")
        self.assertEqual(res_env_off["reason"], "LIVE_WRITE_ENV_DISABLED")
        self.assertEqual(res_env_off["evidence_id"], "")

        db = SessionLocal()
        try:
            self.assertEqual(
                db.query(EvidenceRecord).filter(
                    EvidenceRecord.project == self.project.strip().lower()
                ).count(),
                0,
            )
        finally:
            db.close()

    def test_verify_acl_edge_live_fixture_verified_and_oracle(self):
        os.environ["PROXSYNTH_AD_LIVE_WRITE"] = "1"
        res = verify_acl_edge_live(
            self.project,
            "alice",
            "bob",
            "GenericAll",
            dc="dc.corp.lab",
            allow_write=True,
            fixture={"before": "description=old", "after": "description=old|marker"},
        )
        self.assertEqual(res["status"], "VERIFIED")
        self.assertEqual(res["method"], "fixture_simulated_acl_write")
        self.assertTrue(res["evidence_id"])
        self.assertNotEqual(res["before"], res["after"])
        ev_check = verify_evidence(res["evidence_id"])
        self.assertTrue(ev_check["valid"], ev_check)
        self.assertEqual(ev_check["platform"], "AD")

        rec = record_finding(
            self.project,
            title="AD ACL write confirmed: alice -[GenericAll]-> bob",
            severity="HIGH",
            category="ACL_ABUSE_PATH",
            platform="AD",
            evidence_id=res["evidence_id"],
            evidence_text=json.dumps({"before": res["before"], "after": res["after"]}),
            description="Controlled reversible LDAP attribute write confirmed the ACL edge.",
            control_ref=std_control("AD", "ACL_ABUSE_PATH"),
            mitre_attack_id=std_control("AD", "ACL_ABUSE_PATH"),
        )
        self.assertEqual(rec["status"], "created")
        ver = verify_finding(finding_id=rec["finding"]["id"], project=self.project)
        self.assertEqual(ver["verdict"], "VERIFIED")
        self.assertEqual(ver["oracle_name"], "AD_ACL_ABUSE_PATH_ORACLE")
        self.assertEqual((ver.get("meta") or {}).get("reason"), "ACL_WRITE_CONFIRMED")

    def test_execute_role_acl_pathfind_verify_acl_fixture(self):
        os.environ["PROXSYNTH_AD_LIVE_WRITE"] = "1"
        upsert_scope(self.project, allowed_domains=["corp.lab"])
        # Seed a graph edge via upsert + verify_acl through execute_role.
        from backend.ad_graph import upsert_ad_edge

        upsert_ad_edge(self.project, "camp1", src="alice", dst="bob", relation="GenericAll")
        res = execute_role_api(
            "ad:acl_pathfind",
            {
                "domain": "corp.lab",
                "verify_acl": True,
                "allow_write": True,
                "acl_fixture": {"before": "old", "after": "new"},
                "dc_ip": "dc.corp.lab",
            },
            self.project,
        )
        self.assertEqual(res["status"], "DONE")
        self.assertIn("acl_verification", res)
        self.assertTrue(res["acl_verification"])
        self.assertEqual(res["acl_verification"][0]["status"], "VERIFIED")
        self.assertTrue(res["acl_verification"][0]["evidence_id"])


if __name__ == "__main__":
    unittest.main()
