"""Regression tests for the deterministic verification gate oracles.

These tests pin the truthfulness contract: a bare HTTP 200 never confirms a
finding, OAST callbacks must be token-correlated and post-finding, and each
vulnerability class dispatches to its own deterministic oracle.
"""

import unittest
import asyncio
from datetime import datetime, timedelta
from unittest.mock import patch, AsyncMock

from backend.database import (
    SessionLocal,
    init_db,
    HttpLog,
    Finding,
    OastEvent,
    ActiveSession,
)
from backend.verification_gate import verify_vulnerability_candidate


class _FakeResponse:
    def __init__(self, status_code, text):
        self.status_code = status_code
        self.text = text


class _FakeAsyncClient:
    def __init__(self, *args, **kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    async def request(self, *args, **kwargs):
        return _FakeResponse(200, "Welcome to our public marketing page. Browse products and pricing.")


class TestVerificationGateOracles(unittest.TestCase):
    def setUp(self):
        init_db()
        self.db = SessionLocal()
        self.project = "test_verification_gate_oracles_proj"
        self._cleanup()

    def _cleanup(self):
        logs = self.db.query(HttpLog).filter(HttpLog.project == self.project).all()
        for l in logs:
            self.db.query(Finding).filter(Finding.log_id == l.id).delete(synchronize_session=False)
            self.db.delete(l)
        self.db.query(OastEvent).filter(OastEvent.project == self.project).delete(synchronize_session=False)
        self.db.query(ActiveSession).filter(ActiveSession.project == self.project).delete(synchronize_session=False)
        self.db.commit()

    def tearDown(self):
        self._cleanup()
        self.db.close()

    # ---------------------------------------------------------------- helpers
    def _make_log(self, url="http://target.local/api/item?id=1", method="GET",
                  req_headers="{}", req_body="", resp_body="", timestamp=None):
        log = HttpLog(
            project=self.project,
            agent_id="primary_agent",
            source="TEST",
            method=method,
            url=url,
            host="target.local",
            path="/api/item",
            status_code=200,
            request_headers=req_headers,
            request_body=req_body,
            response_headers="{}",
            response_body=resp_body,
            timestamp=timestamp or datetime.now(),
        )
        self.db.add(log)
        self.db.commit()
        self.db.refresh(log)
        return log

    def _make_finding(self, log, category, evidence="", payload=None, parameter=None, title="Candidate"):
        finding = Finding(
            log_id=log.id,
            title=title,
            severity="HIGH",
            category=category,
            evidence=evidence,
            verification_status="UNVERIFIED",
            oracle_name="NONE",
            payload=payload,
            parameter=parameter,
        )
        self.db.add(finding)
        self.db.commit()
        self.db.refresh(finding)
        return finding

    # ---------------------------------------------------------------- SQLi
    def test_sqli_positive_uses_differential_oracle_contract(self):
        log = self._make_log()
        finding = self._make_finding(log, "SQL_INJECTION", evidence="id parameter appears injectable")
        mock = AsyncMock(return_value={
            "status": "completed",
            "findings_count": 1,
            "findings": [{"title": "Blind SQLi", "evidence": "boolean divergence"}],
        })
        with patch("backend.differential_oracle.audit_differential_injection", mock):
            res = asyncio.run(verify_vulnerability_candidate(
                finding_id=finding.id, project=self.project
            ))

        kwargs = mock.await_args.kwargs
        self.assertEqual(kwargs["param_name"], "id")
        self.assertEqual(kwargs["method"], "GET")
        self.assertEqual(res["verdict"], "VERIFIED_EXPLOITABLE")
        self.assertEqual(res["verification_status"], "VERIFIED_BY_ORACLE")
        self.assertTrue(res["is_confirmed"])

    def test_sqli_clean_run_is_false_positive(self):
        log = self._make_log()
        finding = self._make_finding(log, "SQL_INJECTION")
        mock = AsyncMock(return_value={"status": "completed", "findings_count": 0, "findings": []})
        with patch("backend.differential_oracle.audit_differential_injection", mock):
            res = asyncio.run(verify_vulnerability_candidate(
                finding_id=finding.id, project=self.project
            ))
        self.assertEqual(res["verdict"], "FALSE_POSITIVE")
        self.assertFalse(res["is_confirmed"])

    # ---------------------------------------------------------------- XSS
    def test_xss_uses_persisted_payload_and_parameter(self):
        log = self._make_log(url="http://target.local/search?q=hello")
        finding = self._make_finding(
            log, "XSS",
            evidence="reflected marker",
            payload="<svg/onload=alert(1)>",
            parameter="q",
        )
        mock = AsyncMock(return_value={
            "execution_confirmed": True,
            "verdict": "CONFIRMED_VULNERABLE_DOM_EXECUTION",
            "evidence": "dialog fired",
            "dialog_events": [{"type": "alert", "message": "1"}],
        })
        with patch("backend.browser_oracle.verify_dom_execution", mock):
            res = asyncio.run(verify_vulnerability_candidate(
                finding_id=finding.id, project=self.project
            ))
        kwargs = mock.await_args.kwargs
        self.assertEqual(kwargs["payload"], "<svg/onload=alert(1)>")
        self.assertEqual(kwargs["param_name"], "q")
        self.assertEqual(res["verdict"], "VERIFIED_EXPLOITABLE")

    def test_xss_never_uses_arbitrary_evidence_as_payload(self):
        log = self._make_log(url="http://target.local/search?q=hello")
        finding = self._make_finding(
            log, "XSS",
            evidence="The q parameter reflects unencoded content in the results page.",
        )
        mock = AsyncMock(return_value={
            "execution_confirmed": False,
            "verdict": "NO_DOM_EXECUTION",
            "evidence": "no execution",
        })
        with patch("backend.browser_oracle.verify_dom_execution", mock):
            asyncio.run(verify_vulnerability_candidate(finding_id=finding.id, project=self.project))
        kwargs = mock.await_args.kwargs
        self.assertNotIn("parameter reflects", kwargs["payload"])
        self.assertIn("<script", kwargs["payload"])

    def test_evidence_stamp_is_idempotent(self):
        log = self._make_log(url="http://target.local/search?q=hello")
        finding = self._make_finding(log, "XSS", payload="<script>alert(1)</script>", parameter="q")
        mock = AsyncMock(return_value={
            "execution_confirmed": True,
            "verdict": "CONFIRMED_VULNERABLE_DOM_EXECUTION",
            "evidence": "dialog fired",
        })
        with patch("backend.browser_oracle.verify_dom_execution", mock):
            asyncio.run(verify_vulnerability_candidate(finding_id=finding.id, project=self.project))
            asyncio.run(verify_vulnerability_candidate(finding_id=finding.id, project=self.project))
        self.db.refresh(finding)
        self.assertEqual(finding.evidence.count("[ORACLE VERDICT:"), 1)

    # ---------------------------------------------------------------- OAST
    def test_oast_unrelated_event_is_not_confirmed(self):
        cutoff = datetime.now()
        self.db.add(OastEvent(
            project=self.project,
            token="tok-unrelated-abc123",
            protocol="HTTP",
            client_ip="10.0.0.9",
            timestamp=datetime.now(),
        ))
        self.db.commit()
        log = self._make_log(url="http://target.local/fetch?url=http://example.com", timestamp=cutoff)
        finding = self._make_finding(log, "SSRF", evidence="url parameter may fetch arbitrary hosts")
        res = asyncio.run(verify_vulnerability_candidate(finding_id=finding.id, project=self.project))
        self.assertFalse(res["is_confirmed"])
        self.assertIn(res["verdict"], ("NO_CALLBACK", "PENDING_CALLBACK"))

    def test_oast_token_matched_event_after_finding_confirms(self):
        cutoff = datetime.now() - timedelta(minutes=5)
        self.db.add(OastEvent(
            project=self.project,
            token="tok-correlated-xyz789",
            protocol="DNS",
            client_ip="10.0.0.9",
            timestamp=datetime.now(),
        ))
        self.db.commit()
        log = self._make_log(
            url="http://target.local/fetch?url=http://tok-correlated-xyz789.oast.local",
            timestamp=cutoff,
        )
        finding = self._make_finding(log, "SSRF", evidence="canary tok-correlated-xyz789")
        res = asyncio.run(verify_vulnerability_candidate(finding_id=finding.id, project=self.project))
        self.assertEqual(res["verdict"], "VERIFIED_EXPLOITABLE")
        self.assertTrue(res["is_confirmed"])

    def test_oast_event_before_finding_is_not_confirmed(self):
        self.db.add(OastEvent(
            project=self.project,
            token="tok-stale-000",
            protocol="HTTP",
            client_ip="10.0.0.9",
            timestamp=datetime.now() - timedelta(hours=2),
        ))
        self.db.commit()
        log = self._make_log(
            url="http://target.local/fetch?url=http://tok-stale-000.oast.local",
            timestamp=datetime.now(),
        )
        finding = self._make_finding(log, "SSRF", evidence="tok-stale-000")
        res = asyncio.run(verify_vulnerability_candidate(finding_id=finding.id, project=self.project))
        self.assertFalse(res["is_confirmed"])

    # ---------------------------------------------------------------- Access control
    def test_access_control_different_public_200_is_not_confirmed(self):
        log = self._make_log(
            url="http://target.local/api/users/42",
            resp_body='{"id": 42, "email": "owner@corp.local", "ssn": "123-45-6789"}',
        )
        finding = self._make_finding(log, "BOLA_IDOR", evidence="object id 42")
        with patch("backend.verification_gate.httpx.AsyncClient", _FakeAsyncClient):
            res = asyncio.run(verify_vulnerability_candidate(finding_id=finding.id, project=self.project))
        self.assertFalse(res["is_confirmed"])
        self.assertIn(res["verdict"], ("PUBLIC_RESOURCE", "PROTECTED_CONFIRMED"))

    def test_access_control_missing_auth_baseline_requires_manual_review(self):
        log = self._make_log(url="http://target.local/api/users/42", resp_body="")
        finding = self._make_finding(log, "BOLA_IDOR")
        with patch("backend.verification_gate.httpx.AsyncClient", _FakeAsyncClient):
            res = asyncio.run(verify_vulnerability_candidate(finding_id=finding.id, project=self.project))
        self.assertFalse(res["is_confirmed"])
        self.assertIn(res["verdict"], ("MANUAL_REVIEW_REQUIRED", "PROTECTED_CONFIRMED"))

    # ---------------------------------------------------------------- LFI / CSRF / upload bare 200
    def test_lfi_bare_200_without_file_signature_is_not_confirmed(self):
        log = self._make_log(url="http://target.local/download?file=report.pdf")
        finding = self._make_finding(log, "LFI_PATH_TRAVERSAL", parameter="file")
        mock = AsyncMock(return_value=None)
        with patch("backend.autonomous_engine._probe_lfi", mock):
            res = asyncio.run(verify_vulnerability_candidate(finding_id=finding.id, project=self.project))
        self.assertFalse(res["is_confirmed"])
        self.assertEqual(res["verdict"], "FALSE_POSITIVE")

    def test_csrf_bare_200_without_auth_session_is_not_confirmed(self):
        log = self._make_log(
            url="http://target.local/api/transfer",
            method="POST",
            req_headers='{"Content-Type": "application/x-www-form-urlencoded"}',
            req_body="amount=100",
        )
        finding = self._make_finding(log, "CSRF", evidence="transfer accepted")
        res = asyncio.run(verify_vulnerability_candidate(finding_id=finding.id, project=self.project))
        self.assertFalse(res["is_confirmed"])
        self.assertEqual(res["verdict"], "MANUAL_REVIEW_REQUIRED")

    def test_upload_bare_200_without_acceptance_signal_is_not_confirmed(self):
        log = self._make_log(url="http://target.local/upload", method="POST")
        finding = self._make_finding(log, "FILE_UPLOAD", evidence="generic page")
        mock = AsyncMock(return_value={
            "status": "SUCCESS",
            "verdict": "SECURE",
            "vulnerabilities": [],
            "tests_executed": [{"test": "php", "status_code": 200, "accepted": False}],
        })
        with patch("backend.upload_auditor.audit_file_upload_engine", mock):
            res = asyncio.run(verify_vulnerability_candidate(finding_id=finding.id, project=self.project))
        self.assertFalse(res["is_confirmed"])
        self.assertEqual(res["verdict"], "FALSE_POSITIVE")

    def test_unknown_category_requires_manual_review(self):
        log = self._make_log()
        finding = self._make_finding(log, "SOMETHING_ELSE")
        res = asyncio.run(verify_vulnerability_candidate(finding_id=finding.id, project=self.project))
        self.assertEqual(res["verdict"], "MANUAL_REVIEW_REQUIRED")
        self.assertEqual(res["verification_status"], "MANUAL_REVIEW_REQUIRED")
        self.assertFalse(res["is_confirmed"])


class TestCorsProbeTruthfulness(unittest.TestCase):
    def setUp(self):
        init_db()

    def _run_probe(self, headers):
        class _Resp:
            def __init__(self, hdrs):
                self.status_code = 200
                self.headers = hdrs

        class _Client:
            def __init__(self, *a, **k):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

            async def request(self, *a, **k):
                return _Resp(headers)

        from backend.autonomous_engine import _probe_cors
        with patch("backend.autonomous_engine.httpx.AsyncClient", _Client):
            return asyncio.run(_probe_cors("http://target.local/api", "GET", {}))

    def test_wildcard_with_credentials_is_not_flagged(self):
        # Access-Control-Allow-Origin: * is browser-invalid for credentialed reads.
        hit = self._run_probe({
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Credentials": "true",
        })
        self.assertIsNone(hit)

    def test_reflected_origin_is_flagged(self):
        hit = self._run_probe({"Access-Control-Allow-Origin": "https://evil.example"})
        self.assertIsNotNone(hit)
        self.assertEqual(hit["allow_origin"], "https://evil.example")


if __name__ == "__main__":
    unittest.main()
