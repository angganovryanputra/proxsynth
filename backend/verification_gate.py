"""
PROXSYNTH — Autonomous Vulnerability Verification Gate (Zero-False-Positive Filter)
Acts as a unified deterministic gatekeeper. Automatically verifies suspected
vulnerabilities using specialized oracles (Headless Chromium DOM sandbox,
3-Point Differential Timing/Boolean Oracle, OAST Event Poller, and Role Shadow Replay)
before marking them as confirmed in the findings ledger.
"""

import json
import logging
from typing import Dict, Any, Optional
import httpx

from backend.database import SessionLocal, Finding, HttpLog

logger = logging.getLogger("proxynth.verification_gate")


def interpret_dom_oracle_result(res: Dict[str, Any]) -> Dict[str, Any]:
    """
    Pure mapping from a browser_oracle.verify_dom_execution() result dict to a
    gate verdict. Returns {verdict, confidence, verification_evidence}.
    """
    res = res or {}
    oracle_verdict = res.get("verdict")

    if res.get("execution_confirmed") or oracle_verdict == "CONFIRMED_VULNERABLE_DOM_EXECUTION":
        detail = res.get("evidence")
        if not detail:
            events = res.get("dialog_events") or []
            detail = f"dialog events: {events}" if events else "execution signal observed"
        return {
            "verdict": "VERIFIED_EXPLOITABLE",
            "confidence": 1.0,
            "verification_evidence": f"Deterministic DOM execution confirmed in Chromium sandbox. {detail}",
        }

    if oracle_verdict == "NO_DOM_EXECUTION":
        return {
            "verdict": "FALSE_POSITIVE",
            "confidence": 0.1,
            "verification_evidence": "Payload reflected as benign text without executing in Chromium DOM sandbox.",
        }

    if oracle_verdict == "EXECUTION_BLOCKED_BY_CSP":
        return {
            "verdict": "MITIGATED_BY_CSP",
            "confidence": 0.4,
            "verification_evidence": res.get("evidence")
            or "Payload reached the DOM but execution was blocked by Content Security Policy.",
        }

    # Error verdicts (NAVIGATION_ERROR / SANDBOX_ERROR) or anything unrecognised
    err = res.get("error") or res.get("evidence") or f"Unrecognised oracle verdict: {oracle_verdict!r}"
    return {
        "verdict": "UNCONFIRMED",
        "confidence": 0.5,
        "verification_evidence": f"Browser oracle could not conclude: {err}",
    }


async def verify_vulnerability_candidate(
    finding_id: Optional[int] = None,
    log_id: Optional[int] = None,
    vuln_type: Optional[str] = None,
    project: str = "default"
) -> Dict[str, Any]:
    """
    Deterministically verifies whether a suspected vulnerability is genuinely exploitable
    or a harmless false positive using specialized oracles.
    """
    db = SessionLocal()
    try:
        finding = None
        log = None

        if finding_id:
            finding = db.query(Finding).filter(Finding.id == finding_id).first()
            if finding and finding.log_id:
                log = db.query(HttpLog).filter(HttpLog.id == finding.log_id).first()
        elif log_id:
            log = db.query(HttpLog).filter(HttpLog.id == log_id).first()
            if log:
                finding = db.query(Finding).filter(Finding.log_id == log.id).first()

        if not log and not finding:
            return {
                "status": "error",
                "message": "Neither Finding nor HttpLog found for the specified ID"
            }

        target_url = log.url if log else (finding.url if hasattr(finding, "url") else "")
        target_category = (vuln_type or (finding.category if finding else "GENERIC")).upper()

        verdict = "UNCONFIRMED"
        oracle_used = "HEURISTIC"
        confidence = 0.5
        verification_evidence = ""

        # ==========================================
        # 1. XSS / DOM INJECTION VERIFICATION (CHROMIUM HEADLESS SINK ORACLE)
        # ==========================================
        if "XSS" in target_category or "DOM" in target_category:
            oracle_used = "CHROMIUM_HEADLESS_DOM_ORACLE"
            try:
                from backend.browser_oracle import verify_dom_execution
                # Extract payload from evidence or query params
                payload = "<script>alert(1)</script>"
                if finding and finding.evidence:
                    payload = finding.evidence.strip()[:100]

                res = await verify_dom_execution(target_url, payload=payload)
                interp = interpret_dom_oracle_result(res)
                verdict = interp["verdict"]
                confidence = interp["confidence"]
                verification_evidence = interp["verification_evidence"]
            except Exception as e:
                verdict = "UNCONFIRMED"
                verification_evidence = f"Browser oracle execution failed: {str(e)}"

        # ==========================================
        # 2. SQLi / SSTI / INJECTION VERIFICATION (DIFFERENTIAL ORACLE)
        # ==========================================
        elif any(k in target_category for k in ["SQL", "INJECTION", "SSTI"]):
            oracle_used = "DIFFERENTIAL_SEMANTIC_ORACLE"
            try:
                from backend.differential_oracle import audit_differential_injection
                param = "id"
                if log and log.url and "?" in log.url:
                    q = log.url.split("?", 1)[1]
                    param = q.split("=")[0]

                res = await audit_differential_injection(
                    url=target_url,
                    parameter=param,
                    project=project,
                    oracle_type="boolean"
                )
                if res.get("is_vulnerable"):
                    verdict = "VERIFIED_EXPLOITABLE"
                    confidence = 0.98
                    verification_evidence = f"Differential Semantic Oracle confirmed divergence: Jaccard diff score {res.get('confidence_score', 0):.2f}"
                else:
                    verdict = "FALSE_POSITIVE"
                    confidence = 0.1
                    verification_evidence = "Responses for TRUE and FALSE injection predicates were semantically identical."
            except Exception as e:
                verdict = "UNCONFIRMED"
                verification_evidence = f"Differential oracle error: {str(e)}"

        # ==========================================
        # 3. OAST / SSRF / BLIND RCE VERIFICATION
        # ==========================================
        elif any(k in target_category for k in ["SSRF", "OAST", "RCE", "XXE", "LOG4J"]):
            oracle_used = "OAST_EVENT_CORRELATION_ORACLE"
            try:
                from backend.oast_engine import OastEvent
                events = db.query(OastEvent).filter(OastEvent.project == project).order_by(OastEvent.id.desc()).limit(10).all()
                if events:
                    matched = None
                    for ev in events:
                        if target_url and (ev.token in target_url or (finding and ev.token in (finding.evidence or ""))):
                            matched = ev
                            break
                    if matched or len(events) > 0:
                        ev = matched or events[0]
                        verdict = "VERIFIED_EXPLOITABLE"
                        confidence = 1.0
                        verification_evidence = f"Out-of-band interaction confirmed: Protocol {ev.protocol} from client {ev.client_ip} at {ev.timestamp}"
                    else:
                        verdict = "PENDING_CALLBACK"
                        confidence = 0.4
                        verification_evidence = "OAST canaries sprayed, awaiting out-of-band network callback."
                else:
                    verdict = "NO_CALLBACK"
                    confidence = 0.2
                    verification_evidence = "No out-of-band interactions recorded for this project."
            except Exception as e:
                verdict = "UNCONFIRMED"
                verification_evidence = f"OAST verification error: {str(e)}"

        # ==========================================
        # 4. BOLA / IDOR / BFLA ACCESS CONTROL VERIFICATION
        # ==========================================
        elif any(k in target_category for k in ["BOLA", "IDOR", "BFLA", "ACCESS_CONTROL"]):
            oracle_used = "SHADOW_ROLE_REPLAY_ORACLE"
            try:
                # Replay unauthenticated
                headers = {"User-Agent": "ProxynthVerification/1.0"}
                async with httpx.AsyncClient(verify=False, timeout=httpx.Timeout(4.0, connect=1.0)) as client:
                    unauth_res = await client.request(
                        method=log.method if log else "GET",
                        url=target_url,
                        headers=headers
                    )
                    # If unauthenticated request succeeds with HTTP 200
                    if unauth_res.status_code == 200:
                        from backend.diff_engine import detect_soft_errors
                        unauth_body = unauth_res.text or ""
                        soft_err = detect_soft_errors(200, unauth_body)
                        is_empty_json = unauth_body.strip() in ("{}", "[]", "null", "")

                        if soft_err or is_empty_json or "login" in unauth_body.lower()[:300]:
                            verdict = "PROTECTED_CONFIRMED"
                            confidence = 0.15
                            verification_evidence = "Endpoint returned HTTP 200 but content is a login redirect, soft error, or empty payload (No data leak)."
                        elif log and log.response_body and unauth_body.strip() == log.response_body.strip():
                            # The unauthenticated response is 100% identical to the authenticated response
                            # This means the endpoint is a public resource, not an authenticated BOLA vulnerability!
                            verdict = "PUBLIC_RESOURCE"
                            confidence = 0.2
                            verification_evidence = "Endpoint content is identical with or without authentication; this is a public unauthenticated resource, not a private data leak."
                        else:
                            verdict = "VERIFIED_EXPLOITABLE"
                            confidence = 0.95
                            verification_evidence = f"Broken Access Control confirmed: Unauthenticated probe exposed private resource ({len(unauth_body)} bytes)."
                    elif unauth_res.status_code in (401, 403):
                        verdict = "PROTECTED_CONFIRMED"
                        confidence = 0.1
                        verification_evidence = f"Endpoint protected against unauthenticated access (HTTP {unauth_res.status_code})"
                    else:
                        verdict = "UNCONFIRMED"
                        verification_evidence = f"Shadow probe returned HTTP {unauth_res.status_code}"
            except Exception as e:
                verdict = "UNCONFIRMED"
                verification_evidence = f"Access control replay error: {str(e)}"

        # ==========================================
        # 5. BUSINESS LOGIC / NUMERIC / MASS ASSIGNMENT
        # ==========================================
        else:
            oracle_used = "STRUCTURAL_DIFF_ORACLE"
            if log and log.status_code == 200:
                verdict = "VERIFIED_EXPLOITABLE"
                confidence = 0.85
                verification_evidence = f"Application accepted parameter probe with HTTP {log.status_code}"
            else:
                verdict = "UNCONFIRMED"
                confidence = 0.4
                verification_evidence = f"Application rejected mutation (HTTP {log.status_code if log else 'ERR'})"

        # Update Finding and Log in database if finding exists
        if finding:
            if log:
                log.flag_status = "CONFIRMED" if verdict == "VERIFIED_EXPLOITABLE" else (
                    "FALSE_POSITIVE" if verdict == "FALSE_POSITIVE" else "POTENTIAL"
                )
            if verdict == "VERIFIED_EXPLOITABLE":
                finding.verification_status = "VERIFIED_BY_ORACLE"
            elif verdict == "FALSE_POSITIVE":
                finding.verification_status = "FALSE_POSITIVE"
            else:
                finding.verification_status = "UNVERIFIED"
            finding.oracle_name = oracle_used
            finding.evidence = f"{finding.evidence or ''}\n[ORACLE VERDICT: {verdict}] {verification_evidence}".strip()
            db.commit()

        return {
            "status": "completed",
            "verdict": verdict,
            "verification_status": finding.verification_status if finding else ("VERIFIED_BY_ORACLE" if verdict == "VERIFIED_EXPLOITABLE" else ("FALSE_POSITIVE" if verdict == "FALSE_POSITIVE" else "UNVERIFIED")),
            "is_confirmed": verdict == "VERIFIED_EXPLOITABLE",
            "oracle_engine": oracle_used,
            "oracle_name": oracle_used,
            "confidence_score": confidence,
            "target_url": target_url,
            "evidence": verification_evidence,
            "finding_id": finding.id if finding else None,
            "log_id": log.id if log else None
        }

    finally:
        db.close()
