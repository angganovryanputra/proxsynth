"""
Proxsynth MCP - Native MCP Prompts
Exposes cognitive workflow prompts to guide LLMs through autonomous penetration testing and finding triage.
"""

from typing import Optional


def register_prompts(mcp):
    """Registers native MCP prompt templates onto the FastMCP server instance."""

    @mcp.prompt("autonomous_pentest_plan", description="Comprehensive autonomous penetration testing execution plan")
    def autonomous_pentest_plan_prompt(target_url: str, scope: Optional[str] = "all") -> str:
        return f"""You are executing an autonomous web application security assessment against target: {target_url} (Scope: {scope}).

Follow the prescriptive 4-phase ProxSynth protocol:
1. RECONNAISSANCE & MAPPING:
   - Call `proxsynth_recon(target="{target_url}")` to fingerprint the technology stack, discover sub-routes, and map the attack surface.
   - Inspect API endpoints using `proxsynth_recon(target="{target_url}", mode="openapi")` or passive crawler results.

2. TARGETED VULNERABILITY AUDITING:
   - For all identified endpoints, run `proxsynth_batch_audit(target_urls=["{target_url}"], vuln_types=["SQLI", "BOLA", "SSTI", "SSRF", "AUTH_BYPASS"])`.
   - The engine will select contextual Swissky payloads matching the detected tech stack and fuzz each parameter with automatic WAF bypass and dialect extraction.

3. DETERMINISTIC ORACLE VERIFICATION (Zero False-Positive Gate):
   - For every flagged anomaly, trigger the corresponding verification oracle:
     * OAST Oracle for blind SSRF / Out-of-band execution.
     * BOLA Matrix Oracle for broken object-level authorization across identities.
     * SQLi Extraction Oracle for confirmed database banner/version leakage.

4. DELIVERABLES & REPORTING:
   - Call `export_findings_sarif()` (or `proxsynth_verify_and_export(format="sarif")`) and `generate_audit_ci_report()` to generate compliant executive deliverables.
"""

    @mcp.prompt("triage_finding", description="Step-by-step triage and verification guide for a confirmed vulnerability finding")
    def triage_finding_prompt(finding_id: int) -> str:
        return f"""You are triaging Finding #{finding_id} in ProxSynth.

Protocol:
1. Retrieve finding dossier: Call `proxsynth_verify_and_export(finding_id={finding_id}, format="report_markdown")` to inspect the exact HTTP evidence, payload, status code, and oracle verification status.
2. Replay & Validate: Use `proxsynth_traffic` to reproduce the exact HTTP request through the forward proxy.
3. Assess Business Impact: Determine data exposure risk, authorization bypass level, and CVSS score.
4. Remediation Guidance: Generate tailored, tech-stack-specific remediation code patches for developers.
"""
