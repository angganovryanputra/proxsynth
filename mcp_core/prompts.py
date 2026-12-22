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

Follow the prescriptive 4-phase ProxSynth protocol (Hexagon surface):
0. ONBOARDING:
   - Call `proxsynth_context(action="init_target", target_url="{target_url}", project="<name>")` to set scope, proxy env, and fingerprint the stack.
   - Read `resource://playbooks/hexagon` and `resource://harness/manifest` when you need the tool/action map.

1. RECONNAISSANCE & MAPPING:
   - Call `proxsynth_recon(target="{target_url}")` to fingerprint the technology stack, discover sub-routes, and map the attack surface.
   - Use `proxsynth_recon(target="{target_url}", mode="openapi")` for schema ingestion.

2. TARGETED VULNERABILITY AUDITING:
   - Call `proxsynth_audit(target_url="{target_url}", vuln_focus="auto")` for intent-routed auditing.
   - For multiple routes call `proxsynth_audit(action="batch", target_urls=["{target_url}"], vuln_types=["SQLI", "BOLA", "SSTI", "SSRF", "AUTH_BYPASS"])`.
   - Track frontier and coverage with `proxsynth_context(action="harness_state", harness_action="summary")` and `proxsynth_context(action="coverage")`.

3. DETERMINISTIC ORACLE VERIFICATION (Zero False-Positive Gate):
   - For every flagged anomaly call `proxsynth_verify_and_export(finding_id=<id>, format="verify")`.
   - Cover OAST (blind SSRF), BOLA matrix, and SQLi extraction oracles through the intent routers.

4. DELIVERABLES & REPORTING:
   - Call `proxsynth_verify_and_export(format="sarif")`, `proxsynth_verify_and_export(format="nuclei")`, and `proxsynth_verify_and_export(format="ci_report")` to generate compliant deliverables.
   - Use `proxsynth_autonomous_step(project="<name>")` (or `proxsynth_autonomous_step(target="{target_url}", run_to_completion=True)`) to advance until next_action points to export.
"""

    @mcp.prompt("triage_finding", description="Step-by-step triage and verification guide for a confirmed vulnerability finding")
    def triage_finding_prompt(finding_id: int) -> str:
        return f"""You are triaging Finding #{finding_id} in ProxSynth.

Protocol:
1. Retrieve finding dossier: Call `proxsynth_verify_and_export(finding_id={finding_id}, format="report_markdown")` to inspect the exact HTTP evidence, payload, status code, and oracle verification status.
2. Replay & Validate: Use `proxsynth_traffic(url="<URL>", action="send", ...)` to reproduce the exact HTTP request through the forward proxy, or `proxsynth_traffic(action="diff", log_id_a=<id>, log_id_b=<id>)` for differential evidence.
3. Confirm deterministically: Call `proxsynth_verify_and_export(finding_id={finding_id}, format="verify")`.
4. Assess Business Impact: Determine data exposure risk, authorization bypass level, and CVSS score.
5. Export: Call `proxsynth_verify_and_export(format="sarif")` or `proxsynth_verify_and_export(format="nuclei")`; see `resource://playbooks/finding-triage`.
"""
