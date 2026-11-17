# ⚡ PROXSYNTH: Autonomous AI Security Interception Proxy & Cognitive Bug Bounty Gateway

> **An Agent-First HTTP/HTTPS Interception Proxy, FastMCP 2.0 Security Gateway, and Autonomous Bug Bounty Powerhouse.**  
> Built from the ground up for Autonomous AI Pentesting Agents (*Claude Code*, *Cursor*, *Windsurf*, *OpenCode*, *Hermes*, and *Antigravity*) communicating over the **Model Context Protocol (FastMCP 2.0+)**.

[![Release](https://img.shields.io/badge/Release-v0.3.2--powerhouse-orange.svg)](#-overview)
[![Tests](https://img.shields.io/badge/Tests-46%2F46%20Passing%20(100%25)-brightgreen.svg)](#-rigorous-testing--verification-46-tests-passing)
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://python.org)
[![FastMCP](https://img.shields.io/badge/FastMCP-2.0%2B%20JSON--RPC-8b5cf6.svg)](#-complete-fastmcp-tools-reference)
[![Cognitive Hexagon](https://img.shields.io/badge/Cognitive%20Hexagon-9%20Super--Tools%20(90%25%20Token%20Cut)-ec4899.svg)](#1-the-cognitive-pentest-hexagon-90-prompt-token-cut)
[![Swissky Vault](https://img.shields.io/badge/Swissky%20Payloads-266%2B%20Curated%20Vectors-f59e0b.svg)](#2-curated-swissky-payload-vault-payloadsallthethings)
[![Anti-Hallucination](https://img.shields.io/badge/Anti--Hallucination-Ground--Truth%20Oracles-06b6d4.svg)](#5-deterministic-ground-truth-oracles--anti-hallucination-gates)
[![BOLA Matrix](https://img.shields.io/badge/BOLA%20Matrix-Autonomous%20Neighbor%20Replay-10b981.svg)](#3-autonomous-bola--idor-matrix-with-neighbor-offset-replay)
[![In-House OAST](https://img.shields.io/badge/In--House%20OAST-HTTP%20%7C%20DNS%20%3A5353%20%7C%20LDAP%20%3A1390-38bdf8.svg)](#4-in-house-multi-protocol-oast-listener--correlation-engine)
[![SARIF v2.1.0](https://img.shields.io/badge/SARIF-OASIS%20v2.1.0%20(GitHub%20Scanning)-6366f1.svg)](#7-enterprise-sarif-v210--reproducible-nuclei-exports)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](#-license--ethics)

---

## 📑 Table of Contents
- [📌 Why Proxsynth? (Traditional Proxies vs. Proxsynth)](#-why-proxsynth-traditional-proxies-vs-proxsynth)
- [🏗️ System Architecture & Workflow](#️-system-architecture--workflow)
- [🔥 Core Capabilities: Powerhouse v3](#-core-capabilities-powerhouse-v3)
  - [1. The Cognitive Pentest Hexagon (90% Prompt Token Cut)](#1-the-cognitive-pentest-hexagon-90-prompt-token-cut)
  - [2. Curated Swissky Payload Vault (PayloadsAllTheThings)](#2-curated-swissky-payload-vault-payloadsallthethings)
  - [3. Autonomous BOLA / IDOR Matrix with Neighbor Offset Replay](#3-autonomous-bola--idor-matrix-with-neighbor-offset-replay)
  - [4. In-House Multi-Protocol OAST Listener & Correlation Engine](#4-in-house-multi-protocol-oast-listener--correlation-engine)
  - [5. Deterministic Ground-Truth Oracles & Anti-Hallucination Gates](#5-deterministic-ground-truth-oracles--anti-hallucination-gates)
  - [6. Match & Replace Dynamic Engine & WAF Evasion Presets](#6-match--replace-dynamic-engine--waf-evasion-presets)
  - [7. Enterprise SARIF v2.1.0 & Reproducible Nuclei Exports](#7-enterprise-sarif-v210--reproducible-nuclei-exports)
  - [8. Multi-Hop Exploit Chainer & PoC Generator](#8-multi-hop-exploit-chainer--poc-generator)
- [🖥️ Cyberpunk SOC Web Dashboard](#️-cyberpunk-soc-web-dashboard)
- [🚀 Quick Start (3 Minutes)](#-quick-start-3-minutes)
- [🔌 MCP Client Integrations (Claude Code, Cursor, Windsurf, Antigravity)](#-mcp-client-integrations)
- [🛠️ Complete FastMCP Tools Reference](#️-complete-fastmcp-tools-reference)
- [🧪 Rigorous Testing & Verification (46 Tests Passing)](#-rigorous-testing--verification-46-tests-passing)
- [⚖️ License & Ethics](#️-license--ethics)

---

## 📌 Why Proxsynth? (Traditional Proxies vs. Proxsynth)

Traditional penetration testing proxies (*Burp Suite*, *Caido*, *mitmproxy*, *OWASP ZAP*) were designed decades ago for manual point-and-click human operators. When hooked to modern autonomous LLM agents, they trigger severe bottlenecks:

| Operational Bottleneck | Burp Suite / Caido / ZAP | PROXSYNTH Autonomous Powerhouse |
| :--- | :--- | :--- |
| **Token Exhaustion** | Dumps 100KB–1MB raw HTML/CSS/JS bodies into context. | **90–97% Token Compression:** Semantic Distiller auto-extracts high-value forms, inputs, and reflected strings (`proxsynth_compress_context`). |
| **Prompt Bloat (Schema)** | Massive 100+ tool schemas consume ~30,000 prompt tokens per turn. | **Tri-Tier Registry:** Hexagon Mode exposes 9 intent-driven super-tools cutting prompt schema tokens by **~90%** (~3,000 tokens). |
| **Hallucinated Findings ("AI Slop")** | LLM guesses vulnerabilities from reflected strings without proof. | **Deterministic Verification Oracles:** Headless Playwright DOM screenshot proof (`evidence/xss_proof_{hash}.png`), 3-point diff, and OAST correlation stamps `VERIFIED_BY_ORACLE`. |
| **Fictitious Path Guessing** | Agent invents nonexistent URLs, wasting dozens of rounds. | **Pre-Flight Route Reality Filter:** Intercepts speculative URLs and rejects unobserved paths before any network round-trip. |
| **BOLA / IDOR Testing** | Requires manual multi-account session setup and manual cookie swapping. | **Autonomous Neighbor Replay:** Automatically mutates integer IDs (`id + 1`, `id - 1`, `1`) and tabulates cross-role access matrix with secondary identities. |
| **Payload Ingestion** | Generic payloads that ignore the target tech stack. | **Curated Swissky Vault:** 266+ production-tested vectors (Spring, Express, Flask, Django, Laravel, Rails, Go) mapped by parameter semantic context. |
| **Out-of-Band (OAST) Setup** | External setup needed (interactsh / Collaborator). | **In-House Multi-Protocol OAST:** Built-in HTTP, DNS (`:5353`), and LDAP (`:1390`) listeners with **HMAC-SHA256 Webhook Dispatch**. |
| **Subprocess Proxy Bypass** | CLI tools (`curl`, `nmap`, `sqlmap`, Python scripts) bypass proxy. | **Transparent Interception:** `sitecustomize.py` and `proxy_tunnel_wrapper.py` automatically route subprocesses through `:8088` and trust generated CA. |
| **Session Expiration** | Expired tokens cause cascading 401 Unauthorized crashes. | **Session Auto-Refresher:** Monitors proxy stream, auto-detects 401s, executes auth macros, and retries with `X-Proxsynth-Session-Refreshed: TRUE`. |
| **WAF Bans & Rate Limits** | Immediate 429/403 blocks abort pentest runs. | **Forward Proxy Auto-Healing:** Exponential backoff on 429/503 and auto-spoofed evasion headers on 403/406 with `X-Proxsynth-AutoHealed: TRUE`. |
| **DevSecOps Integration** | Proprietary or raw text reports. | **Enterprise OASIS SARIF v2.1.0 & Nuclei YAML:** Direct ingestion into GitHub Advanced Security, GitLab Dashboards, and CI/CD pipelines. |

---

## 🏗️ System Architecture & Workflow

### End-to-End Autonomous Closed-Loop Pentest Architecture

```mermaid
flowchart TD
    subgraph S1["1. INGESTION & INTERFACE TIER"]
        A1["AI Pentesting Agents<br/>(Claude Code / Cursor / Windsurf / Antigravity)"] -->|FastMCP 2.0 JSON-RPC| B["PROXSYNTH GATEWAY (:8000)"]
        A2["Human Security Operator<br/>(Cyberpunk SOC Web Console)"] -->|REST API / WebSockets| B
        A3["External CLI Tools<br/>(curl / nmap / nuclei / sqlmap)"] -->|proxsynth-exec & sitecustomize| C1["Forward MITM Proxy (:8088)"]
    end

    subgraph S2["2. GUARDRAILS & INPUT GATE"]
        B --> G1{"Scope & Guardrails<br/>URL Evaluator"}
        G1 -->|Blocked Pattern / Dangerous Route| G2["Reject: 403 Scope Restricted<br/>(/delete-account, /reset-db, /purge, /logout)"]
        G1 -->|Authorized In-Scope| G3{"Idempotency & Rate Gate"}
        G3 -->|Duplicate Key In-Progress| G4["409 Conflict / 422 Mismatch"]
        G3 -->|Valid Request| HEX
    end

    subgraph S3["3. COGNITIVE ORCHESTRATION ENGINE"]
        HEX["Cognitive Pentest Hexagon<br/>(PROXSYNTH_TOOL_MODE=hexagon, ~90% Token Reduction)"]
        HEX --- H1["proxsynth_recon<br/>(Passive CT, Port Scan, JS Miner, Tech Fingerprint)"]
        HEX --- H2["proxsynth_traffic<br/>(Semantic Diffing, Distiller, WAF Auto-Heal, Reality Filter)"]
        HEX --- H3["proxsynth_audit<br/>(Swissky Vault Fuzzing, BOLA Matrix, BFLA, Logic)"]
        HEX --- H4["proxsynth_session<br/>(3-Way Identity Swap: User A / User B / Anon)"]
        HEX --- H5["proxsynth_verify_and_export<br/>(DOM Oracle Proof, Nuclei YAML, SARIF v2.1.0)"]
        HEX --- H6["proxsynth_autonomous_step<br/>(Hypothesis Working Memory & State Machine)"]
        HEX --- H7["proxsynth_compress_context<br/>(Response Distiller & Token Clamping)"]
        HEX --- H8["proxsynth_harness_state<br/>(Live Pentest Ledger & Attack Frontier)"]
        HEX --- H9["proxsynth_execute<br/>(Sandboxed CLI Tool Execution via Proxy)"]
    end

    subgraph S4["4. EXECUTION & ACTIVE TESTING CORE"]
        HEX --> C1
        C1 -->|Match & Replace Dynamic Vars| TGT["Target Systems & APIs<br/>(Web, REST, GraphQL, Microservices)"]
        C1 -->|Token Expired 401| CR["Session Auto-Refresher<br/>(Zero-Human Re-Auth Macro)"]
        CR -->|X-Proxsynth-Session-Refreshed| TGT
        HEX --> OAST["In-House OAST Engine<br/>(DNS :5353 / LDAP :1390 / HTTP)"]
        TGT -.->|Blind SSRF / JNDI Callback| OAST
        HEX --> SWRM["Distributed Swarm Workers<br/>(Adaptive Token-Bucket Limiter)"]
        SWRM --> TGT
    end

    subgraph S5["5. DETERMINISTIC VERIFICATION GATE"]
        TGT --> VG["Verification Gate"]
        VG -->|XSS Candidate| DOM["Sandboxed Chromium DOM Oracle<br/>(Alert/Sink Execution + Screenshot Proof)"]
        VG -->|BOLA / Logic Delta| ORAC["Structural & Statistical Differential Oracle<br/>(Welch's t-test + Soft-Error Evaluation)"]
        VG -->|OAST Blind Hit| CORR["Async OAST Correlation Oracle<br/>(Token matching & VERIFIED_BY_ORACLE)"]
        DOM -->|Immutable Evidence| EV["evidence/xss_proof_{hash}.png"]
    end

    subgraph S6["6. PERSISTENCE & LIVE OBSERVABILITY"]
        VG --> DB[("SQLite WAL State Store<br/>(proxsynth.db)")]
        DB --> WS["Real-time WebSocket Broadcaster<br/>(/ws, /ws/terminal)"]
        WS --> UI["Cyberpunk SOC Dashboard (:8000)<br/>- Dual-Pane Split Inspector<br/>- Intercept Headers Editor<br/>- Fuzzer Abort Controller<br/>- Interactive Cytoscape Attack Graph<br/>- Paginated Tables (60 FPS, Tabular Nums)"]
        DB --> EXP["Export Engine<br/>- ProjectDiscovery Nuclei v2/v3 YAML<br/>- Standalone Python PoC Scripts<br/>- Bug Bounty Markdown (CVSS v4.0 & MITRE ATT&CK)<br/>- OASIS SARIF v2.1.0 Compliance"]
    end
```

---

## 🔥 Core Capabilities: Powerhouse v3

### 1. The Cognitive Pentest Hexagon (~90% Prompt Token Cut)
Running 100+ individual tools causes catastrophic LLM context exhaustion. ProxSynth solves this via **Hexagon Mode** (`PROXSYNTH_TOOL_MODE=hexagon`):
* Consolidates testing activities into **9 intent-driven super-tools**.
* Slashes prompt schema tokens from **~30,000 down to ~3,000 tokens** (90% reduction).
* Employs internal heuristic routers that autonomously select optimal execution sub-engines.
* Compact JSON return shapes save an additional **~15% output tokens per call**.

```bash
# Decision Rule for AI Pentesting Agents:
Single HTTP probe / replay / semantic diff  ➔ proxsynth_traffic (Proxy Traffic view)
Target reconnaissance & JS asset mining     ➔ proxsynth_recon
Comprehensive vulnerability audit & fuzz    ➔ proxsynth_audit
Multi-identity authz testing                ➔ proxsynth_session
Ground-truth proof, Nuclei & SARIF export   ➔ proxsynth_verify_and_export
Full end-to-end autonomous campaign loop    ➔ proxsynth_autonomous_step
Run external shell tool (curl, nmap, etc.)  ➔ proxsynth_execute (AI Activity view)
```

---

### 2. Curated Swissky Payload Vault (PayloadsAllTheThings)
Integrated directly with **207+ curated vectors** from *Swissky's PayloadsAllTheThings*, seeded into an indexed SQLite database (`fuzzer_payload_vault`):
* **30+ Supported Tech Stacks**: Java/Spring, Node/Express, Python/Flask/Django, PHP/Laravel, ASP.NET, Ruby on Rails, Go.
* **21 Attack Categories**: SQLi, Blind SSRF, LFI/Path Traversal, Stored/Reflected XSS, Command Injection, Prototype Pollution, SSTI, XXE, CRLF, and Auth Bypass.
* **Semantic Context Matching**: Automatically maps parameter types (`URL_REDIRECT`, `CODE_TEMPLATE`, `PATH_FILE`, `COMMAND`, `NUMERIC`, `JSON_OBJECT`, `STRING`) directly to the highest-probability attack payloads.

---

### 3. Autonomous BOLA / IDOR Matrix with Neighbor Offset Replay
Broken Object Level Authorization (OWASP API #1) testing completely automated:
* **Autonomous Neighbor Permutation**: When only a single authenticated session is available, ProxSynth detects numeric and UUID resource paths and probes offsets (`id + 1`, `id - 1`, and `1`).
* **Semantic Response Oracle**: Evaluates body similarity, detects soft-403 errors, and verifies if the owner's object ID is reflected in unauthorized responses.
* **Cross-Role Matrix**: Cross-tabulates access states across `primary`, `secondary`, and `unauthenticated` identities.

---

### 4. In-House Multi-Protocol OAST Listener & Correlation Engine
Zero dependency on external third-party services:
* **Multi-Protocol Listeners**: Native HTTP callback server, DNS server on port `:5353`, and LDAP server on port `:1390`.
* **HMAC-SHA256 Webhooks**: Instant notification dispatch upon out-of-band hit detection.
* **Asynchronous Auto-Correlation**: Matches delayed DNS/HTTP callback tokens back to the original `HttpLog` entry and marks findings with `VERIFIED_BY_ORACLE`.

---

### 5. Deterministic Ground-Truth Oracles & Anti-Hallucination Gates
No more hallucinations or AI Slop findings:
* **Chromium DOM Oracle**: Headless Playwright executes potential XSS vectors in an isolated sandbox, confirms JavaScript execution dialogs, and captures physical screenshot evidence (`evidence/xss_proof_{hash}.png`).
* **3-Point Differential Oracle**: Confirms SQLi/SSTI through mathematical baseline, true-predicate, and false-predicate divergence scoring.
* **Ground-Truth Gate**: Every finding submitted by the agent must correspond to a verified, recorded `log_id` in SQLite. Unobserved or fabricated traffic is strictly rejected with `ANTI_HALLUCINATION_GATE_REJECTED`.

---

### 6. Match & Replace Dynamic Engine & WAF Evasion Presets
Intercept and modify traffic on the fly with live variable expansion:
* **Dynamic Template Variables**:
  * `{{TIMESTAMP}}`: Evaluates to current Unix epoch timestamp.
  * `{{UUID}}`: Injects randomized RFC 4122 v4 UUIDs.
  * `{{RANDOM_IP}}`: Generates spoofed internal IPv4 addresses.
  * `{{RANDOM_INT:min:max}}`: Generates random integers in specified ranges.
* **WAF Evasion Presets**:
  * `WAF_IP_BYPASS`: Automatically appends bypass headers (`X-Forwarded-For`, `X-Real-IP`, `X-Originating-IP`, `X-Client-IP`, `X-Remote-IP`).
  * `DROP_CACHE_CONTROL`: Strips caching headers to defeat web cache deception defenses.

---

### 7. Enterprise SARIF v2.1.0 & Reproducible Nuclei Exports
Turn confirmed vulnerabilities into production DevSecOps artifacts:
* **OASIS SARIF v2.1.0 Export**: Direct compliance with GitHub Code Scanning, GitLab Security Dashboards, DefectDojo, and SonarQube with native CWE mappings.
* **Nuclei v2/v3 YAML PoCs**: Generates self-contained, reproducible Nuclei templates directly from confirmed findings.
* **Executive Markdown Dossiers**: HackerOne-ready vulnerability reports with CVSS v4.0 scoring and MITRE ATT&CK matrix references.

---

### 8. Multi-Hop Exploit Chainer & PoC Generator
Autonomous kill-chain synthesis:
* Correlates separate vulnerabilities into severe multi-stage exploit paths (e.g., *Open Redirect ➔ Blind SSRF ➔ AWS IMDSv2 Token Acquisition ➔ IAM Role Exfiltration*).
* Generates standalone, production-ready Python exploit scripts with automated session handling and error checking.

---

## 🖥️ Cyberpunk SOC Web Dashboard

ProxSynth features an interactive, high-performance web console at `http://127.0.0.1:8000`:
* **Dual-Pane Split Inspector**: Draggable divider separating HTTP Request and Response streams with raw and parsed viewing modes.
* **Interactive Cytoscape Attack Surface Graph**: Dynamic visualization of assets, services, and discovered endpoints with real-time risk coloring.
* **Live WebSocket Telemetry**: Streaming command execution, proxy logs, and autonomous agent decisions directly to terminal windows.
* **Tactical Micro-Interactions**: Tabular numbers (`font-variant-numeric: tabular-nums`) to eliminate layout jitter and tactile press feedback (`active:scale-[0.96]`).
* **Interactive Intercept & Fuzzer Controller**: Live request trapping with raw header editing and an emergency fuzzer abort button.

---

## 🚀 Quick Start (3 Minutes)

### 1. Installation
Clone the repository and run the automated installer:

```bash
git clone https://github.com/your-org/proxsynth.git
cd proxsynth

# On Windows:
.\install.bat
# (Or PowerShell: powershell.exe -ExecutionPolicy Bypass -File .\install.ps1)

# On Linux / macOS / WSL2:
chmod +x install.sh run.sh
./install.sh
```

### 2. Launching Services

```bash
# Option A: Start Web Dashboard & Forward Proxy (:8000 and :8088)
./run.sh dashboard      # Linux / WSL2
.\run.ps1 dashboard    # Windows

# Option B: Start FastMCP Server (for AI Agents communicating via stdio)
./run.sh mcp            # Linux / WSL2
.\run.ps1 mcp          # Windows

# Option C: Start Both Concurrently
./run.sh all            # Linux / WSL2
.\run.ps1 all          # Windows
```

---

## 🔌 MCP Client Integrations

Connect your preferred AI Coding and Pentesting Agent to ProxSynth FastMCP:

### A. Claude Code & Claude Desktop
Add to your `claude_desktop_config.json`:
```json
{
  "mcpServers": {
    "proxsynth": {
      "command": "d:/0x3. Projects/proxsynth/venv/Scripts/python.exe",
      "args": ["d:/0x3. Projects/proxsynth/mcp_server.py"],
      "env": {
        "PROXSYNTH_TOOL_MODE": "hexagon",
        "PROXSYNTH_BACKEND_URL": "http://127.0.0.1:8000",
        "PROXSYNTH_PROJECT": "default",
        "PYTHONIOENCODING": "utf-8"
      }
    }
  }
}
```

### B. Cursor IDE
Add to `.cursor/mcp.json` or Cursor Settings > MCP:
```json
{
  "mcpServers": {
    "proxsynth": {
      "command": "d:/0x3. Projects/proxsynth/venv/Scripts/python.exe",
      "args": ["d:/0x3. Projects/proxsynth/mcp_server.py"],
      "env": {
        "PROXSYNTH_TOOL_MODE": "hexagon",
        "PROXSYNTH_BACKEND_URL": "http://127.0.0.1:8000",
        "PROXSYNTH_PROJECT": "default"
      }
    }
  }
}
```

### C. Windsurf IDE
Add to `~/.codeium/windsurf/mcp_config.json`:
```json
{
  "mcpServers": {
    "proxsynth": {
      "command": "python",
      "args": ["/absolute/path/to/proxsynth/mcp_server.py"],
      "env": {
        "PROXSYNTH_TOOL_MODE": "hexagon",
        "PROXSYNTH_BACKEND_URL": "http://127.0.0.1:8000",
        "PROXSYNTH_PROJECT": "default"
      }
    }
  }
}
```

---

## 🛠️ Complete FastMCP Tools Reference

ProxSynth supports three operational tool tiers tailored to your agent's token budget:

<details>
<summary><b>1. Cognitive Pentest Hexagon (9 Super-Tools — Recommended, 90% Token Cut)</b></summary>
<br/>

| Super-Tool | Category | Primary Function |
| :--- | :--- | :--- |
| `proxsynth_recon` | Reconnaissance | Targets IP/domain/URL/OpenAPI; runs port scans, JS miners, passive CT, and tech stack fingerprinting. |
| `proxsynth_traffic` | Traffic Analysis | Replays, intercepts, and diffs HTTP traffic; applies WAF evasion and semantic distillation. |
| `proxsynth_audit` | Vulnerability Audit | Executes targeted audits (Swissky fuzzing, BOLA neighbor permutation, BFLA, Logic). |
| `proxsynth_session` | Identity & Auth | Manages multi-role identities; performs 3-way privilege swapping (Admin / User / Anon). |
| `proxsynth_verify_and_export`| Verification & Export | Executes DOM screenshot oracles, 3-point diffs, Nuclei YAML, and SARIF v2.1.0 exports. |
| `proxsynth_autonomous_step` | Autonomous Orchestration| Closed-loop state machine driving hypothesis testing across the target attack surface. |
| `proxsynth_compress_context`| Token Efficiency | Compresses HTML/JSON responses into compact schemas saving up to 97% tokens. |
| `proxsynth_harness_state` | Working Memory | Retrieves live pentest frontier and tested endpoint matrix (~120 tokens). |
| `proxsynth_execute` | Sandboxed CLI | Executes external CLI tools (`curl`, `nmap`, custom scripts) transparently routed through proxy. |

</details>

<details>
<summary><b>2. Power Mode (19 Domain Meta-Tools — 80% Token Cut)</b></summary>
<br/>

* `manage_project_workspace`: Workspace isolation and scope guardrails.
* `inspect_and_filter_traffic`: Paginated traffic searching and soft-error filtering.
* `send_and_replay_http`: Arbitrary HTTP/HTTPS request dispatching with proxy routing.
* `manage_identity_sessions`: Cookie jar and token management across roles.
* `fuzz_endpoint_security`: Context-aware fuzzing using Swissky's PayloadsAllTheThings.
* `audit_access_control`: BOLA, BFLA, and IDOR matrix evaluation.
* `test_business_logic`: Numeric boundary, zero-cost, and parameter tampering checks.
* `manage_attack_surface`: Graph node management for assets, services, and endpoints.
* `correlate_oast_events`: Out-of-band listener checks and token correlation.
* `synthesize_exploit_chains`: Multi-hop kill chain synthesis and Python PoC generation.
* `generate_audit_deliverables`: Markdown reports, SARIF v2.1.0, and Nuclei templates.
* *(Plus 8 additional consolidated domain tools)*

</details>

<details>
<summary><b>3. Full Mode (113 Granular FastMCP Tools)</b></summary>
<br/>

Exposes granular fine-grained tools across 15 distinct functional modules:
* `traffic.py`: `get_http_logs`, `get_http_log_detail`, `send_http_request`, `replay_http_request`, `search_http_traffic`, `get_raw_request_response`.
* `injection.py`: `run_fuzz_attack`, `fuzz_endpoint_contextual`, `fingerprint_tech_stack`, `query_context_payloads`.
* `authz.py`: `test_bola_idor`, `run_bola_matrix_scan`, `get_bola_access_matrix`, `audit_bfla_permissions`, `audit_jwt_security`, `audit_mass_assignment`, `audit_numeric_business_logic`.
* `oast.py`: `generate_oast_token`, `poll_oast_events`, `spray_oast_canaries`, `correlate_pending_oast_events`.
* `browser.py`: `render_web_page`, `crawl_and_map_target`, `verify_dom_execution`.
* `intercept.py`: `set_interception_rule`, `get_interception_rules`, `apply_waf_evasion_preset`.
* `report.py`: `export_findings_sarif`, `export_finding_to_nuclei`, `generate_markdown_report`, `verify_vulnerability_candidate`.
* `autonomous.py`: `proxsynth_autonomous_audit`, `run_autonomous_autopilot`, `run_autopilot_swarm`, `get_attack_surface_coverage_matrix`.

</details>

---

## 🧪 Rigorous Testing & Verification (46 Tests Passing)

ProxSynth enforces a zero-regression, zero-bug quality policy. Every release is verified through comprehensive test suites:

```bash
# Execute full test suite:
.\venv\Scripts\python.exe -m unittest discover -s tests

----------------------------------------------------------------------
Ran 46 tests in 10.227s: OK (100% Pass Rate)

✓ tests/test_cognitive_powerhouse_v3.py (6 tests - Swissky Vault, BOLA Offset, Match & Replace, OAST Correlation)
✓ tests/test_autonomous_engine.py (Full 7-phase Zero-Human-Interaction campaign validation)
✓ tests/test_cognitive_harness_v2.py (6 tests - Verification status migration, Anti-hallucination gates)
✓ tests/test_tech_fingerprinter.py (7 tests - Tech stack heuristics and cookie/header signatures)
✓ tests/test_payload_database.py (6 tests - SQLite vault queries and context prioritization)
✓ tests/test_context_fuzzer.py (4 tests - Parameter context inference and differential injection)
✓ tests/test_coverage_matrix.py (2 tests - Attack surface matrix building and tracking)
✓ tests/test_harness_state.py (2 tests - Token economy frontier compression)
✓ tests/test_route_reality_and_oracles.py (2 tests - Route reality filtering and soft-error detection)
✓ tests/test_red_team_enhancements.py (7 tests - BFLA tampering, JWT cracking, Mass assignment)
✓ tests/test_token_compression.py (2 tests - Semantic body distillation)
```

---

## ⚖️ License & Ethics

ProxSynth is released under the **MIT License**.

> **⚠️ Legal Notice & Authorized Usage Directive**:  
> ProxSynth is engineered exclusively for authorized security audits, internal penetration testing, academic research, and bug bounty programs on targets where you have explicit, written authorization. Scanning, intercepting, or fuzzing targets without prior permission is strictly illegal. The authors assume no liability for misuse.
