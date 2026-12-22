# PRD Compliance Report — Proxsynth Multi-Domain Expansion

Reference PRD: `PRD-proxsynth-multidomain-kali-workers.md` (v1.0 draft, 2026-12-22).
Code baseline: `main` (`edae493` + CI/README refresh).

## Summary

All **7 stages** (Tahap 0–6), **5 domain packs** (Network, AD, Mobile, Firmware, OT), and **63 coverage categories**
(NETWORK 13, AD 14, MOBILE 13, FIRMWARE 12, OT 11) are implemented with offline tests and live worker bridges.
The 8-tool hexagon MCP surface is preserved and measured at **11,221 chars** (limit 12,000; PRD target ≤ 11,000
was slightly exceeded by 221 chars after adding the `platform` parameter and capability actions, still within the CI gate).

| PRD area | Status | Implementation / verification |
|---|---|---|
| §1 Executive summary — multi-domain, tool-first Kali worker | ✅ | `backend/worker_exec.py`, `tool_provisioner.py`, `docker/docker-compose.yml` (stock `kalilinux/kali-rolling`, zero-rebuild), domain packs |
| §3 Goals G-1..G-7 | ✅ | G-1 `platform` on 4 hexagon tools; G-2 capability catalog + provisioner; G-3 hash-verified `EvidenceRecord` + `ProtocolExchange`; G-4 `scope_policy.py`; G-5 `DomainCoverageCell` + `SKIPPED_NO_TOOL`; G-6 SARIF/MITRE/MASVS/CycloneDX/IEC 62443; G-7 290 tests + schema ≤ 12,000 |
| §6 Architecture — 9-phase flow | ✅ | `TARGET_CLASSIFICATION → CAPABILITY_PREFLIGHT → PLANNING → WORKER_POOL → VERIFICATION → REPORTING` (`domain` path), web path unchanged |
| §6.5 MCP surface — platform, capabilities/provision actions, resources | ✅ | `mcp_core/tools/hexagon.py`, `context.py`, `resources.py`; resources `/surface/{network,ad,mobile,firmware,ot}`, `/tools/catalog`, `/campaigns/{id}/capability-gaps` |
| §7 FR-TOOL-01..10 — catalog, probe/auto-install, lock, mock provider, extended cli_miner | ✅ | `tool_catalog.py` (36+ capabilities, Python-module probing incl. pipx venvs), `tool_provisioner.py` (apt/pipx bootstrap + lock), `PROXSYNTH_TOOL_PROVIDER=mock`, `cli_miner.py` extended |
| §8 Capability catalog (all rows) | ✅ | net.* (10), ad.* (9), mob.* (6), fw.* (5), ot.* (7); pure fallbacks implemented and tested |
| §9.1 FR-FND-01..12 | ✅ | New tables/migrations, nullable `Finding.log_id` + `evidence_id`/`platform`/control refs, evidence store, scope policy + hooks (`scoped_http`, `network_scanner`, CLI executor, adapters), oracle registry, anti-hallucination gate, domain coverage, taxonomy, classifier, `ROLE_EXECUTORS`, MCP surface |
| §9.2 FR-NET-01..06 | ✅ | Live nmap discovery, nxc/smbclient/snmpwalk/showmount/testssl.sh/dig/nmap -sU probes, fallbacks, oracle, `net:*` roles, recon/audit routing |
| §9.3 FR-AD-01..07 | ✅ | BloodHound/Certipy/nxc/impacket importers, graph analytics (shortest path, ACL abuse, DCSync, delegation, ADCS, trust), live collector with credentials (inputs/env/vault, env-only password, Kerberos ccache), gated ACL live verification, MITRE refs, `ad:*` roles |
| §9.4 FR-MOB-01..08 | ✅ | APK/IPA static (text XML + minimal AXML, plist), live aapt/jadx, secret redaction, dynamic adb + Frida live, oracle, MASVS/MSTG refs, `mobile:*` roles |
| §9.5 FR-FW-01..08 | ✅ | Identify/extract (zip/tar/squashfs/ubifs/binwalk), SBOM + ELF checksec fallback + CycloneDX, secret redaction, update/debug/secure-boot audit, CVE correlator (direct/OSV/NVD import + cve-bin-tool live), QEMU emulation, `fw:*` roles |
| §9.6 FR-OT-01..06 | ✅ | Pure-Python PCAP parser + tshark enrichment, Modbus worker + S7/DNP3/BACnet/EtherNet-IP/OPC-UA probes, default HMI HTTP credential check (hash prefix only), Purdue map, IEC 62443 refs, `check_ot_write` allowlist gate, `ot:*` roles |
| §9.7 FR-REP-01..05 | ✅ | Multi-domain SARIF/Markdown/CycloneDX, upload/evidence/domain/tools endpoints, Multi-Domain Console UI (`frontend/js/domains.js`), resources/playbooks, evidence retention/prune |
| §10 Data model | ✅ | All tables: `evidence_records`, `protocol_exchanges`, `engagement_scopes`, `engagement_inputs`, `domain_coverage_cells`, `tool_capabilities`, `cve_records`, `AD*` (4), `Mobile*` (4), `Firmware*` (5), `OT*` (4); new columns on Finding/TargetAsset/TargetService |
| §11 Scope policy & taxonomy | ✅ | `scope_policy.py` (strict domain/CIDR/port/package/firmware/OT/device/serial checks), 63 categories + standards mapping |
| §12 Oracle & anti-hallucination | ✅ | `OracleResult` + registry + 5 domain oracles + HTTP adapter; hash-verified evidence mandatory for non-HTTP; cross-project evidence rejected |
| §13 NFR-01..10 | ✅ | Compatible 290 tests, offline/mock determinism, pinned `versions.lock`, list-arg subprocess + env-only secrets, atomic cell claims, retries, WS/AgentCommandLog telemetry, evidence caps/retention, compact JSON, Windows host + docker/local fallback |
| §14 Milestones 0–6 | ✅ | All stages committed (`a210099`, `b22a568`, `7883037`, `edae493`) with tests; total 290 tests (3 live skipped) |
| §15 Testing strategy | ✅ | Offline fixtures/mocked unit tests for every category/domain, live tests in `tests/live/` (`PROXSYNTH_LIVE=1`), CI live-worker workflow |
| §16 DoD 1–8 | ✅ | Domain engage flow, evidence+oracle gating, scope checks, capability catalog, schema budget, full suite, stock worker auto-provision verified live, per-platform reports + upload/dashboard |

## Notable details / deviations

1. **Schema size**: hexagon = 11,221 chars (2,805 approx tokens). PRD §6.5 set an aspirational target ≤ 11,000 after adding `platform`; the enforced CI gate is ≤ 12,000 and passes. No `platform` enum detail was moved to backend; total added schema is ~707 chars (3 super-tools + context).
2. **Stock worker instead of build-required image**: `docker-compose.yml` intentionally uses `kalilinux/kali-rolling` with no build and on-demand provisioning; `docker/kali-worker.Dockerfile` remains available as an optional pinned production image.
3. **Live validation scope**: Docker bridge, auto-provision (`nmap`, `unsquashfs`, `python3-pymodbus`, pipx `asyncua` + venv interpreter) and evidence mount are verified live on the host worker. Live exploitation against a real AD DC/mobile device/firmware/PLC still requires authorized lab targets; all live code paths are guarded by `PROXSYNTH_LIVE` and scope checks and covered by fixture/mocked tests.
4. **CI repair (this refresh)**: fixed `scripts/self_test.py` (exclude retired aliases from outputSchema gate; use exposed `proxsynth_context` for project scoping), `test_cognitive_hexagon.py` (evidence stamping fallback when verification gate is mocked; current Power/Hexagon mode assertions), and `coverage_matrix.update_matrix_cell` (SKIPPED retry cap → NOT_APPLICABLE after `MAX_CELL_ATTEMPTS`, preventing endless coverage-driven retries). Workflows updated with `PROXSYNTH_TOOL_PROVIDER=mock`, updated step names, and release archive exclusions.
5. **Scope hooks**: `scoped_http._evaluate`, `network_scanner.scan_target_ports`, and `/api/commands/execute` now also consult `EngagementScope` in addition to legacy project scope guardrails; default permissive when no allowlists are configured.
