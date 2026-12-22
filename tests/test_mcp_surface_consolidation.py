"""
Regression tests for the consolidated MCP surface (P0-P2 token-efficiency plan).
Verifies mode tool counts, no retired duplicates, schema size budget, safe truncation,
compact JSON outputs, MCP resources/prompts contract, and the ultra dispatcher.
"""

import os
import re
import sys
import json
import asyncio
import subprocess
import unittest
from pathlib import Path

from mcp_core.envelope import safe_truncate_output
from mcp_core.tool_meta import (
    HEXAGON_MODE_TOOLS,
    POWER_MODE_TOOLS,
    ULTRA_MODE_TOOLS,
    RETIRED_DUPLICATE_TOOLS,
)
from mcp_core.tools.ultra import proxsynth_dispatch
from mcp_core.tools.context import proxsynth_context

ROOT = Path(__file__).resolve().parents[1]


def _run_mode_probe(mode: str) -> dict:
    code = (
        "import json, os\n"
        "from mcp_core.server import build_mcp\n"
        "mcp = build_mcp()\n"
        "tools = mcp._tool_manager.list_tools()\n"
        "print(json.dumps({'mode': os.getenv('PROXSYNTH_TOOL_MODE', 'hexagon'),"
        " 'names': sorted(t.name for t in tools),"
        " 'resources': [str(r.uri) for r in mcp._resource_manager.list_resources()],"
        " 'prompts': [p.name for p in mcp._prompt_manager.list_prompts()]}))\n"
    )
    env = os.environ.copy()
    env["PROXSYNTH_TOOL_MODE"] = mode
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=90,
    )
    if proc.returncode != 0:
        raise AssertionError(f"mode={mode} probe failed: {proc.stderr[-1500:]}")
    return json.loads(proc.stdout.strip().splitlines()[-1])


class TestMcpSurfaceConsolidation(unittest.TestCase):

    def test_registry_sets_consolidated(self):
        self.assertEqual(len(HEXAGON_MODE_TOOLS), 8)
        self.assertEqual(len(POWER_MODE_TOOLS), 12)
        self.assertEqual(len(ULTRA_MODE_TOOLS), 1)
        self.assertTrue(HEXAGON_MODE_TOOLS <= POWER_MODE_TOOLS)
        self.assertFalse(RETIRED_DUPLICATE_TOOLS & HEXAGON_MODE_TOOLS)
        self.assertFalse(RETIRED_DUPLICATE_TOOLS & POWER_MODE_TOOLS)
        self.assertEqual(len(POWER_MODE_TOOLS - HEXAGON_MODE_TOOLS), 4)
        for retired in ("render_webpage", "proxsynth_compress_context", "proxsynth_system_update",
                        "update_proxsynth_system", "generate_nuclei_template", "export_nuclei_template",
                        "proxsynth_init_target", "proxsynth_harness_state", "proxsynth_batch_audit"):
            self.assertIn(retired, RETIRED_DUPLICATE_TOOLS)
            self.assertNotIn(retired, HEXAGON_MODE_TOOLS)

    def test_hexagon_registration_and_schema_budget(self):
        from mcp_core.server import build_mcp
        mcp = build_mcp()
        tools = mcp._tool_manager.list_tools()
        names = sorted(t.name for t in tools)
        self.assertEqual(names, sorted(HEXAGON_MODE_TOOLS))
        self.assertFalse(RETIRED_DUPLICATE_TOOLS & set(names))
        total_chars = 0
        for t in tools:
            total_chars += len(t.name) + len(t.description or "")
            params = getattr(t, "parameters", None)
            if params:
                total_chars += len(json.dumps(params, separators=(",", ":")))
        self.assertLessEqual(total_chars, 12000, f"Hexagon tool schema too large: {total_chars} chars")

    def test_mode_surfaces_match_registries(self):
        power = _run_mode_probe("power")
        self.assertEqual(sorted(power["names"]), sorted(POWER_MODE_TOOLS))
        ultra = _run_mode_probe("ultra")
        self.assertEqual(sorted(ultra["names"]), sorted(ULTRA_MODE_TOOLS))
        compact = _run_mode_probe("compact")
        self.assertEqual(sorted(compact["names"]), sorted(ULTRA_MODE_TOOLS))
        full = _run_mode_probe("full")
        self.assertFalse(RETIRED_DUPLICATE_TOOLS & set(full["names"]))
        self.assertIn("proxsynth_context", full["names"])
        self.assertNotIn("proxsynth_dispatch", full["names"])
        self.assertGreaterEqual(len(full["names"]), 100)
        self.assertEqual(len(full["names"]), len(set(full["names"])))

    def test_truncation_preserves_valid_json_and_cursor(self):
        big_dict = json.dumps({
            "status": "success",
            "project": "demo",
            "items": [{"id": i, "body": "x" * 1000} for i in range(40)],
        })
        out = safe_truncate_output(big_dict, 2000)
        self.assertLessEqual(len(out), 2000)
        parsed = json.loads(out)
        self.assertTrue(parsed.get("_truncated"))
        self.assertEqual(parsed.get("project"), "demo")
        self.assertEqual(parsed.get("_original_chars"), len(big_dict))

        big_list = json.dumps([{"id": i} for i in range(400)])
        out_list = safe_truncate_output(big_list, 900)
        self.assertLessEqual(len(out_list), 900)
        parsed_list = json.loads(out_list)
        self.assertTrue(parsed_list.get("_truncated"))
        self.assertEqual(parsed_list.get("_total_items"), 400)

        plain = safe_truncate_output("A" * 8000, 500)
        self.assertLessEqual(len(plain), 500)
        self.assertIn("truncated", plain.lower())

    def test_compact_json_outputs(self):
        for folder in (ROOT / "mcp_core" / "tools", ROOT / "mcp_core"):
            for path in folder.glob("*.py"):
                text = path.read_text(encoding="utf-8")
                self.assertNotIn("indent=2", text, f"pretty JSON remains in {path.name}")
        res = asyncio.run(proxsynth_context(action="get"))
        self.assertNotIn("\n", res)
        self.assertIn("active_project", json.loads(res))

    def test_ultra_dispatcher_actions(self):
        listed = json.loads(asyncio.run(proxsynth_dispatch(action="list")))
        names = {t["name"] for t in listed["tools"]}
        self.assertIn("proxsynth_context", names)
        self.assertIn("proxsynth_recon", names)
        self.assertGreaterEqual(listed["total_tools"], 100)

        schema = json.loads(asyncio.run(proxsynth_dispatch(action="schema", tool="proxsynth_context")))
        self.assertEqual(schema["status"], "success")
        self.assertEqual(schema["input_schema"]["type"], "object")
        self.assertIn("action", schema["input_schema"]["properties"])

        called = json.loads(asyncio.run(proxsynth_dispatch(
            action="call", tool="proxsynth_context", arguments={"action": "get"}
        )))
        self.assertIn("active_project", called)

        bad = json.loads(asyncio.run(proxsynth_dispatch(action="schema", tool="nope_missing")))
        self.assertEqual(bad["status"], "error")

    def test_resources_prompts_and_instructions_reference_registered_tools(self):
        from mcp_core.server import build_mcp, PROXSYNTH_SYSTEM_INSTRUCTIONS
        from mcp_core import prompts as prompts_module
        mcp = build_mcp()
        uris = {str(r.uri) for r in mcp._resource_manager.list_resources()}
        for expected in (
            "resource://traffic/latest",
            "resource://findings/confirmed",
            "resource://attack_surface/graph",
            "resource://payloads/vault",
            "resource://harness/manifest",
            "resource://playbooks/hexagon",
            "resource://playbooks/autonomous-pentest",
            "resource://playbooks/finding-triage",
        ):
            self.assertIn(expected, uris)

        prompt_names = {p.name for p in mcp._prompt_manager.list_prompts()}
        self.assertIn("autonomous_pentest_plan", prompt_names)
        self.assertIn("triage_finding", prompt_names)

        prompt_src = Path(prompts_module.__file__).read_text(encoding="utf-8")
        referenced = set(re.findall(r"proxsynth_[a-z_]+", prompt_src))
        self.assertTrue(referenced)
        self.assertTrue(referenced <= HEXAGON_MODE_TOOLS, referenced - HEXAGON_MODE_TOOLS)

        instruction_refs = set(re.findall(r"proxsynth_[a-z_]+", PROXSYNTH_SYSTEM_INSTRUCTIONS))
        self.assertTrue(instruction_refs)
        self.assertTrue(instruction_refs <= HEXAGON_MODE_TOOLS, instruction_refs - HEXAGON_MODE_TOOLS)


if __name__ == "__main__":
    unittest.main()
