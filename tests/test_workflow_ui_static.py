"""Static assertions for the Workflow Map + Feature Map visual graph UI (no browser required)."""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GRAPH_JS = ROOT / "frontend" / "js" / "graph_view.js"
ATTACK_JS = ROOT / "frontend" / "js" / "attack_surface.js"
INDEX_HTML = ROOT / "frontend" / "index.html"


class WorkflowUiStaticTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.graph_js = GRAPH_JS.read_text(encoding="utf-8")
        cls.attack_js = ATTACK_JS.read_text(encoding="utf-8")
        cls.html = INDEX_HTML.read_text(encoding="utf-8")

    def test_graph_view_workflow_support(self):
        js = self.graph_js
        for marker in ("workflowFilter", "'workflow'", "'candidate'", "Workflow Map"):
            self.assertIn(marker, js, f"graph_view.js missing {marker}")
        self.assertNotIn("innerHTML", js, "graph_view.js must never use innerHTML")
        for rel in (
            "CONTAINS", "TRANSITIONS_TO", "HAS_CANDIDATE", "TARGETS",
            "REQUIRES_ROLE", "OPERATES_ON", "CONFIRMED_BY", "OBSERVED_TRANSITION",
        ):
            self.assertIn(rel, js, f"graph_view.js missing workflow relation {rel}")
        self.assertIn("No workflow records yet.", js)
        self.assertIn("workflowFilter: workflowFilter", js)
        self.assertIn("emptyText", js)
        for node_type, color in (
            ("workflow", "#f59e0b"), ("candidate", "#fb7185"), ("role", "#a78bfa"), ("entity", "#facc15"),
        ):
            self.assertIn(f"{node_type}: '{color}'", js, f"TYPE_COLORS missing {node_type} -> {color}")
        self.assertIn("attrs.severity", js, "node subtitle must consider attrs.severity")
        self.assertIn("toLowerCase()", js, "workflowFilter must normalize node types case-insensitively")
        self.assertIn("toUpperCase()", js, "workflowFilter must normalize relations case-insensitively")

    def test_graph_view_mode_and_relation_filter_behavior(self):
        js = self.graph_js
        self.assertIn("'All Graph'", js)
        self.assertIn("relSel.disabled", js, "relation select must be disabled in workflow mode")
        self.assertIn("currentMode !== 'workflow'", js, "load() must skip relation filter in workflow mode")
        mode_start = js.index("modeSel.addEventListener('change'")
        mode_body = js[mode_start:mode_start + 600]
        self.assertIn("relSel.disabled", mode_body)
        self.assertIn("load()", mode_body, "mode switch must refetch so relation filters stay correct")

    def test_attack_surface_workflow_methods(self):
        js = self.attack_js
        for marker in (
            "openWorkflowMap", "renderFeatureMapSvg", "featureMapSvgMount",
            "featureMapNodeInspector", "updateFeatureMapInspector", "clearNode",
        ):
            self.assertIn(marker, js, f"attack_surface.js missing {marker}")
        self.assertNotIn("innerHTML", js, "attack_surface.js must never use innerHTML")
        start = js.index("async viewFeatureMap")
        end = js.index("async viewAttackPaths")
        body = js[start:end]
        self.assertIn("renderFeatureMapSvg", body, "viewFeatureMap must schedule renderFeatureMapSvg")
        open_start = js.index("openWorkflowMap()")
        open_body = js[open_start:open_start + 400]
        self.assertIn("mode: 'workflow'", open_body)
        self.assertIn("proxsynthGraph.openModal", open_body)
        render_start = js.index("renderFeatureMapSvg() {")
        render_body = js[render_start:render_start + 1800]
        self.assertIn("clearNode(mount)", render_body, "empty feature map must clear stale SVG mount")
        self.assertIn("updateFeatureMapInspector(node)", render_body, "node click must update feature map inspector")

    def test_index_html_workflow_ui(self):
        html = self.html
        self.assertIn("openWorkflowMap()", html)
        self.assertIn("Workflow Map", html)
        self.assertIn('id="featureMapSvgMount"', html)
        self.assertIn('id="featureMapNodeInspector"', html)
        self.assertIn("md:col-span-2", html, "feature map mount must span full modal width")
        self.assertRegex(html, r"/static/js/attack_surface\.js\?v=2\.0\.[2-9]|/static/js/attack_surface\.js\?v=2\.[1-9]")
        self.assertRegex(
            html,
            r'<script\s+[^>]*src=["\']/static/js/graph_view\.js(?:\?[^"\']*)?["\'][^>]*>\s*</script>',
            "frontend/index.html must include graph_view.js",
        )
        self.assertRegex(
            html,
            r'<script\s+[^>]*src=["\']/static/js/attack_surface\.js(?:\?[^"\']*)?["\'][^>]*>\s*</script>',
            "frontend/index.html must include attack_surface.js",
        )


if __name__ == "__main__":
    unittest.main()
