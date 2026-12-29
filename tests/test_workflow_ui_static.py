"""Static assertions for the target map: one map with four lenses (no browser required).

What the filters and buttons do is covered by tests/test_ui_behaviour.py.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GRAPH_JS = ROOT / "frontend" / "js" / "graph_view.js"
ATTACK_JS = ROOT / "frontend" / "js" / "attack_surface.js"
INDEX_HTML = ROOT / "frontend" / "index.html"
CSS = ROOT / "frontend" / "css" / "design-system.css"


class WorkflowUiStaticTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.graph_js = GRAPH_JS.read_text(encoding="utf-8")
        cls.attack_js = ATTACK_JS.read_text(encoding="utf-8")
        cls.html = INDEX_HTML.read_text(encoding="utf-8")
        cls.css = CSS.read_text(encoding="utf-8")

    def test_workflow_relations_are_all_known_to_the_map(self):
        for rel in (
            "CONTAINS", "TRANSITIONS_TO", "HAS_CANDIDATE", "TARGETS",
            "REQUIRES_ROLE", "OPERATES_ON", "CONFIRMED_BY", "OBSERVED_TRANSITION",
        ):
            self.assertIn(rel, self.graph_js, f"graph_view.js missing workflow relation {rel}")

    def test_target_data_is_never_read_as_html(self):
        self.assertNotIn("innerHTML", self.graph_js)
        self.assertNotIn("innerHTML", self.attack_js)

    def test_map_colours_come_from_the_theme(self):
        self.assertIsNone(re.search(r"#[0-9a-fA-F]{6}\b", self.graph_js), "graph_view.js must not hard-code colours")
        rules = re.findall(r"^\.pg[^{]*\{[^}]*\}", self.css, re.M)
        self.assertGreater(len(rules), 10)
        for rule in rules:
            self.assertNotRegex(rule, r"#[0-9a-fA-F]{3,6}\b")

    def test_targets_screen_has_one_map_with_four_lenses(self):
        for marker in ('id="targetsView"', 'id="targetList"', 'id="targetMapCanvas"', 'id="targetDetail"'):
            self.assertEqual(self.html.count(marker), 1, marker)
        for lens in ("structure", "features", "workflow", "attack"):
            self.assertIn(lens, self.attack_js)
        for old in ("showFeatureMapModal", "showAttackPathsModal", "featureMapSvgMount", "fetchOpenApiExplorer"):
            self.assertNotIn(old, self.html + self.attack_js, f"{old} was merged into the Targets screen")

    def test_map_nodes_work_with_the_keyboard(self):
        self.assertIn("tabindex", self.graph_js)
        self.assertIn("'aria-label'", self.graph_js)
        self.assertIn("ArrowDown", self.graph_js)
        self.assertIn(".pg-node:focus-visible", self.css)

    def test_scripts_are_loaded(self):
        for name in ("graph_view", "attack_surface"):
            self.assertRegex(self.html, rf'<script\s+[^>]*src=["\']/static/js/{name}\.js(?:\?[^"\']*)?["\'][^>]*>\s*</script>')


if __name__ == "__main__":
    unittest.main()
