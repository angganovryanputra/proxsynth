"""Behaviour tests for the dashboard's JavaScript, executed in Node.

Unlike the static UI tests these run the real modules, so they fail on wrong
behaviour rather than on changed wording. Skipped when Node is not installed.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FRONTEND = ROOT / "frontend"
NODE = shutil.which("node")

# Just enough browser for the modules to load and build DOM nodes.
PRELUDE = r"""
const fs = require("fs"), vm = require("vm");
function node(tag) {
  return {
    tagName: tag, nodeType: 1, children: [], style: {}, dataset: {}, attrs: {}, listeners: {},
    className: "", _text: "",
    classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } },
    get firstChild() { return this.children[0] || null; },
    get textContent() { return this._text + this.children.map(c => c.textContent).join(""); },
    set textContent(v) { this._text = String(v); this.children = []; },
    appendChild(c) { this.children.push(c); c.parentNode = this; return c; },
    removeChild(c) { this.children = this.children.filter(x => x !== c); return c; },
    setAttribute(k, v) { this.attrs[k] = v; if (k === "class") this.className = v; },
    getAttribute(k) { return this.attrs[k] === undefined ? null : this.attrs[k]; },
    addEventListener(k, f) { this.listeners[k] = f; }, removeEventListener() {},
    querySelector() { return null; }, querySelectorAll() { return []; }, focus() {},
  };
}
const document = Object.assign(node("document"), {
  readyState: "loading", hidden: false, documentElement: node("html"), body: node("body"), head: node("head"),
  createElement: node, createElementNS: (_, t) => node(t),
  createTextNode: t => Object.assign(node("#text"), { nodeType: 3, _text: String(t) }),
  getElementById: () => null,
});
const store = {};
const localStorage = { getItem: k => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); } };
const window = { document, localStorage, addEventListener() {}, dispatchEvent() {}, location: { hash: "" } };
window.window = window;
const sandbox = Object.assign(window, { console, setTimeout, clearTimeout, setInterval, clearInterval, Promise, CustomEvent: class {} });
vm.createContext(sandbox);
const load = p => vm.runInContext(fs.readFileSync(p, "utf8"), sandbox, { filename: p });
const out = v => process.stdout.write(JSON.stringify(v));
"""


@unittest.skipUnless(NODE, "Node.js is not installed")
class UiBehaviourTests(unittest.TestCase):
    def run_js(self, body: str):
        proc = subprocess.run(
            [NODE, "-"], input=PRELUDE + "(async () => {" + body + "\n})();",
            cwd=FRONTEND, capture_output=True, text=True, encoding="utf-8", timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout)

    def test_status_tone_never_shows_unproven_results_as_verified(self):
        statuses = [
            "VERIFIED", "VERIFIED_BY_ORACLE", "CONFIRMED",
            "UNVERIFIED", "unverified", "POTENTIAL", "MANUAL_REVIEW_REQUIRED",
            "NOT_INSTALLED", "INACTIVE", "FALSE_POSITIVE", "REJECTED",
        ]
        tones = self.run_js(
            'load("js/core/ui.js");'
            f"const s = {json.dumps(statuses)};"
            "out(Object.fromEntries(s.map(x => [x, window.proxsynthUi.statusTone(x)])));"
        )
        for good in ("VERIFIED", "VERIFIED_BY_ORACLE", "CONFIRMED"):
            self.assertEqual(tones[good], "verified", good)
        for check in ("UNVERIFIED", "unverified", "POTENTIAL", "MANUAL_REVIEW_REQUIRED"):
            self.assertEqual(tones[check], "pending", check)
        for quiet in ("NOT_INSTALLED", "INACTIVE", "FALSE_POSITIVE", "REJECTED"):
            self.assertEqual(tones[quiet], "neutral", quiet)

    def test_domain_console_uses_the_shared_status_tone(self):
        classes = self.run_js(
            'load("js/core/ui.js"); load("js/domains.js");'
            "const b = window.proxsynthDomains.verificationBadge;"
            'out(["UNVERIFIED", "VERIFIED", "CONFIRMED", "POTENTIAL"].map(s => b(s).className));'
        )
        self.assertIn("ds-pill--pending", classes[0])
        self.assertIn("ds-pill--verified", classes[1])
        self.assertIn("ds-pill--verified", classes[2])
        self.assertIn("ds-pill--pending", classes[3])

    def test_endpoint_to_repeater_opens_a_new_tab(self):
        result = self.run_js(
            'load("js/attack_surface.js");'
            "const current = { url: 'https://a.test/draft', method: 'POST', body: 'unsaved' };"
            "const app = Object.assign({}, window.AttackSurfaceModule.methods, {"
            "  activeRepeaterTab: current, repeaterTabs: [current], currentAppTab: 'attack_surface',"
            "  selectedProject: 'acme', $nextTick() {},"
            "  addRepeaterTab(d, name) { this.repeaterTabs.push(Object.assign({ name }, d)); } });"
            "app.sendEndpointToRepeater({ url: 'https://a.test/api/users', method: 'GET', path: '/api/users' });"
            "out({ tabs: app.repeaterTabs, view: app.currentAppTab });"
        )
        self.assertEqual(result["tabs"][0], {"url": "https://a.test/draft", "method": "POST", "body": "unsaved"})
        self.assertEqual(result["tabs"][1]["url"], "https://a.test/api/users")
        self.assertEqual(result["tabs"][1]["name"], "GET /api/users")
        self.assertEqual(result["view"], "repeater")

    def test_live_chain_execution_needs_confirmation(self):
        calls = self.run_js(
            'load("js/attack_surface.js");'
            "const run = async (live, answer) => {"
            "  let asked = 0, sent = 0;"
            "  window.proxsynthUi = { confirmDialog: async () => { asked++; return answer; }, toast() {} };"
            "  window.fetch = async () => { sent++; return { ok: true, json: async () => ({}) }; };"
            "  const app = Object.assign({}, window.AttackSurfaceModule.methods,"
            "    { selectedProject: 'acme', resolveConcreteProject: async () => 'acme' });"
            "  await app.executeExploitChain(7, live);"
            "  return [asked, sent];"
            "};"
            "out({ declined: await run(true, false), accepted: await run(true, true), simulated: await run(false, false) });"
        )
        self.assertEqual(calls["declined"], [1, 0])
        self.assertEqual(calls["accepted"], [1, 1])
        self.assertEqual(calls["simulated"], [0, 1])


    # A Targets app: the module's own state and methods, without a page around them.
    TARGETS = (
        'load("js/core/ui.js"); load("js/graph_view.js"); load("js/attack_surface.js");'
        "const said = []; window.proxsynthUi.toast = (...a) => said.push(a);"
        "const app = Object.assign(window.AttackSurfaceModule.data(), window.AttackSurfaceModule.methods, {"
        "  selectedProject: 'acme', currentAppTab: 'attack_surface', $nextTick() {}, resolveConcreteProject: async () => 'acme',"
        "  fuzzerForm: {}, addRepeaterTab(d) { this.sent = d; } });"
        "const ep = (id, method, path, extra) => Object.assign({ id, method, path, url: '', parameters: [], tested_status: 'UNTESTED' }, extra);"
        "app.attackSurfaceData = { summary: {}, assets: [{ id: 1, host: 'shop.test', project: 'acme', tags: [], endpoints: ["
        "  ep(1, 'GET', '/'), ep(2, 'GET', '/about'), ep(3, 'GET', '/api/orders/{id}', { tested_status: 'TESTED' }), ep(4, 'POST', '/graphql') ] }] };"
        "app.openApiSpec = { servers: [{ url: 'https://other.test' }], paths: { '/api/orders/{id}': { get: { parameters: ["
        "  { name: 'id', in: 'path', schema: { example: 42 } } ] } } } };"
    )

    def test_targets_split_a_host_into_website_and_api(self):
        rows = self.run_js(
            self.TARGETS + "const all = app.targetRows().map(r => r.type === 'group' ? r.label : r.type === 'endpoint' ? r.path : r.type);"
            "app.targetStatus = 'TESTED';"
            "out({ all, tested: app.targetRows().filter(r => r.type === 'endpoint').map(r => r.path) });"
        )
        self.assertEqual(rows["all"], ["host", "Website", "/", "/about", "API", "/api/orders/{id}", "/graphql"])
        self.assertEqual(rows["tested"], ["/api/orders/{id}"])

    def test_try_request_uses_the_endpoints_own_host_and_example(self):
        result = self.run_js(
            self.TARGETS + "let sent; window.fetch = async (u, o) => { sent = [u, JSON.parse(o.body)]; return { ok: true, text: async () => '{\"status_code\": 200}' }; };"
            "app.openRow(app.targetRows().find(r => r.path === '/api/orders/{id}'));"
            "await app.sendTryRequest();"
            "const picked = app.selectedEndpoint(); app.sendEndpointToFuzzer(picked);"
            "out({ sent, answer: app.tryResponse, fuzz: app.fuzzerForm.url });"
        )
        self.assertEqual(result["sent"][0], "/api/openapi/sandbox-execute")
        self.assertEqual(result["sent"][1]["url"], "https://shop.test/api/orders/42")
        self.assertEqual(result["sent"][1]["project"], "acme")
        self.assertEqual(result["answer"], {"status_code": 200})
        self.assertEqual(result["fuzz"], "https://shop.test/api/orders/\u00a742\u00a7")

    def test_infer_routes_sends_the_host_the_api_needs(self):
        body = self.run_js(
            self.TARGETS + "app.fetchAttackSurface = async () => {}; let body;"
            "window.fetch = async (u, o) => { body = JSON.parse(o.body); return { ok: true, json: async () => ({ auto_registered_count: 3 }) }; };"
            "await app.inferHiddenEndpoints(); out({ body, said });"
        )
        self.assertEqual(body["body"], {"host": "shop.test", "project": "acme", "auto_register": True})
        self.assertIn("3 likely routes added", body["said"][0][0])

    def test_attack_chains_keep_the_id_the_api_sends(self):
        ids = self.run_js(
            self.TARGETS + "app.attackPathsData = { chains: [{ chain_id: 'chain_9', target_impact: 'x', severity: 'HIGH', stages: ['Stage 1: a'], path_nodes: ['n1'] }] };"
            "out(app.attackChains().map(c => c.chain_id));"
        )
        self.assertEqual(ids, ["chain_9"])

    def test_map_ignores_an_answer_for_the_previous_project(self):
        result = self.run_js(
            self.TARGETS + "const waiting = []; let drawn = 0; app.drawMap = () => { drawn++; }; app.$nextTick = f => f();"
            "window.fetch = url => new Promise(done => waiting.push(name => done({ ok: true, json: async () => ("
            "  { features: [{ feature_key: name }], edges: [] }) })));"
            "app.mapLens = 'features'; const first = app.loadLens();"
            "app.selectedProject = 'other'; const second = app.loadLens();"
            "waiting[1]('new'); await second; waiting[0]('old'); await first;"
            "out({ shown: app.lensGraph().nodes.map(n => n.label), drawn, loading: app.mapLoading });"
        )
        self.assertEqual(result, {"shown": ["new"], "drawn": 1, "loading": False})

    def test_map_filters_keep_only_links_between_shown_nodes(self):
        result = self.run_js(
            'load("js/graph_view.js"); const g = window.proxsynthGraph;'
            "const n = (id, type) => ({ id, type, label: id });"
            "const e = (source, target, relation) => ({ source, target, relation });"
            "const graph = { nodes: [n('h', 'host'), n('p', 'endpoint'), n('w', 'WORKFLOW'), n('c', 'candidate')],"
            "  edges: [e('h', 'p', 'HAS_ENDPOINT'), e('w', 'c', 'has_candidate'), e('c', 'p', 'TARGETS')] };"
            "const show = x => [x.nodes.map(v => v.id), x.edges.map(v => v.relation)];"
            "out({ structure: show(g.structureFilter(graph)), workflow: show(g.workflowFilter(graph)),"
            "  relation: show(g.relationFilter(graph, 'TARGETS')), chain: show(g.nodesFilter(graph, ['h', 'p'])),"
            "  near: g.connections(graph, 'p').map(c => c.label) });"
        )
        self.assertEqual(result["structure"], [["h", "p"], ["HAS_ENDPOINT"]])
        self.assertEqual(result["workflow"], [["w", "c"], ["has_candidate"]])
        self.assertEqual(result["relation"], [["p", "c"], ["TARGETS"]])
        self.assertEqual(result["chain"], [["h", "p"], ["HAS_ENDPOINT"]])
        self.assertEqual(sorted(result["near"]), ["c", "h"])

    def test_headers_can_be_typed_as_lines_or_json(self):
        result = self.run_js(
            'load("js/core/ui.js"); const p = window.proxsynthUi.parseHeaders;'
            "out({ lines: p('X-Role: admin\\nCookie: a=b; c=d'), json: p('{\"X-Role\": \"admin\"}'), bad: p('X-Role: admin\\nno colon here').bad });"
        )
        self.assertEqual(result["lines"]["headers"], {"X-Role": "admin", "Cookie": "a=b; c=d"})
        self.assertEqual(result["json"]["headers"], {"X-Role": "admin"})
        self.assertEqual(result["bad"], ["no colon here"])

    def test_register_ranges_survive_the_text_field(self):
        result = self.run_js(
            'load("js/core/ui.js"); const u = window.proxsynthUi;'
            "const t = u.textToRanges('0-10, 40\\ncoil:5-6');"
            "out({ t, again: u.rangesToText(t.ranges), bad: u.textToRanges('9-3, x').bad });"
        )
        self.assertEqual(result["t"], {"ranges": ["0-10", "40-40", {"function": "coil", "start": 5, "end": 6}], "bad": []})
        self.assertEqual(result["again"], "0-10\n40-40\ncoil:5-6")
        self.assertEqual(result["bad"], ["9-3", "x"])


class MarkupStructureTests(unittest.TestCase):
    """An unclosed <template x-if> silently hides everything after it."""

    VOID = set("area base br col embed hr img input link meta source track wbr path circle line rect polyline".split())

    def test_index_tags_are_properly_nested(self):
        void = self.VOID

        class Checker(HTMLParser):
            stack, errors = [], []

            def handle_starttag(self, tag, attrs):
                if tag not in void:
                    self.stack.append((tag, self.getpos()[0]))

            def handle_startendtag(self, tag, attrs):
                pass

            def handle_endtag(self, tag):
                if tag in void:
                    return
                if self.stack and self.stack[-1][0] == tag:
                    self.stack.pop()
                else:
                    self.errors.append((tag, self.getpos()[0], self.stack[-1:]))

        checker = Checker()
        checker.feed((FRONTEND / "index.html").read_text(encoding="utf-8"))
        self.assertEqual(checker.errors, [])
        self.assertEqual(checker.stack, [])

    @unittest.skipUnless(NODE, "Node.js is not installed")
    def test_every_alpine_expression_parses(self):
        found = []

        class Collector(HTMLParser):
            def handle_starttag(self, tag, attrs):
                for name, value in attrs:
                    if not value or name in ("x-for", "x-cloak") or name.startswith("x-transition"):
                        continue
                    if name.startswith((":", "@", "x-")) or name.startswith("on"):
                        found.append((self.getpos()[0], name, value))

        Collector().feed((FRONTEND / "index.html").read_text(encoding="utf-8"))
        self.assertGreater(len(found), 500)
        script = (
            "const list = JSON.parse(require('fs').readFileSync(0, 'utf8')), bad = [];"
            "const F = Object.getPrototypeOf(async function () {}).constructor;"
            "for (const [line, name, code] of list) {"
            "  const event = name[0] === '@' || name.startsWith('x-on') || name.startsWith('on') || name === 'x-init';"
            "  try { new F(event ? code : 'return (' + code + '\\n)'); }"
            "  catch (e) { bad.push([line, name, code.slice(0, 90), e.message]); } }"
            "process.stdout.write(JSON.stringify(bad));"
        )
        proc = subprocess.run([NODE, "-e", script], input=json.dumps(found), capture_output=True,
                              text=True, encoding="utf-8", timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout), [])


if __name__ == "__main__":
    unittest.main()
