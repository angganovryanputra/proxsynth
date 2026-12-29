/* Payloads: search the vault, copy a payload, send it to Fuzzer or Repeater, or try it once. */
(function () {
  if (window.proxsynthVault) return;

  // Shared UI core (core/ui.js) — consume proxsynthUi instead of duplicating boilerplate.
  function api(path, opts) { return window.proxsynthUi.api(path, opts); }
  function human(v) { return window.proxsynthUi.humanStatus(v); }
  function getApp() { return window.proxsynthUi.getApp(); }
  function currentProject() { return window.proxsynthUi.concreteProject(); }
  function el(tag, attrs, children) { return window.proxsynthUi.el(tag, attrs, children); }
  function clear(n) { return window.proxsynthUi.clear(n); }
  function toast(title, message, type) { return window.proxsynthUi.toast(title, message, type); }
  function copyText(text) { return window.proxsynthUi.copyText(text); }

  var state = {
    payloads: [],
    categories: [],
    stacks: [],
    total: 0,
    filters: { search: "", category: "ALL", stack: "ALL" },
    selectedId: null,
    loading: false,
    error: "",
    test: { url: "", param: "" },
    testResult: null,
    testing: false,
    seeded: false,
  };

  function selected() {
    for (var i = 0; i < state.payloads.length; i++) {
      if (String(state.payloads[i].id) === String(state.selectedId)) return state.payloads[i];
    }
    return null;
  }

  var seq = 0;
  function fetchPayloads() {
    var mine = ++seq;
    state.loading = true; state.error = "";
    render();
    var q = [];
    if (state.filters.search) q.push("search=" + encodeURIComponent(state.filters.search));
    if (state.filters.category !== "ALL") q.push("category=" + encodeURIComponent(state.filters.category));
    if (state.filters.stack !== "ALL") q.push("stack=" + encodeURIComponent(state.filters.stack));
    q.push("limit=300");
    return api("/api/vault/payloads?" + q.join("&")).then(function (res) {
      if (!res.ok) throw new Error("HTTP " + res.status);
      return res.json();
    }).then(function (data) {
      if (mine !== seq) return;
      state.payloads = data.payloads || [];
      state.categories = data.categories || [];
      state.stacks = data.stacks || [];
      state.total = data.total || state.payloads.length;
      state.loading = false;
      // Only an unfiltered, empty answer means the vault itself is empty.
      if (!state.payloads.length && !state.seeded && q.length === 1) {
        state.seeded = true;
        return seedVault();
      }
      render();
    }).catch(function (err) {
      state.loading = false;
      state.error = "The payloads did not load: " + (err && err.message ? err.message : err);
      render();
    });
  }

  function seedVault() {
    return api("/api/fuzzer/vault/seed", { method: "POST" }).then(function () {
      return api("/api/vault/payloads?limit=300").then(function (r) { return r.json(); }).then(function (data) {
        state.payloads = data.payloads || [];
        state.categories = data.categories || [];
        state.stacks = data.stacks || [];
        state.total = data.total || state.payloads.length;
        state.loading = false;
        render();
      });
    }).catch(function (e) {
      state.loading = false;
      state.error = "The payload list is empty and could not be filled: " + e.message;
      render();
    });
  }

  function refresh() { state.seeded = false; return fetchPayloads(); }

  var FUZZ_MARKER = "\u00a7PAYLOAD\u00a7";

  function ensureFuzzerMarker(url) {
    var targetUrl = String(url || "").trim();
    if (!targetUrl) return "https://target.local/search?q=" + FUZZ_MARKER;
    // Already contains a §...§ marker pair (or our explicit §PAYLOAD§ marker).
    if (targetUrl.indexOf(FUZZ_MARKER) !== -1) return targetUrl;
    var first = targetUrl.indexOf("\u00a7");
    if (first !== -1 && targetUrl.indexOf("\u00a7", first + 1) !== -1) return targetUrl;
    if (targetUrl.indexOf("=") !== -1) return targetUrl.replace(/=([^&]+)/, "=" + FUZZ_MARKER);
    return targetUrl + (targetUrl.indexOf("?") !== -1 ? "&" : "?") + "q=" + FUZZ_MARKER;
  }

  function sendToFuzzer(p) {
    var app = getApp();
    if (!app) return;
    var payload = p.payload || "";
    var targetUrl = ensureFuzzerMarker(app.fuzzerForm && app.fuzzerForm.url ? app.fuzzerForm.url : "");
    app.fuzzerForm.url = targetUrl;
    app.fuzzerForm.category = "custom";
    app.fuzzerForm.payloadsRaw = payload;
    app.currentAppTab = "fuzzer";
    toast("Payload added to the Fuzzer", "", "success");
  }

  function sendToRepeater(p) {
    var app = getApp();
    if (!app || typeof app.addRepeaterTab !== "function") return;
    // Reuse the address typed under "Try it on a target" when there is one.
    var typed = state.test.url.trim() || "https://target.local/?q=";
    var param = state.test.param.trim();
    var url;
    try {
      var u = new URL(typed);
      u.searchParams.set(param || Array.from(u.searchParams.keys())[0] || "q", p.payload || "");
      url = u.toString();
    } catch (e) { url = "https://target.local/?q=" + encodeURIComponent(p.payload || ""); }
    app.addRepeaterTab({
      project: currentProject(),
      method: "GET",
      url: url,
      headersRaw: JSON.stringify({ "User-Agent": "Proxsynth-PayloadVault/1.0" }, null, 2),
      body: "",
    }, String(p.vuln_category || "Payload").slice(0, 16));
    app.currentAppTab = "repeater";
    toast("Opened in a new Repeater tab", "", "success");
  }

  function quickTest(p) {
    var url = state.test.url.trim();
    if (!url) { toast("Enter an address first", "", "error"); return; }
    state.testing = true; state.testResult = null;
    renderResult();
    api("/api/payloads/test", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        raw_payload: p.payload || "", target_url: url, http_method: "GET", target_param: state.test.param.trim(),
        vuln_type: p.vuln_category || "CUSTOM", project: currentProject(),
      }),
    }).then(function (res) { return res.json().then(function (d) { if (!res.ok) throw new Error(typeof d.detail === "string" ? d.detail : "the server answered " + res.status); return d; }); })
      .catch(function (e) { return { error: e.message }; })
      .then(function (d) {
        state.testing = false;
        if (String(state.selectedId) !== String(p.id)) return;
        state.testResult = d;
        renderResult();
      });
  }

  /* The toolbar and both panels are built once, so typing is never interrupted. */
  var ui = null;
  function build(mount) {
    clear(mount);
    ui = {};
    var search = el("input", { type: "search", class: "ds-input ds-fill", placeholder: "Search payloads, tags or technology", "aria-label": "Search payloads", value: state.filters.search });
    var timer = null;
    search.addEventListener("input", function () {
      clearTimeout(timer);
      timer = setTimeout(function () { state.filters.search = search.value.trim(); fetchPayloads(); }, 250);
    });
    function pick(key, label) {
      var node = el("select", { class: "ds-select", "aria-label": label });
      node.addEventListener("change", function () { state.filters[key] = node.value; fetchPayloads(); });
      return node;
    }
    ui.category = pick("category", "Type"); ui.stack = pick("stack", "Technology");
    ui.count = el("span", { class: "ds-text-dim", role: "status" });
    ui.list = el("div", { class: "ds-scroll", tabindex: "0", role: "region", "aria-label": "Payloads" });
    ui.detail = el("section", { class: "ds-split__detail", "aria-label": "Payload", hidden: true });
    ui.split = el("div", { class: "ds-split" }, [
      el("section", { class: "ds-split__list" }, [
        el("div", { class: "ds-toolbar ds-toolbar--bar" }, [search, ui.category, ui.stack]),
        el("div", { class: "ds-toolbar ds-toolbar--bar" }, [ui.count]), ui.list,
      ]), ui.detail,
    ]);
    ui.split.style.setProperty("--split", "52%");
    mount.appendChild(ui.split);
  }
  function fill(node, values, current, all) {
    clear(node);
    [["ALL", all]].concat(values.filter(function (v) { return v !== "ALL"; }).map(function (v) { return [v, human(v)]; })).forEach(function (o) { node.appendChild(el("option", { value: o[0], text: o[1] })); });
    node.value = current;
  }
  function row(p) {
    var on = String(p.id) === String(state.selectedId);
    return el("button", { type: "button", class: "ds-item ds-item--two ds-row" + (on ? " is-selected" : ""), "aria-pressed": String(on), onclick: function () { select(p.id); } }, [
      el("span", { class: "ds-mono ds-item__main", text: p.payload || "" }),
      el("small", { text: [human(p.vuln_category), p.tech_stack !== "ALL" && human(p.tech_stack), p.name].filter(Boolean).join(", ") }),
    ]);
  }
  function select(id) {
    state.selectedId = id; state.testResult = null;
    renderList(); renderDetail();
  }

  function render() {
    var mount = document.getElementById("payloadVaultMount");
    if (!mount) return;
    if (!ui || !mount.contains(ui.split)) build(mount);
    fill(ui.category, state.categories, state.filters.category, "Every type");
    fill(ui.stack, state.stacks, state.filters.stack, "Every technology");
    ui.count.textContent = state.loading ? "Loading…" : (state.payloads.length < state.total ? "First " + state.payloads.length + " of " + state.total : state.total) + " payloads from PayloadsAllTheThings and your own lists";
    renderList(); renderDetail();
  }
  function renderList() {
    var top = ui.list.scrollTop;
    clear(ui.list);
    if (state.error) ui.list.appendChild(el("p", { class: "ds-banner ds-banner--error", role: "alert", text: state.error }));
    else if (!state.payloads.length && !state.loading) {
      ui.list.appendChild(el("div", { class: "ds-state" }, [el("p", { class: "ds-state__title", text: "No match" }), el("p", { class: "ds-state__hint", text: "No payload matches this search and these filters." })]));
    }
    state.payloads.forEach(function (p) { ui.list.appendChild(row(p)); });
    ui.list.scrollTop = top;
  }
  function renderDetail() {
    var p = selected();
    clear(ui.detail);
    ui.detail.hidden = !p;
    ui.split.classList.toggle("has-detail", !!p);
    if (!p) return;
    function typed(key, placeholder) {
      var node = el("input", { type: "text", class: "ds-input ds-mono", placeholder: placeholder, value: state.test[key] });
      node.addEventListener("input", function () { state.test[key] = node.value; });
      return node;
    }
    var field = window.proxsynthUi.field;
    var facts = [["Type", human(p.vuln_category)], ["Technology", p.tech_stack === "ALL" ? "Any" : human(p.tech_stack)], ["Severity", p.severity && human(p.severity)], ["Tags", p.tags], ["CWE", p.cwe], ["Source", p.source]];
    ui.result = el("div", { role: "status" });
    ui.detail.appendChild(el("div", { class: "ds-detail" }, [
      el("div", { class: "ds-toolbar ds-toolbar--bar" }, [
        el("button", { type: "button", class: "ds-btn ds-btn--primary", text: "Copy", onclick: function () { copyText(p.payload || ""); } }),
        el("button", { type: "button", class: "ds-btn", text: "Send to Fuzzer", onclick: function () { sendToFuzzer(p); } }),
        el("button", { type: "button", class: "ds-btn", text: "Send to Repeater", onclick: function () { sendToRepeater(p); } }),
        el("div", { class: "ds-toolbar__end" }, [el("button", { type: "button", class: "ds-btn ds-btn--sm ds-overlay-only", text: "Back to list", onclick: function () { select(null); } })]),
      ]),
      el("div", { class: "ds-detail__scroll" }, [
        el("h3", { text: p.name || (p.vuln_category ? human(p.vuln_category) : "Payload") }),
        p.description ? el("p", { text: p.description }) : null,
        el("pre", { class: "ds-codeview", text: p.payload || "" }),
        el("table", { class: "ds-kv ds-kv--named" }, [el("tbody", {}, facts.filter(function (f) { return f[1]; }).map(function (f) {
          return el("tr", {}, [el("td", { class: "k", text: f[0] }), el("td", { class: "v", text: String(f[1]) })]);
        }))]),
        el("h3", { text: "Try it on a target" }),
        el("form", { class: "ds-fieldset", onsubmit: function (ev) { ev.preventDefault(); quickTest(p); } }, [
          field("Address", typed("url", "https://shop.example.com/search?q=lamp")),
          field("Parameter", typed("param", "q"), "Optional. The payload replaces the value of this parameter."),
          el("div", { class: "ds-toolbar" }, [ui.run = el("button", { type: "submit", class: "ds-btn", text: "Send" })]),
        ]),
        ui.result,
      ]),
    ]));
    renderResult();
  }
  function renderResult() {
    if (!ui || !ui.result) return;
    var r = state.testResult;
    clear(ui.result);
    ui.run.disabled = state.testing;
    ui.run.textContent = state.testing ? "Sending…" : "Send";
    if (!r) return;
    var failed = r.error || r.success === false;
    ui.result.appendChild(el("div", { class: "ds-result" }, failed ? [el("strong", { class: "ds-text-confirmed", text: "The request failed" }), el("p", { text: String(r.error || r.detail || "No answer from the target.") })] : [
      el("strong", { class: r.is_reflected ? "ds-text-confirmed" : "", text: r.is_reflected ? "The payload came back in the answer" : "The payload did not come back" }),
      el("p", { text: "Status " + (r.status_code || "unknown") + (r.duration_ms !== undefined ? ", " + r.duration_ms + " ms" : "") }),
      el("details", { class: "ds-more" }, [el("summary", { text: "Full result" }), el("pre", { class: "ds-codeview", text: JSON.stringify(r, null, 2).slice(0, 4000) })]),
    ]));
  }

  window.proxsynthVault = { refresh: refresh, open: function () { var app = getApp(); if (app) app.currentAppTab = "payload_vault"; refresh(); }, state: state };
  document.addEventListener("DOMContentLoaded", function () { setTimeout(function () { if (document.getElementById("payloadVaultMount")) refresh(); }, 900); });
})();
