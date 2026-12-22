/* Proxsynth Swissky Payload Vault — visual browser, filters, detail preview, copy,
   send-to-Fuzzer/Repeater and optional quick-test through the forward proxy. */
(function () {
  if (window.proxsynthVault) return;

  // Shared UI core (core/ui.js) — consume proxsynthUi instead of duplicating boilerplate.
  function api(path, opts) { return window.proxsynthUi.api(path, opts); }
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
    testResult: null,
    testing: false,
    seeded: false,
  };

  function fallbackCopy(text) {
    var ta = document.createElement("textarea");
    ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
    document.body.appendChild(ta); ta.select();
    try { document.execCommand("copy"); toast("Copied", "Payload copied to clipboard.", "success"); } catch (e) { }
    document.body.removeChild(ta);
  }

  function selected() {
    for (var i = 0; i < state.payloads.length; i++) {
      if (String(state.payloads[i].id) === String(state.selectedId)) return state.payloads[i];
    }
    return state.payloads[0] || null;
  }

  function fetchPayloads() {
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
      state.payloads = data.payloads || [];
      state.categories = data.categories || [];
      state.stacks = data.stacks || [];
      state.total = data.total || state.payloads.length;
      state.loading = false;
      if (!state.payloads.length && !state.seeded) {
        state.seeded = true;
        return seedVault();
      }
      render();
    }).catch(function (err) {
      state.loading = false;
      state.error = "Failed to load Payload Vault: " + (err && err.message ? err.message : err);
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
      state.error = "Vault empty and seeding failed: " + e.message;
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
    toast("Payload Vault", "Payload loaded into Parameter Fuzzer.", "success");
  }

  function sendToRepeater(p) {
    var app = getApp();
    if (!app || typeof app.addRepeaterTab !== "function") return;
    var url = "https://target.local/?q=" + encodeURIComponent(p.payload || "");
    app.addRepeaterTab({
      project: currentProject(),
      method: "GET",
      url: url,
      headersRaw: JSON.stringify({ "User-Agent": "Proxsynth-PayloadVault/1.0" }, null, 2),
      body: "",
    }, "VAULT " + String(p.vuln_category || "PAYLOAD").slice(0, 12));
    app.currentAppTab = "repeater";
    toast("Payload Vault", "Opened new Repeater tab with the payload.", "success");
  }

  function quickTest(p, targetUrl, param) {
    if (!targetUrl.trim()) { toast("Target required", "Enter a target URL (with optional parameter name) to run the quick test.", "warning"); return; }
    state.testing = true; state.testResult = null;
    render();
    api("/api/payloads/test", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        raw_payload: p.payload || "", target_url: targetUrl.trim(),
        http_method: "GET", target_param: (param || "").trim(),
        vuln_type: p.vuln_category || "CUSTOM", project: currentProject(),
      }),
    }).then(function (res) { return res.json().then(function (d) { if (!res.ok) throw new Error(d.detail || ("HTTP " + res.status)); return d; }); })
      .then(function (d) {
        state.testing = false;
        state.testResult = d;
        render();
      }).catch(function (e) {
        state.testing = false;
        state.testResult = { error: e.message };
        render();
      });
  }

  function render() {
    var mount = document.getElementById("payloadVaultMount");
    if (!mount) return;
    clear(mount);
    var wrap = el("div", { style: { display: "flex", flexDirection: "column", height: "100%", background: "var(--ds-void)", color: "var(--ds-ink)", fontFamily: "var(--ds-mono)" } });
    if (window.proxsynthUi && window.proxsynthUi.isGlobalProject()) {
      var bannerHost = el("div");
      window.proxsynthUi.renderAllProjectBanner(bannerHost);
      wrap.appendChild(bannerHost);
    }

    var head = el("div", { style: { display: "flex", flexWrap: "wrap", alignItems: "center", gap: "8px", padding: "10px 12px", borderBottom: "1px solid var(--ds-line)", background: "var(--ds-raised)" } });
    head.appendChild(el("div", { style: { fontSize: "13px", fontWeight: "700" }, text: "Swissky Payload Vault" }));
    head.appendChild(el("span", { style: { fontSize: "11px", color: "var(--ds-ink-dim)" }, text: state.total + " curated vectors" }));
    var search = el("input", { type: "search", placeholder: "Search payloads, tags, tech stack…", style: inputStyle() });
    search.value = state.filters.search;
    search.addEventListener("change", function () { state.filters.search = search.value; fetchPayloads(); });
    search.addEventListener("keydown", function (ev) { if (ev.key === "Enter") { state.filters.search = search.value; fetchPayloads(); } });
    head.appendChild(search);
    var catSel = el("select", { style: inputStyle() });
    catSel.appendChild(el("option", { value: "ALL", text: "All categories" }));
    state.categories.forEach(function (c) { catSel.appendChild(el("option", { value: c, text: c })); });
    catSel.value = state.filters.category;
    catSel.addEventListener("change", function () { state.filters.category = catSel.value; fetchPayloads(); });
    head.appendChild(catSel);
    var stSel = el("select", { style: inputStyle() });
    stSel.appendChild(el("option", { value: "ALL", text: "All tech stacks" }));
    state.stacks.forEach(function (c) { stSel.appendChild(el("option", { value: c, text: c })); });
    stSel.value = state.filters.stack;
    stSel.addEventListener("change", function () { state.filters.stack = stSel.value; fetchPayloads(); });
    head.appendChild(stSel);
    head.appendChild(el("button", { class: "ds-btn", text: "Refresh", onclick: refresh }));
    wrap.appendChild(head);

    if (state.error) {
      wrap.appendChild(el("div", { style: { padding: "8px 12px", color: "var(--ds-confirmed)", fontSize: "11px", background: "var(--ds-confirmed-wash)" }, text: state.error }));
    }

    var body = el("div", { style: { flex: "1", display: "flex", minHeight: "0", overflow: "hidden" } });
    var listWrap = el("div", { style: { flex: "1", overflowY: "auto", minWidth: "0", padding: "8px" } });
    var detailWrap = el("aside", { style: { width: "min(460px, 44%)", borderLeft: "1px solid var(--ds-line)", background: "var(--ds-raised)", overflowY: "auto", padding: "12px", boxSizing: "border-box" } });
    body.appendChild(listWrap);
    body.appendChild(detailWrap);
    wrap.appendChild(body);
    mount.appendChild(wrap);

    if (state.loading) {
      listWrap.appendChild(el("div", { style: { padding: "20px", color: "var(--ds-ink-dim)", fontSize: "12px" }, text: "Loading payload vault…" }));
    } else if (!state.payloads.length) {
      listWrap.appendChild(el("div", { style: { padding: "20px", color: "var(--ds-ink-dim)", fontSize: "12px" }, text: "No payloads match the current filters." }));
    } else {
      state.payloads.forEach(function (p) {
        var isSel = String(p.id) === String(state.selectedId) || (!state.selectedId && p === state.payloads[0]);
        var card = el("div", {
          style: {
            padding: "9px 10px", marginBottom: "6px", borderRadius: "8px", cursor: "pointer",
            border: "1px solid " + (isSel ? "var(--ds-signal)" : "var(--ds-line)"),
            background: isSel ? "var(--ds-signal-wash)" : "var(--ds-raised)",
          },
          onclick: function () { state.selectedId = p.id; state.testResult = null; render(); },
        });
        var top = el("div", { style: { display: "flex", flexWrap: "wrap", gap: "5px", alignItems: "center", marginBottom: "4px" } });
        top.appendChild(el("span", { style: { fontSize: "10px", fontWeight: "700", color: "var(--ds-signal)" }, text: p.vuln_category || "CUSTOM" }));
        if (p.tech_stack) top.appendChild(el("span", { style: { fontSize: "10px", color: "var(--ds-potential)" }, text: p.tech_stack }));
        if (p.severity) top.appendChild(el("span", { style: { fontSize: "10px", color: "var(--ds-ink-dim)" }, text: p.severity }));
        card.appendChild(top);
        card.appendChild(el("div", { style: { fontSize: "11px", color: "var(--ds-ink)", wordBreak: "break-word", whiteSpace: "pre-wrap", maxHeight: "48px", overflow: "hidden" }, text: p.payload || "" }));
        listWrap.appendChild(card);
      });
    }

    // Detail preview
    var p = selected();
    if (!p) {
      detailWrap.appendChild(el("div", { style: { fontSize: "12px", color: "var(--ds-ink-dim)" }, text: "Select a payload to preview details and actions." }));
    } else {
      detailWrap.appendChild(el("div", { style: { fontSize: "13px", fontWeight: "700", marginBottom: "6px" }, text: p.name || p.vuln_category || "Payload" }));
      if (p.description) detailWrap.appendChild(el("div", { style: { fontSize: "12px", color: "var(--ds-ink-dim)", marginBottom: "8px", whiteSpace: "pre-wrap" }, text: p.description }));
      detailWrap.appendChild(el("pre", { class: "ds-codeview", style: { whiteSpace: "pre-wrap", wordBreak: "break-word", fontSize: "11px", maxHeight: "200px", overflow: "auto", marginBottom: "8px" }, text: p.payload || "" }));
      var attrs = [["Category", p.vuln_category], ["Tech stack", p.tech_stack], ["Severity", p.severity], ["Tags", p.tags], ["CWE", p.cwe], ["Source", p.source]];
      var kv = el("table", { class: "ds-kv", style: { width: "100%", fontSize: "11px", marginBottom: "10px" } });
      attrs.forEach(function (a) {
        if (!a[1]) return;
        var tr = el("tr");
        tr.appendChild(el("td", { class: "k", style: { padding: "4px 6px", color: "var(--ds-ink-mute)" }, text: a[0] }));
        tr.appendChild(el("td", { class: "v", style: { padding: "4px 6px", color: "var(--ds-ink)", wordBreak: "break-word" }, text: String(a[1]) }));
        kv.appendChild(tr);
      });
      detailWrap.appendChild(kv);

      var actions = el("div", { style: { display: "flex", flexWrap: "wrap", gap: "6px", marginBottom: "10px" } });
      actions.appendChild(el("button", { class: "ds-btn ds-btn--primary", text: "Copy", onclick: function () { copyText(p.payload || ""); } }));
      actions.appendChild(el("button", { class: "ds-btn", text: "Send to Fuzzer", onclick: function () { sendToFuzzer(p); } }));
      actions.appendChild(el("button", { class: "ds-btn", text: "Send to Repeater", onclick: function () { sendToRepeater(p); } }));
      detailWrap.appendChild(actions);

      // Quick test through the forward proxy
      detailWrap.appendChild(el("div", { style: { fontSize: "10px", textTransform: "uppercase", letterSpacing: "0.08em", color: "var(--ds-ink-mute)", marginBottom: "4px" }, text: "Quick Test Through Forward Proxy" }));
      var testInput = el("input", { type: "text", placeholder: "http://target.local/search?q=1", style: Object.assign(inputStyle(), { width: "100%", marginBottom: "5px" }) });
      var paramInput = el("input", { type: "text", placeholder: "Target parameter (optional, e.g. q)", style: Object.assign(inputStyle(), { width: "100%", marginBottom: "6px" }) });
      var testBtn = el("button", {
        class: "ds-btn", disabled: state.testing,
        text: state.testing ? "Testing…" : "Run Quick Test",
        onclick: function () { quickTest(p, testInput.value, paramInput.value); },
      });
      detailWrap.appendChild(testInput);
      detailWrap.appendChild(paramInput);
      detailWrap.appendChild(testBtn);

      if (state.testResult) {
        var tr = state.testResult;
        var resBox = el("div", { style: { marginTop: "10px", padding: "8px", borderRadius: "8px", border: "1px solid var(--ds-line)", background: "var(--ds-overlay)", fontSize: "11px" } });
        if (tr.error) {
          resBox.appendChild(el("div", { style: { color: "var(--ds-confirmed)" }, text: "Test failed: " + tr.error }));
        } else {
          var refl = tr.reflected !== undefined ? tr.reflected : (tr.reflection_detected !== undefined ? tr.reflection_detected : null);
          var title = el("div", { style: { display: "flex", gap: "6px", alignItems: "center", marginBottom: "4px" } });
          title.appendChild(el("span", { style: { fontWeight: "700", color: refl ? "var(--ds-confirmed)" : "var(--ds-verified)" }, text: refl ? "REFLECTED" : "Not reflected" }));
          title.appendChild(el("span", { style: { color: "var(--ds-ink-dim)" }, text: "status " + (tr.status_code || tr.status || "?") }));
          resBox.appendChild(title);
          resBox.appendChild(el("pre", { style: { margin: 0, whiteSpace: "pre-wrap", wordBreak: "break-word", maxHeight: "160px", overflow: "auto", color: "var(--ds-ink-dim)" }, text: JSON.stringify(tr, null, 2).slice(0, 1800) }));
        }
        detailWrap.appendChild(resBox);
      }
    }
  }

  function inputStyle() {
    return {
      background: "var(--ds-sunken)", color: "var(--ds-ink)", border: "1px solid var(--ds-line)",
      borderRadius: "6px", padding: "5px 7px", fontFamily: "var(--ds-mono)", fontSize: "11px",
    };
  }

  window.proxsynthVault = { refresh: refresh, open: function () { var app = getApp(); if (app) app.currentAppTab = "payload_vault"; refresh(); }, state: state };
  window.addEventListener("proxsynth-project-changed", function () {
    if (document.getElementById("payloadVaultMount")) render();
  });
  document.addEventListener("DOMContentLoaded", function () { setTimeout(function () { if (document.getElementById("payloadVaultMount")) refresh(); }, 900); });
})();
