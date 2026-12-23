/* Proxsynth Proxy Traffic docked split-pane inspector + keyboard navigation.
   Orientation: bottom | right | modal-expanded (persisted in localStorage).
   Docked pane is injected next to the existing traffic table; the Alpine modal
   inspector stays available as the expanded view. */
(function () {
  if (window.proxsynthProxy) return;

  // Shared UI core (core/ui.js) — consume proxsynthUi instead of duplicating boilerplate.
  function getApp() { return window.proxsynthUi.getApp(); }
  function el(tag, attrs, children) { return window.proxsynthUi.el(tag, attrs, children); }
  function clear(n) { return window.proxsynthUi.clear(n); }

  var ORIENT_KEY = "proxsynth_docked_orientation";
  var DOCK_KEY = "proxsynth_docked_inspector";
  var app = null;
  var scheduled = false;


  function getOrientation() {
    try { return localStorage.getItem(ORIENT_KEY) || "bottom"; } catch (e) { return "bottom"; }
  }

  function setOrientation(orient) {
    var a = getApp();
    if (!a) return;
    if (orient !== "bottom" && orient !== "right" && orient !== "modal-expanded") orient = "bottom";
    try { localStorage.setItem(ORIENT_KEY, orient); } catch (e) { }
    a.dockedOrientation = orient;
    if (orient === "modal-expanded") {
      a.inspectorModalOpen = true;
      if (a.selectedLogId && !a.selectedLogDetail) a.selectLog(a.selectedLogId);
    } else {
      a.inspectorModalOpen = false;
      a.dockedInspector = a.selectedLogId ? true : a.dockedInspector;
      a.layoutOrientation = orient === "right" ? "horizontal" : "vertical";
      try { localStorage.setItem("proxsynth_layout_orientation", a.layoutOrientation); } catch (e) { }
    }
    schedule();
  }

  function closeInspector() {
    var a = getApp();
    if (!a) return;
    a.inspectorModalOpen = false;
    a.dockedInspector = false;
    try { localStorage.setItem(DOCK_KEY, "0"); } catch (e) { }
    schedule();
  }

  function openModal() {
    var a = getApp();
    if (!a) return;
    if (a.selectedLogId && !a.selectedLogDetail) a.selectLog(a.selectedLogId);
    a.inspectorModalOpen = true;
    schedule();
  }


  function injectToolbar() {
    var section = document.querySelector("#proxySplitPane > section");
    if (!section) return;
    if (document.getElementById("dockedInspectorBar")) return;
    var a = getApp();
    var orient = getOrientation();
    var bar = el("div", {
      id: "dockedInspectorBar",
      style: {
        display: "flex", flexWrap: "wrap", alignItems: "center", gap: "6px",
        padding: "5px 10px", borderBottom: "1px solid var(--ds-line)",
        background: "var(--ds-raised)", fontFamily: "var(--ds-mono)", fontSize: "11px",
        color: "var(--ds-ink-dim)", flexShrink: "0",
      },
    });
    bar.appendChild(el("span", { style: { fontWeight: "700", color: "var(--ds-signal)" }, text: "INSPECTOR" }));
    function btn(label, value, title) {
      var active = orient === value;
      return el("button", {
        type: "button", title: title || label,
        style: {
          padding: "2px 8px", borderRadius: "5px", cursor: "pointer", fontSize: "10px",
          fontFamily: "var(--ds-mono)", fontWeight: "700",
          border: "1px solid " + (active ? "var(--ds-signal)" : "var(--ds-line)"),
          background: active ? "var(--ds-signal-wash)" : "var(--ds-void)",
          color: active ? "var(--ds-signal)" : "var(--ds-ink-dim)",
        },
        text: label,
        onclick: function () { setOrientation(value); },
      });
    }
    bar.appendChild(btn("Bottom", "bottom", "Dock inspector below the traffic table"));
    bar.appendChild(btn("Right", "right", "Dock inspector to the right of the traffic table"));
    bar.appendChild(btn("Modal", "modal-expanded", "Expand inspector as a full modal (Enter)"));
    bar.appendChild(el("span", { style: { color: "var(--ds-ink-mute)", fontSize: "10px", marginLeft: "4px" }, text: "j/k or ↑/↓ navigate · Enter expand · Esc close · Ctrl+R repeater · Alt+1…4 views" }));
    var target = document.getElementById("logsTableContainer");
    if (target && target.parentNode === section) section.insertBefore(bar, target);
    else section.insertBefore(bar, section.firstChild);
  }


  var viewState = { reqMode: "pretty", resMode: "pretty", decoderOpen: false, lastLogId: null };

  function tryPrettyJson(raw) {
    var s = String(raw === null || raw === undefined ? "" : raw).trim();
    if (!s || (s.charAt(0) !== "{" && s.charAt(0) !== "[")) return null;
    try { return JSON.stringify(JSON.parse(s), null, 2); } catch (e) { return null; }
  }

  function renderJsonHighlight(prettyText) {
    var pre = el("pre", {
      class: "ds-codeview ds-json-view",
      style: { margin: "0", padding: "7px", whiteSpace: "pre-wrap", wordBreak: "break-word", maxHeight: "260px", overflow: "auto", fontSize: "10px" },
    });
    var re = /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g;
    var last = 0, m;
    while ((m = re.exec(prettyText)) !== null) {
      if (m.index > last) pre.appendChild(document.createTextNode(prettyText.slice(last, m.index)));
      var cls = "";
      if (m[1]) cls = m[2] ? "ds-json-key" : "ds-json-str";
      else if (m[3]) cls = "ds-json-bool";
      else cls = "ds-json-num";
      pre.appendChild(el("span", { class: cls, text: m[0] }));
      last = re.lastIndex;
    }
    if (last < prettyText.length) pre.appendChild(document.createTextNode(prettyText.slice(last)));
    return pre;
  }

  function decodeB64UrlToString(input) {
    var norm = String(input || "").replace(/-/g, "+").replace(/_/g, "/").replace(/\s+/g, "");
    while (norm.length % 4) norm += "=";
    var bin = atob(norm);
    var bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    if (window.TextDecoder) {
      try { return new TextDecoder("utf-8", { fatal: false }).decode(bytes); } catch (e) { }
    }
    try { return decodeURIComponent(escape(bin)); } catch (e) { return bin; }
  }

  function printableRatio(s) {
    if (!s || !s.length) return 0;
    var ok = 0;
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127) || c > 127) ok += 1;
    }
    return ok / s.length;
  }

  function collectDecoders(d) {
    var found = [];
    var seen = {};
    function addJwt(token, source) {
      if (!token || seen[token]) return;
      var parts = token.split(".");
      if (parts.length < 2) return;
      try {
        var headerText = decodeB64UrlToString(parts[0]);
        var payloadText = decodeB64UrlToString(parts[1]);
        var header = JSON.parse(headerText);
        var payload = JSON.parse(payloadText);
        seen[token] = true;
        var chunks = [
          { label: "Header / Algorithm", text: JSON.stringify(header, null, 2) },
          { label: "Payload / Claims", text: JSON.stringify(payload, null, 2) },
        ];
        if (parts[2]) chunks.push({ label: "Signature (raw, not verified)", text: parts[2] });
        found.push({ kind: "JWT", label: "JWT (" + source + ")", source: source, raw: token, parts: chunks });
      } catch (e) { }
    }
    function scanText(text, source) {
      if (!text) return;
      text = String(text);
      var jwts = text.match(/eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{3,}/g) || [];
      jwts.forEach(function (tok) { addJwt(tok, source); });
      var b64s = text.match(/[A-Za-z0-9+/]{24,}={0,2}/g) || [];
      b64s.forEach(function (tok) {
        if (seen[tok]) return;
        try {
          var dec = decodeB64UrlToString(tok);
          if (dec && dec.length >= 8 && printableRatio(dec) >= 0.85) {
            seen[tok] = true;
            found.push({ kind: "Base64", label: "Base64 (" + source + ")", source: source, raw: tok.slice(0, 160), parts: [{ label: "Decoded (read-only)", text: dec.slice(0, 4000) }] });
          }
        } catch (e) { }
      });
      var urlMatches = text.match(/[A-Za-z0-9_.\-]{1,40}=[^&\s#]*%[0-9A-Fa-f]{2}[^&\s#]*/g) || [];
      var params = {};
      urlMatches.forEach(function (pair) {
        var idx = pair.indexOf("=");
        if (idx <= 0) return;
        var k = pair.slice(0, idx), v = pair.slice(idx + 1);
        try {
          var dec = decodeURIComponent(v.replace(/\+/g, " "));
          if (dec && dec !== v) params[k] = dec;
        } catch (e) { }
      });
      if (Object.keys(params).length) {
        var key = "url:" + source + ":" + JSON.stringify(params);
        if (!seen[key]) {
          seen[key] = true;
          found.push({ kind: "URL-encoded", label: "URL-encoded parameters (" + source + ")", source: source, raw: text.slice(0, 200), parts: [{ label: "Decoded parameters", text: JSON.stringify(params, null, 2) }] });
        }
      }
    }
    scanText(d.url || "", "URL");
    [["Request headers", d.request_headers], ["Response headers", d.response_headers]].forEach(function (pair) {
      var h = pair[1];
      if (!h) return;
      if (typeof h === "string") scanText(h, pair[0]);
      else {
        try { Object.keys(h).forEach(function (k) { scanText(k + ": " + h[k], pair[0]); }); } catch (e) { }
      }
    });
    scanText(d.request_body || "", "Request body");
    scanText(d.response_body || "", "Response body");
    return found.slice(0, 20);
  }

  function promoteToFinding(d) {
    if (!window.proxsynthFindings || typeof window.proxsynthFindings.openManualWithContext !== "function") return;
    var a = getApp();
    var active = a ? a.selectedProject : "ALL";
    window.proxsynthFindings.openManualWithContext({
      log_id: d.id || null,
      project: (active && String(active).toUpperCase() !== "ALL") ? active : "",
      method: d.method || "GET",
      path: d.path || "",
      url: d.url || "",
      status_code: d.status_code || null,
      request_body: d.request_body || "",
      response_body: d.response_body || "",
      source: "Docked Inspector",
    });
  }

  function renderPane() {
    var a = getApp();
    var split = document.getElementById("proxySplitPane");
    if (!a || !split) return;
    injectToolbar();
    var orient = getOrientation();
    var pane = document.getElementById("dockedInspectorPane");
    var divider = document.getElementById("dockedInspectorDivider");
    var showDock = orient !== "modal-expanded" && !!a.selectedLogDetail && a.dockedInspector !== false;

    if (!showDock) {
      if (pane) pane.style.display = "none";
      if (divider) divider.style.display = "none";
      return;
    }

    // Layout direction follows docked orientation.
    if (a.layoutOrientation !== (orient === "right" ? "horizontal" : "vertical")) {
      a.layoutOrientation = orient === "right" ? "horizontal" : "vertical";
    }
    var section = split.querySelector(":scope > section");
    if (section) {
      section.style.width = "auto";
      section.style.minWidth = "0";
      section.style.minHeight = "0";
    }

    if (!pane) {
      pane = el("section", {
        id: "dockedInspectorPane",
        style: {
          display: "flex", flexDirection: "column", minWidth: "0", minHeight: "0",
          background: "var(--ds-raised)", borderLeft: "1px solid var(--ds-line)",
          borderTop: "1px solid var(--ds-line)", overflow: "hidden", fontFamily: "var(--ds-mono)",
          color: "var(--ds-ink)",
        },
      });
      split.appendChild(pane);
    }
    if (!divider) {
      divider = el("div", {
        id: "dockedInspectorDivider",
        title: "Drag to resize the docked inspector",
        style: { flex: "0 0 5px", cursor: "col-resize", background: "var(--ds-line)", opacity: "0.8" },
        onmousedown: function (ev) { if (a.startSplitResize) a.startSplitResize(ev); },
      });
      split.insertBefore(divider, pane);
    }
    pane.style.display = "flex";
    divider.style.display = "block";
    divider.style.cursor = orient === "right" ? "col-resize" : "row-resize";
    var pct = Math.min(85, Math.max(15, Number(a.tableSplitPct || 55)));
    var panePct = (100 - pct).toFixed(1) + "%";
    if (orient === "right") {
      pane.style.flex = "0 0 " + panePct;
      pane.style.width = panePct;
      pane.style.height = "auto";
      divider.style.flex = "0 0 5px";
      divider.style.height = "auto";
      divider.style.width = "5px";
    } else {
      pane.style.flex = "0 0 " + panePct;
      pane.style.height = panePct;
      pane.style.width = "auto";
      divider.style.flex = "0 0 5px";
      divider.style.width = "auto";
      divider.style.height = "5px";
    }

    var d = a.selectedLogDetail;
    if (viewState.lastLogId !== (d ? d.id : null)) {
      viewState.lastLogId = d ? d.id : null;
      viewState.reqMode = "pretty";
      viewState.resMode = "pretty";
      viewState.decoderOpen = false;
    }
    clear(pane);
    var head = el("div", {
      style: {
        display: "flex", alignItems: "center", gap: "6px", padding: "6px 8px",
        borderBottom: "1px solid var(--ds-line)", background: "var(--ds-void)", flexShrink: "0",
        flexWrap: "wrap",
      },
    });
    if (d) {
      head.appendChild(el("span", { style: { fontSize: "10px", fontWeight: "700", color: "var(--ds-signal)" }, text: String(d.method || "GET") }));
      head.appendChild(el("span", { style: { fontSize: "10px", color: "var(--ds-ink)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", flex: "1", minWidth: "60px" }, title: d.url || "", text: d.url || "" }));
      head.appendChild(el("span", { style: { fontSize: "10px", color: "var(--ds-ink-dim)" }, text: String(d.status_code || "ERR") + " · " + String(d.duration_ms || 0) + "ms" }));
      head.appendChild(el("button", { class: "ds-btn", style: { fontSize: "10px", padding: "2px 7px" }, text: "Promote to Finding", title: "Open Add Manual Finding prefilled from this request", onclick: function () { promoteToFinding(d); } }));
      head.appendChild(el("button", { class: "ds-btn", style: { fontSize: "10px", padding: "2px 7px" }, text: "Repeater (Ctrl+R)", onclick: function () { if (a.selectedLogDetail) a.sendSelectedToRepeater(); } }));
      head.appendChild(el("button", { class: "ds-btn", style: { fontSize: "10px", padding: "2px 7px" }, text: "Fuzzer", onclick: function () { if (a.selectedLogDetail) a.sendSelectedToFuzzer(); } }));
      head.appendChild(el("button", { class: "ds-btn", style: { fontSize: "10px", padding: "2px 7px" }, text: "Expand (Enter)", onclick: openModal }));
      head.appendChild(el("button", { class: "ds-btn ds-btn--danger", style: { fontSize: "10px", padding: "2px 7px" }, text: "Close", title: "Close inspector (Esc)", onclick: closeInspector }));
    } else {
      head.appendChild(el("span", { style: { fontSize: "10px", color: "var(--ds-ink-dim)" }, text: "Click a traffic row to inspect." }));
      head.appendChild(el("button", { class: "ds-btn", style: { fontSize: "10px", padding: "2px 7px" }, text: "Close", onclick: closeInspector }));
    }
    pane.appendChild(head);

    if (!d) {
      pane.appendChild(el("div", { style: { padding: "14px", fontSize: "11px", color: "var(--ds-ink-dim)" }, text: "No request selected. Use ArrowUp/ArrowDown or j/k to step through traffic." }));
      return;
    }

    var decoders = collectDecoders(d);
    var decoderStrip = el("div", {
      class: "ds-toolbar",
      style: { display: "flex", flexWrap: "wrap", alignItems: "center", gap: "6px", padding: "4px 8px", borderBottom: "1px solid var(--ds-line)", background: "var(--ds-raised)", fontSize: "10px", color: "var(--ds-ink-dim)", flexShrink: "0" },
    });
    decoderStrip.appendChild(el("span", { style: { fontWeight: "700", color: "var(--ds-signal)" }, text: "INLINE DECODERS" }));
    decoderStrip.appendChild(el("span", { text: decoders.length ? (decoders.length + " detected (" + Array.from(new Set(decoders.map(function (x) { return x.kind; }))).join(", ") + ")") : "none detected" }));
    if (decoders.length) {
      decoderStrip.appendChild(el("button", {
        type: "button", class: "ds-btn ds-btn--primary", style: { fontSize: "10px", padding: "2px 7px" },
        text: viewState.decoderOpen ? "Hide Decoded" : "Decode",
        onclick: function () { viewState.decoderOpen = !viewState.decoderOpen; renderPane(); },
      }));
    }
    pane.appendChild(decoderStrip);

    var body = el("div", { style: { flex: "1", overflow: "auto", padding: "8px", display: "flex", flexDirection: "column", gap: "8px" } });

    function stringifyHeaders(h) {
      if (!h) return "";
      if (typeof h === "string") return h;
      try { return Object.keys(h).map(function (k) { return k + ": " + h[k]; }).join("\n"); } catch (e) { return String(h); }
    }

    function rawBlock(title, text) {
      var b = el("div");
      b.appendChild(el("div", { style: { fontSize: "10px", textTransform: "uppercase", letterSpacing: "0.08em", color: "var(--ds-ink-mute)", marginBottom: "3px" }, text: title }));
      b.appendChild(el("pre", { class: "ds-codeview", style: { margin: "0", padding: "7px", whiteSpace: "pre-wrap", wordBreak: "break-word", maxHeight: "220px", overflow: "auto", fontSize: "10px" }, text: text && String(text).length ? String(text).slice(0, 20000) : "(empty)" }));
      return b;
    }

    function bodyBlock(title, text, modeKey) {
      var raw = text === null || text === undefined ? "" : String(text);
      var b = el("div");
      var hdr = el("div", { style: { display: "flex", alignItems: "center", justifyContent: "space-between", gap: "6px", marginBottom: "3px" } });
      hdr.appendChild(el("div", { style: { fontSize: "10px", textTransform: "uppercase", letterSpacing: "0.08em", color: "var(--ds-ink-mute)" }, text: title }));
      var toggles = el("div", { style: { display: "inline-flex", gap: "4px" } });
      ["pretty", "raw"].forEach(function (mode) {
        var active = viewState[modeKey] === mode;
        toggles.appendChild(el("button", {
          type: "button",
          class: "ds-btn" + (active ? " ds-btn--primary" : ""),
          style: { fontSize: "9px", padding: "1px 6px" },
          text: mode === "pretty" ? "Pretty" : "Raw",
          onclick: function () { viewState[modeKey] = mode; renderPane(); },
        }));
      });
      hdr.appendChild(toggles);
      b.appendChild(hdr);
      if (!raw) {
        b.appendChild(el("pre", { class: "ds-codeview", style: { margin: "0", padding: "7px", fontSize: "10px" }, text: "(empty)" }));
        return b;
      }
      var pretty = tryPrettyJson(raw);
      if (viewState[modeKey] === "pretty" && pretty !== null) {
        b.appendChild(renderJsonHighlight(pretty));
      } else {
        b.appendChild(el("pre", { class: "ds-codeview", style: { margin: "0", padding: "7px", whiteSpace: "pre-wrap", wordBreak: "break-word", maxHeight: "260px", overflow: "auto", fontSize: "10px" }, text: raw.slice(0, 20000) }));
      }
      return b;
    }

    if (viewState.decoderOpen && decoders.length) {
      var decPanel = el("div", { class: "ds-card", id: "dockedDecoderPanel", style: { padding: "8px", border: "1px solid var(--ds-line)", borderRadius: "8px", background: "var(--ds-void)" } });
      decPanel.appendChild(el("div", { style: { fontSize: "10px", fontWeight: "700", color: "var(--ds-signal)", marginBottom: "6px" }, text: "Decoded Values (read-only)" }));
      decoders.forEach(function (item) {
        var card = el("div", { style: { padding: "6px", border: "1px solid var(--ds-line)", borderRadius: "6px", marginBottom: "6px", background: "var(--ds-raised)" } });
        var th = el("div", { style: { display: "flex", alignItems: "center", justifyContent: "space-between", gap: "6px", marginBottom: "4px" } });
        th.appendChild(el("span", { style: { fontSize: "10px", fontWeight: "700", color: "var(--ds-potential)" }, text: item.label }));
        th.appendChild(el("button", { type: "button", class: "ds-btn", style: { fontSize: "9px", padding: "1px 6px" }, text: "Copy", onclick: function () { copyText(item.parts.map(function (p) { return p.label + ":\n" + p.text; }).join("\n\n")); } }));
        card.appendChild(th);
        item.parts.forEach(function (part) {
          card.appendChild(el("div", { style: { fontSize: "9px", textTransform: "uppercase", color: "var(--ds-ink-mute)", marginTop: "4px" }, text: part.label }));
          card.appendChild(el("pre", { class: "ds-codeview", style: { margin: "2px 0 0", padding: "5px", fontSize: "10px", whiteSpace: "pre-wrap", wordBreak: "break-word", maxHeight: "150px", overflow: "auto" }, text: part.text }));
        });
        decPanel.appendChild(card);
      });
      body.appendChild(decPanel);
    }

    var reqTabs = el("div", { style: { display: "flex", gap: "8px" } });
    reqTabs.appendChild(el("div", { style: { flex: "1", minWidth: "0" } }, [rawBlock("Request Headers", stringifyHeaders(d.request_headers))]));
    reqTabs.appendChild(el("div", { style: { flex: "1", minWidth: "0" } }, [bodyBlock("Request Body", d.request_body || "", "reqMode")]));
    body.appendChild(reqTabs);
    var resTabs = el("div", { style: { display: "flex", gap: "8px" } });
    resTabs.appendChild(el("div", { style: { flex: "1", minWidth: "0" } }, [rawBlock("Response Headers", stringifyHeaders(d.response_headers))]));
    resTabs.appendChild(el("div", { style: { flex: "1", minWidth: "0" } }, [bodyBlock("Response Body", d.response_body || "", "resMode")]));
    body.appendChild(resTabs);
    if (d.findings && d.findings.length) {
      var fWrap = el("div");
      fWrap.appendChild(el("div", { style: { fontSize: "10px", textTransform: "uppercase", color: "var(--ds-ink-mute)", marginBottom: "3px" }, text: "Findings (" + d.findings.length + ")" }));
      d.findings.forEach(function (f) {
        fWrap.appendChild(el("div", { style: { padding: "5px 7px", border: "1px solid var(--ds-line)", borderRadius: "6px", marginBottom: "4px", fontSize: "10px" } }, [
          el("span", { style: { fontWeight: "700", color: "var(--ds-potential)" }, text: String(f.severity || "INFO") + " · " }),
          el("span", { style: { color: "var(--ds-ink)" }, text: f.title || "" }),
        ]));
      });
      body.appendChild(fWrap);
    }
    pane.appendChild(body);
  }

  function schedule() {
    if (scheduled) return;
    scheduled = true;
    var run = function () {
      scheduled = false;
      try { renderPane(); } catch (e) { }
    };
    if (window.requestAnimationFrame) window.requestAnimationFrame(run); else setTimeout(run, 30);
  }

  function patchApp() {
    var a = getApp();
    if (!a || a.__proxsynthProxyPatched) return;
    a.__proxsynthProxyPatched = true;
    // Start from explicit localStorage values (keeps the two modules in sync).
    a.dockedOrientation = getOrientation();
    try {
      if (localStorage.getItem(DOCK_KEY) === "0") a.dockedInspector = false;
    } catch (e) { }

    var origOpen = a.openInspectorModal ? a.openInspectorModal.bind(a) : null;
    a.openInspectorModal = function (logId, mode) {
      if (!logId) return;
      var orient = getOrientation();
      if (orient === "modal-expanded") {
        if (origOpen) return origOpen(logId, mode);
        a.inspectorModalOpen = true;
        return a.selectLog(logId);
      }
      if (mode && typeof a.setInspectorViewMode === "function") a.setInspectorViewMode(mode);
      try { localStorage.setItem(DOCK_KEY, "1"); } catch (e) { }
      a.dockedInspector = true;
      a.inspectorModalOpen = false;
      a.layoutOrientation = orient === "right" ? "horizontal" : "vertical";
      schedule();
      return a.selectLog(logId);
    };

    if (window.Alpine && typeof Alpine.effect === "function") {
      try {
        Alpine.effect(function () {
          // Touch reactive properties so the docked pane re-renders on any change.
          void a.selectedLogDetail; void a.selectedLogId; void a.currentAppTab; void a.dockedOrientation; void a.tableSplitPct; void a.dockedInspector;
          schedule();
        });
      } catch (e) { }
    }
  }

  function bindKeys() {
    window.addEventListener("keydown", function (e) {
      var a = getApp();
      if (!a || a.currentAppTab !== "proxy") return;
      var t = e.target || {};
      var tag = (t.tagName || "").toLowerCase();
      var typing = tag === "input" || tag === "textarea" || tag === "select" || t.isContentEditable;
      if (typing && e.key !== "Escape") return;

      if (e.altKey && ["1", "2", "3", "4"].indexOf(e.key) !== -1) {
        e.preventDefault();
        e.stopPropagation();
        var modes = { "1": "request", "2": "response", "3": "split", "4": "triage" };
        if (typeof a.setInspectorViewMode === "function") a.setInspectorViewMode(modes[e.key]);
        return;
      }
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "r") {
        if (a.selectedLogDetail || a.selectedLogId) {
          e.preventDefault();
          e.stopPropagation();
          if (typeof a.sendToRepeater === "function") a.sendToRepeater(a.selectedLogDetail || a.selectedLogId);
        }
        return;
      }
      if (e.key === "ArrowDown" || e.key === "j" || e.key === "J") {
        if (e.ctrlKey || e.metaKey || e.altKey) return;
        e.preventDefault(); e.stopPropagation();
        a.dockedInspector = true;
        if (typeof a.inspectNextLog === "function") a.inspectNextLog(1);
        else {
          var list = a.filteredLogs || [];
          if (list.length) {
            var i = list.findIndex(function (l) { return l.id === a.selectedLogId; });
            var nxt = list[Math.min(list.length - 1, Math.max(0, i + 1))];
            if (nxt) a.selectLog(nxt.id);
          }
        }
        schedule();
        return;
      }
      if (e.key === "ArrowUp" || e.key === "k" || e.key === "K") {
        if (e.ctrlKey || e.metaKey || e.altKey) return;
        e.preventDefault(); e.stopPropagation();
        a.dockedInspector = true;
        if (typeof a.inspectNextLog === "function") a.inspectNextLog(-1);
        schedule();
        return;
      }
      if (e.key === "Enter" && !e.isComposing) {
        if (a.inspectorModalOpen) return;
        if (!a.selectedLogId && !a.selectedLogDetail) return;
        // Do not hijack Enter on buttons/links.
        if (tag === "button" || tag === "a") return;
        e.preventDefault();
        openModal();
        return;
      }
      if (e.key === "Escape") {
        if (a.inspectorModalOpen) { a.inspectorModalOpen = false; schedule(); return; }
        if (getOrientation() !== "modal-expanded" && (a.selectedLogDetail || a.selectedLogId)) {
          // Escape closes the docked pane selection while keeping the toolbar available.
          a.dockedInspector = false;
          schedule();
        }
      }
    }, true);
  }

  function install() {
    patchApp();
    bindKeys();
    var a = getApp();
    if (a) {
      a.dockedOrientation = getOrientation();
      if (getOrientation() !== "modal-expanded") {
        a.layoutOrientation = getOrientation() === "right" ? "horizontal" : "vertical";
      }
    }
    schedule();
    // Re-render when the proxy tab DOM is created/destroyed by Alpine x-if.
    try {
      var obs = new MutationObserver(function () {
        // Only render when the proxy tab DOM exists and our toolbar/pane has not been mounted yet.
        // Avoid re-scheduling on our own pane mutations (infinite re-render loop / click detach).
        if (document.getElementById("proxySplitPane") && !document.getElementById("dockedInspectorBar")) schedule();
      });
      obs.observe(document.body, { childList: true, subtree: true });
    } catch (e) { }
    var proxyPoll = function () {
      if (document.hidden) return;
      var appState = getApp();
      if (!appState || appState.currentAppTab !== "proxy") return;
      if (document.getElementById("proxySplitPane") && !document.getElementById("dockedInspectorBar")) schedule();
    };
    if (window.proxsynthUi && window.proxsynthUi.startVisibleInterval) {
      window.proxsynthUi.startVisibleInterval(proxyPoll, 1500);
    } else {
      setInterval(proxyPoll, 1500);
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", function () {
      setTimeout(install, 0);
    });
  } else {
    setTimeout(install, 0);
  }
  document.addEventListener("alpine:initialized", function () {
    app = null;
    patchApp();
    schedule();
  });

  window.proxsynthProxy = {
    setOrientation: setOrientation,
    getOrientation: getOrientation,
    closeInspector: closeInspector,
    openModal: openModal,
    render: schedule,
  };
  window.addEventListener("proxsynth-ws-message", function (ev) {
    var msg = ev.detail || {};
    if (msg.type === "NEW_LOG" && document.getElementById("proxySplitPane")) schedule();
  });
})();
