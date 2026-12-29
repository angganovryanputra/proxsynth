/* Traffic view: detail panel placement, keyboard navigation, body rendering and
   the inline decoders. The markup lives in index.html (#proxySplitPane). */
(function () {
  if (window.proxsynthProxy) return;

  // Shared UI core (core/ui.js) — consume proxsynthUi instead of duplicating boilerplate.
  function getApp() { return window.proxsynthUi.getApp(); }
  function el(tag, attrs, children) { return window.proxsynthUi.el(tag, attrs, children); }
  function clear(n) { return window.proxsynthUi.clear(n); }

  var ORIENT_KEY = "proxsynth_docked_orientation";
  var HIGHLIGHT_LIMIT = 200000; // above this, colouring a body costs more than it helps

  function getOrientation() {
    var v = null;
    try { v = localStorage.getItem(ORIENT_KEY); } catch (e) { }
    return v === "bottom" || v === "modal-expanded" ? v : "right";
  }

  function setOrientation(orient) {
    var a = getApp();
    if (!a) return;
    if (orient !== "bottom" && orient !== "modal-expanded") orient = "right";
    try { localStorage.setItem(ORIENT_KEY, orient); } catch (e) { }
    a.dockedOrientation = orient;
    a.inspectorModalOpen = orient === "modal-expanded";
    if (orient !== "modal-expanded") a.layoutOrientation = orient === "right" ? "horizontal" : "vertical";
  }

  function closeInspector() {
    var a = getApp();
    if (!a) return;
    a.inspectorModalOpen = false;
    a.dockedInspector = false;
    var list = document.getElementById("logsTableContainer");
    if (list) list.focus({ preventScroll: true });
  }

  function openModal() {
    var a = getApp();
    if (!a || !a.selectedLogId) return;
    a.dockedInspector = true;
    a.inspectorModalOpen = true;
    if (!a.selectedLogDetail) a.selectLog(a.selectedLogId);
  }

  /* ---- Bodies ---------------------------------------------------------- */

  function isJson(text) {
    var s = String(text || "").trim();
    if (s.charAt(0) !== "{" && s.charAt(0) !== "[") return false;
    try { JSON.parse(s); return true; } catch (e) { return false; }
  }

  function renderJsonHighlight(host, text) {
    var re = /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g;
    var last = 0, m;
    while ((m = re.exec(text)) !== null) {
      if (m.index > last) host.appendChild(document.createTextNode(text.slice(last, m.index)));
      var cls = m[1] ? (m[2] ? "ds-json-key" : "ds-json-str") : (m[3] ? "ds-json-bool" : "ds-json-num");
      host.appendChild(el("span", { class: cls, text: m[0] }));
      last = re.lastIndex;
    }
    if (last < text.length) host.appendChild(document.createTextNode(text.slice(last)));
  }

  function countMatches(text, query) {
    if (!query) return 0;
    return String(text || "").toLowerCase().split(String(query).toLowerCase()).length - 1;
  }

  function renderBody(host, text, pretty, query) {
    clear(host);
    text = String(text || "");
    if (!text) { host.textContent = "(empty)"; return; }
    if (query) {
      var low = text.toLowerCase(), q = String(query).toLowerCase(), at = 0, hit;
      while ((hit = low.indexOf(q, at)) !== -1) {
        host.appendChild(document.createTextNode(text.slice(at, hit)));
        host.appendChild(el("mark", { text: text.slice(hit, hit + q.length) }));
        at = hit + q.length;
      }
      host.appendChild(document.createTextNode(text.slice(at)));
      return;
    }
    if (pretty && text.length < HIGHLIGHT_LIMIT && isJson(text)) renderJsonHighlight(host, text);
    else host.textContent = text;
  }

  /* ---- INLINE DECODERS: JWT, Base64 and URL-encoded values ------------- */

  function decodeB64UrlToString(input) {
    var norm = String(input || "").replace(/-/g, "+").replace(/_/g, "/").replace(/\s+/g, "");
    while (norm.length % 4) norm += "=";
    var bin = atob(norm);
    var bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  }

  function printableRatio(s) {
    if (!s || !s.length) return 0;
    var ok = 0;
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if (c === 0xfffd) continue; // bytes that were not text
      if (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127) || c > 159) ok += 1;
    }
    return ok / s.length;
  }

  function jwtExpiry(payload) {
    if (!payload || typeof payload.exp !== "number") return "Never expires (no exp claim)";
    var when = new Date(payload.exp * 1000);
    if (isNaN(when.getTime())) return "Expiry is not a valid date";
    return (when.getTime() < Date.now() ? "Expired " : "Valid until ") + when.toLocaleString();
  }

  function collectDecoders(d) {
    var found = [];
    var seen = {};
    function addJwt(token, source) {
      if (!token || seen[token]) return;
      var parts = token.split(".");
      if (parts.length < 2) return;
      try {
        var header = JSON.parse(decodeB64UrlToString(parts[0]));
        var payload = JSON.parse(decodeB64UrlToString(parts[1]));
        seen[token] = true;
        var chunks = [
          { label: "Header", text: JSON.stringify(header, null, 2) },
          { label: "Payload", text: JSON.stringify(payload, null, 2) },
        ];
        if (parts[2]) chunks.push({ label: "Signature (not checked)", text: parts[2] });
        found.push({ kind: "JWT", source: source, note: jwtExpiry(payload), parts: chunks });
      } catch (e) { }
    }
    function scanText(text, source) {
      if (!text) return;
      text = String(text);
      (text.match(/eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*/g) || []).forEach(function (tok) { addJwt(tok, source); });
      (text.match(/[A-Za-z0-9+/]{24,}={0,2}/g) || []).forEach(function (tok) {
        if (seen[tok]) return;
        try {
          var dec = decodeB64UrlToString(tok);
          if (dec.length >= 8 && printableRatio(dec) >= 0.95) {
            seen[tok] = true;
            found.push({ kind: "Base64", source: source, parts: [{ label: "Decoded", text: dec.slice(0, 4000) }] });
          }
        } catch (e) { }
      });
      var params = {};
      (text.match(/[A-Za-z0-9_.\-]{1,40}=[^&\s#]*%[0-9A-Fa-f]{2}[^&\s#]*/g) || []).forEach(function (pair) {
        var idx = pair.indexOf("=");
        if (idx <= 0) return;
        var v = pair.slice(idx + 1);
        try {
          var dec = decodeURIComponent(v.replace(/\+/g, " "));
          if (dec && dec !== v) params[pair.slice(0, idx)] = dec;
        } catch (e) { }
      });
      if (Object.keys(params).length) {
        found.push({ kind: "URL-encoded", source: source, parts: [{ label: "Decoded values", text: JSON.stringify(params, null, 2) }] });
      }
    }
    function scanHeaders(h, source) {
      if (!h) return;
      if (typeof h === "string") scanText(h, source);
      else Object.keys(h).forEach(function (k) { scanText(k + ": " + h[k], source); });
    }
    scanText(d.url, "URL");
    scanHeaders(d.request_headers, "Request headers");
    scanText(d.request_body, "Request body");
    seen = {}; // a value echoed back by the server is worth showing on both sides
    scanHeaders(d.response_headers, "Response headers");
    scanText(d.response_body, "Response body");
    return found.slice(0, 40);
  }

  // Called from several bindings per render, so remember the last result.
  var cache = { detail: null, list: [] };
  function decodedFor(detail, side) {
    if (!detail) return [];
    var raw = window.Alpine && Alpine.raw ? Alpine.raw(detail) : detail;
    if (cache.detail !== raw) cache = { detail: raw, list: collectDecoders(raw) };
    return cache.list.filter(function (x) { return (x.source.indexOf("Response") === 0) === (side === "response"); });
  }

  function renderDecoded(host, detail, side) {
    clear(host);
    decodedFor(detail, side).forEach(function (item) {
      host.appendChild(el("article", { class: "ds-finding" }, [
        el("div", { class: "ds-toolbar" }, [
          el("strong", { text: item.kind }),
          el("span", { class: "ds-text-dim", text: item.source + (item.note ? ". " + item.note : "") }),
          el("div", { class: "ds-toolbar__end" }, [
            el("button", {
              type: "button", class: "ds-btn ds-btn--sm ds-btn--quiet", text: "Copy",
              onclick: function () { window.proxsynthUi.copyText(item.parts.map(function (p) { return p.label + ":\n" + p.text; }).join("\n\n")); },
            }),
          ]),
        ]),
      ].concat(item.parts.map(function (p) {
        return el("div", {}, [el("span", { class: "ds-text-dim", text: p.label }), el("pre", { class: "ds-codeview", text: p.text })]);
      }))));
    });
  }

  // Behind the "Promote to Finding" button.
  function promoteToFinding(d) {
    if (!d || !window.proxsynthFindings || typeof window.proxsynthFindings.openManualWithContext !== "function") return;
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
      source: "Traffic",
    });
  }

  /* ---- Keyboard -------------------------------------------------------- */

  function bindKeys() {
    window.addEventListener("keydown", function (e) {
      var a = getApp();
      if (!a || a.currentAppTab !== "proxy") return;
      var t = e.target && e.target.closest ? e.target : document.body;
      var tag = (t.tagName || "").toLowerCase();
      if (tag === "input" || tag === "textarea" || tag === "select" || t.isContentEditable) return;
      if (t.closest('[role="dialog"], [aria-modal="true"], details[open], .ds-menu')) return;

      if (e.altKey && !e.shiftKey && !e.ctrlKey && /^[1-4]$/.test(e.key)) {
        e.preventDefault();
        e.stopPropagation();
        a.setInspectorViewMode({ "1": "request", "2": "response", "3": "split", "4": "triage" }[e.key]);
        return;
      }
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "r") {
        if (a.selectedLogId) {
          e.preventDefault();
          e.stopPropagation();
          a.sendToRepeater(a.selectedLogDetail || a.selectedLogId);
        }
        return;
      }
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      var arrow = e.key === "ArrowDown" || e.key === "ArrowUp";
      // Arrows scroll the detail panel when the focus is inside it; J and K always move.
      if (arrow && t.closest("#trafficDetail")) return;
      if (arrow || /^[jk]$/i.test(e.key)) {
        e.preventDefault();
        e.stopPropagation();
        a.inspectNextLog(e.key === "ArrowDown" || e.key.toLowerCase() === "j" ? 1 : -1);
        return;
      }
      if (e.key === "Enter" && !e.isComposing && tag !== "button" && tag !== "a" && tag !== "summary") {
        if (!a.selectedLogId || a.inspectorModalOpen) return;
        e.preventDefault();
        openModal();
        return;
      }
      if (e.key === "Escape" && a.detailOpen()) {
        if (a.inspectorModalOpen && getOrientation() !== "modal-expanded") a.inspectorModalOpen = false;
        else closeInspector();
      }
    }, true);
  }

  bindKeys();

  window.proxsynthProxy = {
    setOrientation: setOrientation,
    getOrientation: getOrientation,
    closeInspector: closeInspector,
    openModal: openModal,
    renderBody: renderBody,
    countMatches: countMatches,
    collectDecoders: collectDecoders,
    decodedFor: decodedFor,
    renderDecoded: renderDecoded,
    promoteToFinding: promoteToFinding,
  };
})();
