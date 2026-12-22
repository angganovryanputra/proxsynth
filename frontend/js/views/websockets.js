/* Proxsynth WebSocket Frames Viewer — browses WebSocketFrameLog rows captured by the
   forward proxy MITM relay (ws:// and wss://). Safe DOM rendering only. */
(function () {
  if (window.proxsynthWebSockets) return;

  var state = {
    frames: [],
    selectedId: null,
    filters: { search: "", direction: "ALL", opcode: "ALL" },
    loading: false,
    error: "",
    lastSignature: "",
    searchDebounce: null,
  };
  var refreshTimer = null;

  function ui() { return window.proxsynthUi || null; }
  function el(tag, attrs, children) {
    var u = ui();
    if (u) return u.el(tag, attrs, children);
    var node = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) {
      if (k === "class") node.className = attrs[k];
      else if (k === "text") node.textContent = attrs[k];
      else if (k === "style" && typeof attrs[k] === "object") Object.assign(node.style, attrs[k]);
      else if (k.indexOf("on") === 0 && typeof attrs[k] === "function") node.addEventListener(k.slice(2), attrs[k]);
      else if (attrs[k] !== null && attrs[k] !== undefined) node.setAttribute(k, String(attrs[k]));
    });
    (children || []).forEach(function (c) {
      if (c === null || c === undefined) return;
      if (typeof c === "string" || typeof c === "number") node.appendChild(document.createTextNode(String(c)));
      else if (c.nodeType) node.appendChild(c);
    });
    return node;
  }
  function clear(n) { var u = ui(); if (u) u.clear(n); else if (n) while (n.firstChild) n.removeChild(n.firstChild); }
  function api(path, opts) { var u = ui(); return u ? u.api(path, opts) : fetch(path, opts); }
  function getApp() { var u = ui(); if (u) return u.getApp(); try { return window.Alpine && Alpine.$data ? Alpine.$data(document.querySelector("[x-data]")) : null; } catch (e) { return null; } }
  function toast(t, m, ty) { var u = ui(); if (u) u.toast(t, m, ty); }
  function copyText(t) { var u = ui(); if (u) u.copyText(t); }

  function projectParam() {
    var a = getApp();
    var p = a && a.selectedProject ? a.selectedProject : "default";
    return (!p || String(p).toUpperCase() === "ALL") ? "all" : String(p).toLowerCase();
  }

  function prettyPayload(text) {
    var raw = text === null || text === undefined ? "" : String(text);
    if (!raw) return "(empty)";
    try {
      var parsed = JSON.parse(raw);
      return JSON.stringify(parsed, null, 2);
    } catch (e) { return raw; }
  }

  function filteredClientSide() {
    var f = state.filters;
    var q = (f.search || "").trim().toLowerCase();
    return state.frames.filter(function (fr) {
      if (f.direction !== "ALL" && String(fr.direction || "").toUpperCase() !== f.direction) return false;
      if (f.opcode !== "ALL" && String(fr.opcode || "").toUpperCase() !== f.opcode) return false;
      if (q) {
        var blob = [fr.url, fr.payload, fr.direction, fr.opcode, fr.project].join(" ").toLowerCase();
        if (blob.indexOf(q) === -1) return false;
      }
      return true;
    });
  }

  function selectedFrame() {
    for (var i = 0; i < state.frames.length; i++) {
      if (String(state.frames[i].id) === String(state.selectedId)) return state.frames[i];
    }
    return null;
  }

  function refresh() {
    var mount = document.getElementById("websocketFramesMount");
    if (!mount) return;
    state.loading = true; state.error = "";
    render();
    var q = [];
    q.push("project=" + encodeURIComponent(projectParam()));
    q.push("limit=200");
    if (state.filters.direction !== "ALL") q.push("direction=" + encodeURIComponent(state.filters.direction));
    if (state.filters.opcode !== "ALL") q.push("opcode=" + encodeURIComponent(state.filters.opcode));
    if (state.filters.search) q.push("search=" + encodeURIComponent(state.filters.search));
    var url = "/api/ws-frames?" + q.join("&");
    api(url).then(function (res) {
      if (!res.ok) throw new Error("HTTP " + res.status);
      return res.json();
    }).then(function (data) {
      state.frames = Array.isArray(data.frames) ? data.frames : [];
      state.loading = false;
      state.error = "";
      render();
    }).catch(function (err) {
      state.loading = false;
      state.error = "Failed to load WebSocket frames: " + (err && err.message ? err.message : err);
      render();
    });
  }

  function scheduleRefresh(delay) {
    if (refreshTimer) clearTimeout(refreshTimer);
    refreshTimer = setTimeout(function () {
      refreshTimer = null;
      if (document.getElementById("websocketFramesMount")) refresh();
    }, delay || 250);
  }

  function promoteFrame(fr) {
    if (!fr || !window.proxsynthFindings || typeof window.proxsynthFindings.openManualWithContext !== "function") return;
    var a = getApp();
    var active = a && a.selectedProject ? a.selectedProject : "ALL";
    var project = "";
    if (fr.project && String(fr.project).toUpperCase() !== "ALL") project = String(fr.project).toLowerCase();
    else if (active && String(active).toUpperCase() !== "ALL") project = String(active).toLowerCase();
    var payloadExcerpt = prettyPayload(fr.payload || "").slice(0, 900);
    var evidence = [
      "WebSocket frame id: " + (fr.id !== undefined ? "#" + fr.id : "?"),
      "opcode: " + (fr.opcode || "TEXT"),
      "direction: " + (fr.direction || ""),
      "timestamp: " + (fr.timestamp || ""),
      "url: " + (fr.url || ""),
      "payload excerpt:",
      payloadExcerpt,
    ].join("\n").slice(0, 1500);
    window.proxsynthFindings.openManualWithContext({
      project: project,
      method: "WS " + (fr.direction || "FRAME"),
      url: fr.url || "",
      title: "WebSocket Finding on " + (fr.url || "ws://"),
      evidence: evidence,
      source: "WebSocket Frames Viewer",
    });
  }

  function render() {
    var mount = document.getElementById("websocketFramesMount");
    if (!mount) return;
    clear(mount);
    var wrap = el("div", { class: "ds-bg-void", style: { display: "flex", flexDirection: "column", height: "100%", color: "var(--ds-ink)", fontFamily: "var(--ds-mono)" } });

    var head = el("div", { class: "ds-toolbar", style: { display: "flex", flexWrap: "wrap", gap: "8px", alignItems: "center", padding: "10px 12px", borderBottom: "1px solid var(--ds-line)", background: "var(--ds-raised)" } });
    head.appendChild(el("div", { style: { fontSize: "13px", fontWeight: "700" }, text: "WebSocket Frames" }));
    head.appendChild(el("span", { class: "ds-pill ds-pill--agent", text: state.frames.length + " frames" }));

    var search = el("input", { id: "wsSearchInput", type: "search", class: "ds-input", placeholder: "Search payload, URL, direction…", style: { minWidth: "200px", flex: "1 1 200px" } });
    search.value = state.filters.search;
    search.addEventListener("input", function () {
      var val = search.value;
      state.filters.search = val;
      if (state.searchDebounce) clearTimeout(state.searchDebounce);
      // Debounced server-side search across ALL persisted frames (not only loaded 200).
      state.searchDebounce = setTimeout(function () { state.searchDebounce = null; refresh(); }, 300);
      // Immediate client-side filter while typing; re-focus preserved input after render.
      render();
      var fresh = document.getElementById("wsSearchInput");
      if (fresh) {
        fresh.focus();
        try { fresh.setSelectionRange(val.length, val.length); } catch (e) { }
      }
    });
    head.appendChild(search);

    var dirSel = el("select", { class: "ds-select", "aria-label": "Direction filter" });
    [["ALL", "All directions"], ["CLIENT_TO_SERVER", "CLIENT → SERVER"], ["SERVER_TO_CLIENT", "SERVER → CLIENT"]].forEach(function (p) {
      dirSel.appendChild(el("option", { value: p[0], text: p[1] }));
    });
    dirSel.value = state.filters.direction;
    dirSel.addEventListener("change", function () { state.filters.direction = dirSel.value; refresh(); });
    head.appendChild(dirSel);

    var opSel = el("select", { class: "ds-select", "aria-label": "Opcode filter" });
    ["ALL", "TEXT", "BINARY", "PING", "PONG", "CLOSE"].forEach(function (o) { opSel.appendChild(el("option", { value: o, text: o })); });
    opSel.value = state.filters.opcode;
    opSel.addEventListener("change", function () { state.filters.opcode = opSel.value; refresh(); });
    head.appendChild(opSel);

    head.appendChild(el("button", { class: "ds-btn", text: "Refresh", onclick: refresh }));
    wrap.appendChild(head);

    if (state.error) {
      wrap.appendChild(el("div", { class: "ds-banner ds-banner--error", style: { margin: "8px 12px", padding: "7px 9px", borderRadius: "6px", fontSize: "11px" }, text: state.error }));
    }

    var body = el("div", { style: { flex: "1", display: "flex", minHeight: "0", overflow: "hidden" } });
    var listWrap = el("div", { style: { flex: "1", overflow: "auto", minWidth: "0" } });
    var detailWrap = el("aside", { class: "ds-card", style: { width: "min(460px, 45%)", borderLeft: "1px solid var(--ds-line)", background: "var(--ds-raised)", overflowY: "auto", padding: "12px", boxSizing: "border-box" } });
    body.appendChild(listWrap);
    body.appendChild(detailWrap);
    wrap.appendChild(body);
    mount.appendChild(wrap);

    var rows = filteredClientSide();
    if (state.loading && !state.frames.length) {
      listWrap.appendChild(el("div", { style: { padding: "20px", fontSize: "12px", color: "var(--ds-ink-dim)" }, text: "Loading WebSocket frames…" }));
    } else if (!rows.length) {
      listWrap.appendChild(el("div", { style: { padding: "20px", fontSize: "12px", color: "var(--ds-ink-dim)", whiteSpace: "pre-wrap" }, text: "No WebSocket frames match this project/filter yet.\nCapture ws:// or wss:// traffic through the forward proxy on :8088 (the MITM relay persists frames to WebSocketFrameLog)." }));
    } else {
      var table = el("table", { class: "ds-table" });
      var thead = el("thead");
      var htr = el("tr");
      ["Timestamp", "Direction", "Type", "URL / Host", "Payload Preview", "Length"].forEach(function (h) { htr.appendChild(el("th", { text: h })); });
      thead.appendChild(htr); table.appendChild(thead);
      var tbody = el("tbody");
      rows.forEach(function (fr) {
        var payload = String(fr.payload || "");
        var tr = el("tr", { "aria-selected": String(fr.id) === String(state.selectedId) ? "true" : "false" });
        tr.appendChild(el("td", { text: String(fr.timestamp || "").replace("T", " ").slice(0, 23) }));
        var dirLabel = String(fr.direction || "").toUpperCase() === "CLIENT_TO_SERVER" ? "CLIENT → SERVER" : (String(fr.direction || "").toUpperCase() === "SERVER_TO_CLIENT" ? "SERVER → CLIENT" : String(fr.direction || ""));
        tr.appendChild(el("td", {}, [el("span", { class: fr.direction === "CLIENT_TO_SERVER" ? "ds-pill ds-pill--potential" : "ds-pill ds-pill--verified", text: dirLabel })]));
        tr.appendChild(el("td", { text: fr.opcode || "TEXT" }));
        tr.appendChild(el("td", { title: fr.url || "", style: { maxWidth: "220px", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }, text: fr.url || "-" }));
        tr.appendChild(el("td", { title: payload.slice(0, 300), style: { maxWidth: "280px", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", color: "var(--ds-ink-dim)" }, text: payload.slice(0, 120).replace(/\s+/g, " ") || "(empty)" }));
        tr.appendChild(el("td", { style: { fontVariantNumeric: "tabular-nums" }, text: payload.length + " B" }));
        tr.addEventListener("click", function () { state.selectedId = fr.id; render(); });
        tbody.appendChild(tr);
      });
      table.appendChild(tbody);
      listWrap.appendChild(table);
    }

    var fr = selectedFrame();
    if (!fr) {
      detailWrap.appendChild(el("div", { style: { fontSize: "12px", color: "var(--ds-ink-dim)" }, text: "Select a WebSocket frame to inspect its pretty-printed payload." }));
    } else {
      detailWrap.appendChild(el("div", { style: { fontSize: "13px", fontWeight: "700", marginBottom: "4px" }, text: String(fr.opcode || "TEXT") + " · " + String(fr.direction || "") }));
      detailWrap.appendChild(el("div", { style: { fontSize: "10px", color: "var(--ds-ink-mute)", wordBreak: "break-word", marginBottom: "4px" }, text: (fr.url || "-") }));
      detailWrap.appendChild(el("div", { style: { fontSize: "10px", color: "var(--ds-ink-mute)", marginBottom: "8px" }, text: "project: " + (fr.project || "default") + " · id #" + fr.id + " · " + String(fr.timestamp || "").replace("T", " ").slice(0, 23) + " · " + String(fr.payload || "").length + " B" }));
      var pretty = prettyPayload(fr.payload || "");
      var pre = el("pre", { class: "ds-codeview", style: { margin: "0 0 8px", padding: "8px", fontSize: "11px", whiteSpace: "pre-wrap", wordBreak: "break-word", maxHeight: "420px", overflow: "auto" }, text: pretty });
      detailWrap.appendChild(pre);
      var act = el("div", { style: { display: "flex", gap: "6px", flexWrap: "wrap" } });
      act.appendChild(el("button", { class: "ds-btn ds-btn--primary", text: "Promote to Finding", title: "Open Add Manual Finding prefilled from this WebSocket frame", onclick: function () { promoteFrame(fr); } }));
      act.appendChild(el("button", { class: "ds-btn", text: "Copy Payload", onclick: function () { copyText(String(fr.payload || "")); } }));
      act.appendChild(el("button", { class: "ds-btn", text: "Copy Decoded View", onclick: function () { copyText(pretty); } }));
      detailWrap.appendChild(act);
    }
  }

  window.proxsynthWebSockets = {
    refresh: refresh,
    state: state,
    open: function () { var a = getApp(); if (a) a.currentAppTab = "websocket_frames"; setTimeout(refresh, 120); },
  };

  window.addEventListener("proxsynth-ws-message", function (ev) {
    var msg = ev.detail || {};
    if (msg.type === "WS_FRAME") {
      var mount = document.getElementById("websocketFramesMount");
      if (mount && mount.offsetParent !== null) scheduleRefresh(200);
    }
  });
  window.addEventListener("proxsynth-project-changed", function () {
    if (document.getElementById("websocketFramesMount")) scheduleRefresh(150);
  });
  document.addEventListener("DOMContentLoaded", function () {
    setTimeout(function () { if (document.getElementById("websocketFramesMount")) refresh(); }, 700);
  });
  if (document.readyState !== "loading") {
    setTimeout(function () { if (document.getElementById("websocketFramesMount")) refresh(); }, 700);
  }
})();
