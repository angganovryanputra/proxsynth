/* WebSockets: frames that passed through the proxy, and frames that wait for a decision. */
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
    wsIntercept: { enabled: false, pending: [], loading: false, error: "" },
  };
  var refreshTimer = null;

  function el(tag, attrs, children) { return window.proxsynthUi.el(tag, attrs, children); }
  function clear(n) { return window.proxsynthUi.clear(n); }
  function api(path, opts) { return window.proxsynthUi.api(path, opts); }
  function getApp() { return window.proxsynthUi.getApp(); }
  function toast(t, m, ty) { return window.proxsynthUi.toast(t, m, ty); }
  function copyText(t) { return window.proxsynthUi.copyText(t); }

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
      refreshWsIntercept();
    }).catch(function (err) {
      state.loading = false;
      state.error = "The frames did not load: " + (err && err.message ? err.message : err);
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

  /* WS Intercept: OFF / ON toggle + pending-frame editor (safe DOM APIs only). */
  function refreshWsIntercept() {
    if (!document.getElementById("websocketFramesMount")) return Promise.resolve();
    return Promise.all([
      api("/api/ws-intercept/status").then(function (r) { return r.ok ? r.json() : null; }).catch(function () { return null; }),
      api("/api/ws-intercept/pending").then(function (r) { return r.ok ? r.json() : null; }).catch(function () { return null; }),
    ]).then(function (results) {
      if (results[0]) state.wsIntercept.enabled = !!results[0].enabled;
      if (results[1]) state.wsIntercept.pending = Array.isArray(results[1].frames) ? results[1].frames : [];
      if (document.getElementById("websocketFramesMount")) render();
    }).catch(function () { });
  }

  function toggleWsIntercept() {
    var next = !state.wsIntercept.enabled;
    api("/api/ws-intercept/toggle", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ enabled: next }),
    }).then(function (res) {
      if (!res.ok) throw new Error("HTTP " + res.status);
      return res.json();
    }).then(function (data) {
      state.wsIntercept.enabled = !!(data && (data.enabled || (data.ws_intercept && data.ws_intercept.enabled)));
      toast(state.wsIntercept.enabled ? "Frame intercept is on" : "Frame intercept is off",
        state.wsIntercept.enabled ? "Each frame waits for you, and is forwarded by itself after 30 seconds." : "", "info");
      refreshWsIntercept();
    }).catch(function (err) {
      toast("Frame intercept was not changed", err && err.message ? err.message : String(err), "error");
    });
  }

  function resolveWsInterceptFrame(frameId, action, payload) {
    var body = { action: action };
    if (action === "forward" && payload !== null && payload !== undefined) body.payload = String(payload);
    api("/api/ws-intercept/" + encodeURIComponent(frameId) + "/resolve", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }).then(function (res) {
      if (!res.ok) throw new Error("HTTP " + res.status);
      return res.json();
    }).then(function () {
toast(action === "drop" ? "Frame dropped" : "Frame forwarded", "", "success");
      refreshWsIntercept();
    }).catch(function (err) {
      toast("The frame is still waiting", err && err.message ? err.message : String(err), "error");
    });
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
      title: "WebSocket finding on " + (fr.url || "ws://"),
      evidence: evidence,
      source: "WebSockets",
    });
  }

  function direction(fr) {
    return { CLIENT_TO_SERVER: "To the server", SERVER_TO_CLIENT: "From the server" }[String(fr.direction || "").toUpperCase()] || String(fr.direction || "");
  }

  /* Built once: a new frame never replaces the search box or a frame that is being edited. */
  var view = null;
  function build(mount) {
    clear(mount);
    view = { cards: {} };
    var search = el("input", { id: "wsSearchInput", type: "search", class: "ds-input ds-fill", placeholder: "Search content or address", "aria-label": "Search frames", value: state.filters.search });
    search.addEventListener("input", function () {
      state.filters.search = search.value;
      renderList();
      if (state.searchDebounce) clearTimeout(state.searchDebounce);
      // The server searches every stored frame, not only the 200 on screen.
      state.searchDebounce = setTimeout(function () { state.searchDebounce = null; refresh(); }, 300);
    });
    function pick(key, label, options) {
      var node = el("select", { class: "ds-select", "aria-label": label }, options.map(function (o) { return el("option", { value: o[0], text: o[1] }); }));
      node.value = state.filters[key];
      node.addEventListener("change", function () { state.filters[key] = node.value; refresh(); });
      return node;
    }
    view.toggle = el("button", { type: "button", id: "wsInterceptToggle", class: "ds-btn", onclick: toggleWsIntercept });
    view.error = el("p", { class: "ds-banner ds-banner--error", role: "alert", hidden: true });
    view.waiting = el("section", { id: "wsInterceptPanel", class: "ds-waiting", "aria-label": "Frames that are waiting", hidden: true }, [
      view.waitingTitle = el("p", {}), view.waitingList = el("div", {}),
    ]);
    view.list = el("div", { class: "ds-scroll", tabindex: "0", role: "region", "aria-label": "WebSocket frames" });
    view.detail = el("section", { class: "ds-split__detail", "aria-label": "Frame", hidden: true });
    view.split = el("div", { class: "ds-split" }, [
      el("section", { class: "ds-split__list" }, [
        el("div", { class: "ds-toolbar ds-toolbar--bar" }, [
          search,
          pick("direction", "Direction", [["ALL", "Both directions"], ["CLIENT_TO_SERVER", "To the server"], ["SERVER_TO_CLIENT", "From the server"]]),
          pick("opcode", "Kind", [["ALL", "Every kind"], ["TEXT", "Text"], ["BINARY", "Binary"], ["PING", "Ping"], ["PONG", "Pong"], ["CLOSE", "Close"]]),
          view.toggle,
        ]), view.error, view.waiting, view.list,
      ]), view.detail,
    ]);
    view.split.style.setProperty("--split", "58%");
    mount.appendChild(view.split);
  }

  function render() {
    var mount = document.getElementById("websocketFramesMount");
    if (!mount) return;
    if (!view || !mount.contains(view.split)) { build(mount); }
    view.error.textContent = state.error; view.error.hidden = !state.error;
    renderIntercept(); renderList(); renderDetail();
  }

  function renderIntercept() {
    var on = state.wsIntercept.enabled, pending = state.wsIntercept.pending || [];
    view.toggle.textContent = on ? "Turn frame intercept off" : "Turn frame intercept on";
    view.waiting.hidden = !on && !pending.length;
    view.waitingTitle.textContent = pending.length ? pending.length + (pending.length === 1 ? " frame is" : " frames are") + " waiting. Each one is forwarded by itself after 30 seconds."
      : "Intercept is on. The next frame stops here until you decide.";
    var keep = {};
    pending.forEach(function (fr) {
      var id = String(fr.frame_id || fr.id);
      keep[id] = true;
      if (view.cards[id]) return;
      var text = el("textarea", { id: "wsInterceptEdit_" + id, class: "ds-textarea", rows: "2", spellcheck: "false", "aria-label": "Content of the frame" });
      text.value = String(fr.payload === null || fr.payload === undefined ? (fr.payload_preview || "") : fr.payload);
      view.cards[id] = el("div", { class: "ds-waiting__item" }, [
        el("p", {}, [direction(fr) + ", " + String(fr.opcode || "TEXT").toLowerCase() + " ", el("span", { class: "ds-mono ds-cell-wrap", text: fr.url || "" })]),
        text,
        el("div", { class: "ds-toolbar" }, [
          el("button", { type: "button", class: "ds-btn ds-btn--sm ds-btn--primary", text: "Forward", onclick: function () { resolveWsInterceptFrame(id, "forward", text.value); } }),
          el("button", { type: "button", class: "ds-btn ds-btn--sm ds-btn--danger", text: "Drop", onclick: function () { resolveWsInterceptFrame(id, "drop", null); } }),
        ]),
      ]);
      view.waitingList.appendChild(view.cards[id]);
    });
    Object.keys(view.cards).forEach(function (id) { if (!keep[id]) { view.cards[id].remove(); delete view.cards[id]; } });
  }

  function select(id) { state.selectedId = id; renderList(); renderDetail(); }

  function renderList() {
    var rows = filteredClientSide();
    var top = view.list.scrollTop;
    clear(view.list);
    if (!rows.length) {
      var filtered = state.filters.search || state.filters.direction !== "ALL" || state.filters.opcode !== "ALL";
      if (!state.error) view.list.appendChild(el("div", { class: "ds-state" }, state.loading && !state.frames.length ? [el("p", { class: "ds-state__title", text: "Loading frames" })] : [
        el("p", { class: "ds-state__title", text: filtered ? "No match" : "No WebSocket frames yet" }),
        el("p", { class: "ds-state__hint", text: filtered ? "No frame matches this search and these filters." : "Open a page or app that uses WebSockets through the proxy. Every message in both directions is listed here." }),
      ]));
      return;
    }
    view.list.appendChild(el("table", { class: "ds-table ds-table--stack" }, [
      el("thead", {}, [el("tr", {}, ["Time", "Direction", "Content", "Address", "Size"].map(function (h) { return el("th", { text: h }); }))]),
      el("tbody", {}, rows.map(function (fr) {
        var payload = String(fr.payload || "");
        var opcode = String(fr.opcode || "TEXT").toUpperCase();
        return el("tr", { class: "ds-row", "aria-selected": String(String(fr.id) === String(state.selectedId)), onclick: function () { select(fr.id); } }, [
          el("td", { "data-label": "Time", text: String(fr.timestamp || "").replace("T", " ").slice(11, 23) }),
          el("td", { "data-label": "Direction", text: direction(fr) + (opcode === "TEXT" ? "" : ", " + opcode.toLowerCase()) }),
          el("td", { "data-label": "Content", class: "ds-mono ds-cell-wrap" }, [el("button", { type: "button", class: "ds-cell-link", text: payload.slice(0, 140).replace(/\s+/g, " ") || "(empty)", onclick: function (ev) { ev.stopPropagation(); select(fr.id); } })]),
          el("td", { "data-label": "Address", class: "ds-mono ds-cell-wrap", text: fr.url || "" }),
          el("td", { "data-label": "Size", class: "ds-cell-tight", text: payload.length + " B" }),
        ]);
      })),
    ]));
    view.list.scrollTop = top;
  }

  function renderDetail() {
    var fr = selectedFrame();
    if (fr && view.shown === String(fr.id) && !view.detail.hidden) return; // keep scroll position and text selection
    clear(view.detail);
    view.shown = fr ? String(fr.id) : "";
    view.detail.hidden = !fr;
    view.split.classList.toggle("has-detail", !!fr);
    if (!fr) return;
    var pretty = prettyPayload(fr.payload);
    view.detail.appendChild(el("div", { class: "ds-detail" }, [
      el("div", { class: "ds-toolbar ds-toolbar--bar" }, [
        el("button", { type: "button", class: "ds-btn", text: "Add as a finding", onclick: function () { promoteFrame(fr); } }),
        el("button", { type: "button", class: "ds-btn", text: "Copy", title: "Copy the content as it was sent", onclick: function () { copyText(String(fr.payload || "")); } }),
        pretty !== String(fr.payload || "") && fr.payload ? el("button", { type: "button", class: "ds-btn ds-btn--quiet", text: "Copy formatted", onclick: function () { copyText(pretty); } }) : null,
        el("div", { class: "ds-toolbar__end" }, [el("button", { type: "button", class: "ds-btn ds-btn--sm ds-overlay-only", text: "Back to list", onclick: function () { select(null); } })]),
      ]),
      el("div", { class: "ds-detail__scroll" }, [
        el("p", { class: "ds-mono ds-cell-wrap", text: fr.url || "" }),
        el("p", { class: "ds-text-dim", text: [direction(fr), String(fr.opcode || "TEXT").toLowerCase(), String(fr.timestamp || "").replace("T", " ").slice(0, 23), "project " + (fr.project || "default")].join(", ") }),
        el("pre", { class: "ds-codeview", text: pretty }),
      ]),
    ]));
  }

  window.proxsynthWebSockets = {
    refresh: refresh, render: render,
    refreshIntercept: refreshWsIntercept,
    toggleIntercept: toggleWsIntercept,
    state: state,
    open: function () { var a = getApp(); if (a) a.currentAppTab = "websocket_frames"; setTimeout(refresh, 120); },
  };

  window.addEventListener("proxsynth-ws-message", function (ev) {
    var msg = ev.detail || {};
    if (msg.type === "WS_FRAME") {
      var mount = document.getElementById("websocketFramesMount");
      if (mount && mount.offsetParent !== null) scheduleRefresh(200);
      if (mount) refreshWsIntercept();
    }
  });
  window.addEventListener("proxsynth-project-changed", function () {
    state.frames = []; state.selectedId = null;
    if (document.getElementById("websocketFramesMount")) scheduleRefresh(150);
  });
  setTimeout(function () { if (document.getElementById("websocketFramesMount")) refresh(); }, 700);
})();
