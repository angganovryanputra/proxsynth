/* Proxsynth Real Agent/Terminal Controls — Live Agent Terminal Drawer (Alt+J)
   and Auto Campaign control bar. Pause / Resume / Cancel engagement, Kill running
   CLI subprocess, and append operator steering notes to the AgentArtifact blackboard. */
(function () {
  if (window.proxsynthAgentControls) return;

  var state = {
    open: false,
    campaignId: "",
    note: "",
    busy: false,
    lastResult: null,
  };
  var root = null;

  function api(path, opts) {
    if (window.proxsynthApi && window.proxsynthApi.apiFetch) return window.proxsynthApi.apiFetch(path, opts);
    return fetch(path, opts);
  }
  function getApp() {
    try { if (window.Alpine && Alpine.$data) return Alpine.$data(document.querySelector("[x-data]")); } catch (e) { }
    return null;
  }
  function currentProject() {
    var app = getApp();
    var p = app ? app.selectedProject : "default";
    return (!p || p === "ALL") ? "default" : p;
  }
  function el(tag, attrs, children) {
    var node = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) {
      if (k === "class") node.className = attrs[k];
      else if (k === "text") node.textContent = attrs[k];
      else if (k === "style" && typeof attrs[k] === "object") Object.assign(node.style, attrs[k]);
      else if (k.indexOf("on") === 0 && typeof attrs[k] === "function") node.addEventListener(k.slice(2), attrs[k]);
      else if (k === "disabled") node.disabled = !!attrs[k];
      else if (k === "value") node.value = attrs[k];
      else if (attrs[k] !== null && attrs[k] !== undefined) node.setAttribute(k, attrs[k]);
    });
    (children || []).forEach(function (c) {
      if (c === null || c === undefined) return;
      if (typeof c === "string" || typeof c === "number") node.appendChild(document.createTextNode(String(c)));
      else node.appendChild(c);
    });
    return node;
  }
  function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); }
  function toast(title, message, type) {
    var app = getApp();
    if (app && typeof app.showToast === "function") app.showToast({ title: title, message: message, type: type || "info" });
  }

  function campaignId() {
    if (state.campaignId) return state.campaignId;
    try { return localStorage.getItem("proxsynth_active_campaign_id") || (getApp() && getApp().activeCampaignId) || ""; } catch (e) { return ""; }
  }
  function setCampaignId(v) {
    state.campaignId = String(v || "").trim();
    try { localStorage.setItem("proxsynth_active_campaign_id", state.campaignId); } catch (e) { }
  }

  function discoverCampaign() {
    if (campaignId()) return;
    api("/api/campaigns").then(function (r) { return r.ok ? r.json() : null; }).then(function (d) {
      if (!d) return;
      var list = d.campaigns || [];
      var active = null;
      for (var i = 0; i < list.length; i++) {
        var c = list[i];
        var st = String(c.status || "").toUpperCase();
        if (st === "RUNNING" || st === "PAUSED") { active = c; break; }
      }
      if (!active && list.length) active = list[0];
      if (active) {
        var cid = active.campaign_id || active.id || "";
        if (cid) { setCampaignId(cid); renderAll(); }
      }
    }).catch(function () { });
  }

  function runAction(action) {
    var cid = campaignId();
    if (!cid && action !== "kill") { toast("Campaign ID required", "Enter or discover a campaign ID first.", "warning"); return; }
    state.busy = true; state.lastResult = null;
    renderAll();
    var p = Promise.resolve();
    if (action === "pause") p = api("/api/engagements/" + encodeURIComponent(cid) + "/pause", { method: "POST" });
    else if (action === "resume") p = api("/api/engagements/" + encodeURIComponent(cid) + "/resume", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
    else if (action === "cancel") p = api("/api/engagements/" + encodeURIComponent(cid) + "/cancel", { method: "POST" });
    else if (action === "kill") p = api("/api/commands/kill?project=" + encodeURIComponent(currentProject()), { method: "POST" });
    else if (action === "steer") {
      if (!state.note.trim()) { state.busy = false; toast("Steering note required", "Type an operator steering note first.", "warning"); renderAll(); return; }
      p = api("/api/engagements/" + encodeURIComponent(cid) + "/steer", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ note: state.note.trim(), project: currentProject(), actor: "operator" }),
      });
    }
    // Also notify the /ws/terminal channel when available (server supports ENGAGEMENT_CONTROL).
    try {
      var app = getApp();
      if (app && app.termSocket && app.termSocket.readyState === 1 && action !== "kill") {
        app.termSocket.send(JSON.stringify({ type: "ENGAGEMENT_CONTROL", action: action, campaign_id: cid, note: state.note, project: currentProject(), actor: "operator" }));
      }
    } catch (e) { }
    p.then(function (res) { return res.json().then(function (d) { return { ok: res.ok, data: d }; }); })
      .then(function (r) {
        state.busy = false;
        state.lastResult = { action: action, ok: r.ok, data: r.data };
        if (action === "steer" && r.ok) state.note = "";
        toast("Engagement " + action, r.ok ? ("Campaign " + (cid || "(all)") + " → " + ((r.data && r.data.status) || "success")) : "Action failed (HTTP error)", r.ok ? "success" : "error");
        if (action === "cancel") discoverCampaign();
        renderAll();
      }).catch(function (e) {
        state.busy = false;
        state.lastResult = { action: action, ok: false, data: { error: e.message } };
        toast("Engagement " + action, "Failed: " + e.message, "error");
        renderAll();
      });
  }

  function open() {
    state.open = true;
    discoverCampaign();
    render();
    renderCampaignBar();
  }
  function close() { state.open = false; render(); }

  function render() {
    if (!state.open) {
      if (root && root.parentNode) { root.parentNode.removeChild(root); root = null; }
      return;
    }
    if (!root) {
      root = el("div", {
        id: "agentTerminalDrawerOverlay", role: "dialog", "aria-label": "Live Agent Terminal Drawer",
        style: { position: "fixed", inset: "0", zIndex: "10020", pointerEvents: "none", fontFamily: "var(--ds-mono)" },
      });
      document.body.appendChild(root);
    }
    clear(root);
    var drawer = el("div", {
      id: "agentTerminalDrawer",
      style: {
        position: "absolute", top: "0", right: "0", bottom: "0", width: "min(520px, 96vw)",
        background: "var(--ds-raised)", borderLeft: "1px solid var(--ds-line-strong)",
        boxShadow: "var(--ds-shadow-pop)", display: "flex", flexDirection: "column",
        pointerEvents: "auto", color: "var(--ds-ink)", fontSize: "11px",
      },
    });
    var head = el("div", { style: { display: "flex", alignItems: "center", justifyContent: "space-between", padding: "10px 12px", borderBottom: "1px solid var(--ds-line)", background: "var(--ds-void)" } });
    var app = getApp();
    var conn = app && app.termWsConnected;
    head.appendChild(el("div", { style: { fontWeight: "700", fontSize: "12px", display: "flex", alignItems: "center", gap: "6px" } }, [
      "Live Agent Terminal",
      el("span", { style: { fontSize: "10px", padding: "1px 6px", borderRadius: "999px", border: "1px solid var(--ds-line)", color: conn ? "var(--ds-verified)" : "var(--ds-ink-mute)" }, text: conn ? "WS LIVE" : "WS OFFLINE" }),
    ]));
    head.appendChild(el("button", { class: "ds-btn", text: "✕", title: "Close (Alt+J / Esc)", onclick: close }));
    drawer.appendChild(head);

    // Engagement controls
    var controls = el("div", { style: { padding: "10px 12px", borderBottom: "1px solid var(--ds-line)", display: "flex", flexDirection: "column", gap: "7px" } });
    var cidRow = el("div", { style: { display: "flex", gap: "6px" } });
    cidRow.appendChild(el("input", {
      id: "agentControlCampaignId", type: "text", placeholder: "Campaign ID…", value: campaignId(),
      style: { flex: "1", background: "var(--ds-sunken)", color: "var(--ds-ink)", border: "1px solid var(--ds-line)", borderRadius: "6px", padding: "5px 7px", fontFamily: "var(--ds-mono)", fontSize: "11px" },
      oninput: function (ev) { setCampaignId(ev.target.value); },
    }));
    cidRow.appendChild(el("button", { class: "ds-btn", text: "Discover", title: "Find latest running/paused campaign", onclick: function () { setCampaignId(""); discoverCampaign(); setTimeout(function () { render(); }, 350); } }));
    controls.appendChild(cidRow);

    var btnRow = el("div", { style: { display: "flex", flexWrap: "wrap", gap: "6px" } });
    btnRow.appendChild(el("button", { class: "ds-btn", text: "⏸ Pause", disabled: state.busy, onclick: function () { runAction("pause"); } }));
    btnRow.appendChild(el("button", { class: "ds-btn", text: "▶ Resume", disabled: state.busy, onclick: function () { runAction("resume"); } }));
    btnRow.appendChild(el("button", { class: "ds-btn ds-btn--danger", text: "⏹ Cancel Engagement", disabled: state.busy, onclick: function () { runAction("cancel"); } }));
    btnRow.appendChild(el("button", { class: "ds-btn ds-btn--danger", text: "✖ Kill Command", disabled: state.busy, title: "Kill running CLI subprocesses for this project", onclick: function () { runAction("kill"); } }));
    controls.appendChild(btnRow);

    var steerRow = el("div", { style: { display: "flex", gap: "6px" } });
    steerRow.appendChild(el("input", {
      id: "agentControlSteerNote", type: "text", placeholder: "Operator steering note for the agent blackboard…", value: state.note,
      style: { flex: "1", background: "var(--ds-sunken)", color: "var(--ds-ink)", border: "1px solid var(--ds-line)", borderRadius: "6px", padding: "5px 7px", fontFamily: "var(--ds-mono)", fontSize: "11px" },
      oninput: function (ev) { state.note = ev.target.value; },
      onkeydown: function (ev) { if (ev.key === "Enter") runAction("steer"); },
    }));
    steerRow.appendChild(el("button", { class: "ds-btn ds-btn--primary", text: "Send Note", disabled: state.busy, onclick: function () { runAction("steer"); } }));
    controls.appendChild(steerRow);

    if (state.lastResult) {
      controls.appendChild(el("pre", { style: { margin: "0", padding: "6px", borderRadius: "6px", background: "var(--ds-sunken)", color: state.lastResult.ok ? "var(--ds-verified)" : "var(--ds-confirmed)", fontSize: "10px", whiteSpace: "pre-wrap", wordBreak: "break-word", maxHeight: "90px", overflow: "auto" }, text: JSON.stringify(state.lastResult, null, 2) }));
    }
    drawer.appendChild(controls);

    // Terminal event stream
    var streamHead = el("div", { style: { padding: "6px 12px", fontSize: "10px", textTransform: "uppercase", letterSpacing: "0.08em", color: "var(--ds-ink-mute)", borderBottom: "1px solid var(--ds-line)" }, text: "Live CLI / Terminal Stream" });
    drawer.appendChild(streamHead);
    var stream = el("div", { id: "agentTerminalStream", style: { flex: "1", overflowY: "auto", padding: "8px 12px", background: "var(--ds-sunken)", fontSize: "10px", display: "flex", flexDirection: "column", gap: "6px" } });
    var events = (app && Array.isArray(app.terminalEvents)) ? app.terminalEvents : [];
    if (!events.length) {
      stream.appendChild(el("div", { style: { color: "var(--ds-ink-mute)" }, text: "No terminal commands yet. Agent CLI executions appear here in real time." }));
    } else {
      events.slice(0, 50).forEach(function (ev) {
        var box = el("div", { style: { border: "1px solid var(--ds-line)", borderRadius: "6px", padding: "6px", background: "var(--ds-raised)" } });
        var top = el("div", { style: { display: "flex", justifyContent: "space-between", gap: "6px", color: "var(--ds-ink-dim)", marginBottom: "3px" } });
        top.appendChild(el("span", { style: { color: "var(--ds-ink)", wordBreak: "break-word" }, text: "$ " + (ev.command || "(command)") }));
        top.appendChild(el("span", { style: { color: ev.status === "SUCCESS" ? "var(--ds-verified)" : (ev.status === "BLOCKED" ? "var(--ds-potential)" : "var(--ds-confirmed)") }, text: String(ev.status || "") + " · exit " + String(ev.exit_code) }));
        box.appendChild(top);
        if (ev.stdout) box.appendChild(el("pre", { style: { margin: "0", whiteSpace: "pre-wrap", wordBreak: "break-word", color: "var(--ds-ink-dim)", maxHeight: "120px", overflow: "auto" }, text: String(ev.stdout).slice(0, 3000) }));
        if (ev.stderr) box.appendChild(el("pre", { style: { margin: "0", whiteSpace: "pre-wrap", wordBreak: "break-word", color: "var(--ds-confirmed)", maxHeight: "100px", overflow: "auto" }, text: String(ev.stderr).slice(0, 2000) }));
        stream.appendChild(box);
      });
    }
    drawer.appendChild(stream);
    root.appendChild(drawer);
  }

  // ---------------- Auto Campaign embedded controls ----------------
  function renderCampaignBar() {
    var view = document.querySelector("#main-content .bg-\\[\\#0B0F17\\].font-mono");
    // Locate the campaign workbench header by its title text instead of fragile class selectors.
    var headers = document.querySelectorAll("#main-content h1");
    var campaignTitle = null;
    headers.forEach(function (h) { if ((h.textContent || "").indexOf("Autonomous Security Campaign Workbench") !== -1) campaignTitle = h; });
    if (!campaignTitle) {
      var old = document.getElementById("autoCampaignControls");
      if (old) old.remove();
      return;
    }
    var toolbar = campaignTitle.closest("div.mb-4") || campaignTitle.closest("div");
    if (!toolbar) return;
    if (document.getElementById("autoCampaignControls")) return;
    var a = getApp();
    var cid = (a && (a.activeCampaignId || (a.campaignResults && a.campaignResults.campaign_id))) || campaignId() || "";
    var bar = el("div", {
      id: "autoCampaignControls",
      style: { display: "flex", flexWrap: "wrap", alignItems: "center", gap: "6px", marginTop: "8px", padding: "7px 9px", borderRadius: "8px", border: "1px solid var(--ds-line)", background: "var(--ds-raised)", fontFamily: "var(--ds-mono)", fontSize: "11px" },
    });
    bar.appendChild(el("span", { style: { fontSize: "10px", fontWeight: "700", color: "var(--ds-signal)" }, text: "AGENT CONTROLS" }));
    bar.appendChild(el("input", {
      id: "autoCampaignId", type: "text", placeholder: "Campaign ID…", value: cid,
      style: { width: "190px", background: "var(--ds-sunken)", color: "var(--ds-ink)", border: "1px solid var(--ds-line)", borderRadius: "6px", padding: "4px 7px", fontFamily: "var(--ds-mono)", fontSize: "10px" },
      oninput: function (ev) { setCampaignId(ev.target.value); },
    }));
    function mkBtn(label, action, cls) {
      return el("button", { class: "ds-btn " + (cls || ""), style: { fontSize: "10px", padding: "3px 8px" }, text: label, onclick: function () { runAction(action); } });
    }
    bar.appendChild(mkBtn("Pause", "pause"));
    bar.appendChild(mkBtn("Resume", "resume"));
    bar.appendChild(mkBtn("Cancel", "cancel", "ds-btn--danger"));
    bar.appendChild(mkBtn("Kill Command", "kill", "ds-btn--danger"));
    bar.appendChild(el("input", {
      id: "autoCampaignSteerNote", type: "text", placeholder: "Steering note…",
      style: { flex: "1", minWidth: "140px", background: "var(--ds-sunken)", color: "var(--ds-ink)", border: "1px solid var(--ds-line)", borderRadius: "6px", padding: "4px 7px", fontFamily: "var(--ds-mono)", fontSize: "10px" },
      oninput: function (ev) { state.note = ev.target.value; },
    }));
    bar.appendChild(el("button", {
      class: "ds-btn ds-btn--primary", style: { fontSize: "10px", padding: "3px 8px" }, text: "Send Note",
      onclick: function () {
        var input = document.getElementById("autoCampaignSteerNote");
        if (input) state.note = input.value;
        runAction("steer");
      },
    }));
    var target = toolbar.querySelector("div.flex.items-center.space-x-2") || toolbar;
    toolbar.appendChild(bar);
  }

  function renderAll() { render(); renderCampaignBar(); }

  function bindKeys() {
    window.addEventListener("keydown", function (e) {
      if (e.altKey && e.key.toLowerCase() === "j") {
        e.preventDefault();
        if (state.open) close(); else open();
        return;
      }
      if (e.key === "Escape" && state.open) {
        // Only close if focus is within the drawer/overlay (avoid hijacking other Escape handlers).
        var t = e.target || {};
        if (root && root.contains && root.contains(t)) { close(); }
      }
    });
  }

  function injectButton() {
    if (document.getElementById("agentTerminalFab")) return;
    var btn = el("button", {
      id: "agentTerminalFab", type: "button", title: "Live Agent Terminal Drawer (Alt+J)",
      style: {
        position: "fixed", left: "76px", bottom: "12px", zIndex: "10000",
        padding: "7px 11px", borderRadius: "999px", border: "1px solid var(--ds-line)",
        background: "var(--ds-raised)", color: "var(--ds-ink-dim)", fontFamily: "var(--ds-mono)",
        fontSize: "11px", fontWeight: "700", cursor: "pointer", boxShadow: "var(--ds-shadow-pop)",
      },
      text: "Agent ⌘ Alt+J",
      onclick: function () { open(); },
    });
    document.body.appendChild(btn);
  }

  function init() {
    bindKeys();
    injectButton();
    discoverCampaign();
    renderCampaignBar();
    try {
      var obs = new MutationObserver(function () { renderCampaignBar(); });
      obs.observe(document.body, { childList: true, subtree: true });
    } catch (e) { }
    setInterval(function () {
      renderCampaignBar();
      if (state.open) render();
    }, 1500);
  }

  window.addEventListener("proxsynth-ws-message", function (ev) {
    var msg = ev.detail || {};
    if (msg.type === "ENGAGEMENT_CONTROL" || msg.type === "ENGAGEMENT_STEERING_NOTE") {
      if (state.open) render();
    }
  });
  document.addEventListener("DOMContentLoaded", function () { setTimeout(init, 800); });

  window.proxsynthAgentControls = {
    open: open, close: close, toggle: function () { if (state.open) close(); else open(); },
    run: runAction, state: state,
  };
})();
