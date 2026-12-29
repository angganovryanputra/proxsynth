/* Agent controls: the live terminal drawer (Alt+J) and the control bar on the Campaigns screen.
   Pause, resume or cancel a campaign, stop running commands, and send a note to the agent. */
(function () {
  if (window.proxsynthAgentControls) return;

  function api(path, opts) { return window.proxsynthUi.api(path, opts); }
  function getApp() { return window.proxsynthUi.getApp(); }
  function currentProject() { return window.proxsynthUi.concreteProject(); }
  function el(tag, attrs, children) { return window.proxsynthUi.el(tag, attrs, children); }
  function clear(n) { return window.proxsynthUi.clear(n); }
  function toast(title, message, type) { return window.proxsynthUi.toast(title, message, type); }
  function human(v) { return window.proxsynthUi.humanStatus(v); }

  var KEY = "proxsynth_active_campaign_id";
  var state = { open: false, campaignId: "", campaigns: [], note: "", busy: false };
  var root = null, stream = null, opener = null, bars = [];

  function campaignId() {
    if (state.campaignId) return state.campaignId;
    try { return localStorage.getItem(KEY) || (getApp() && getApp().activeCampaignId) || ""; } catch (e) { return ""; }
  }
  function setCampaignId(v) {
    state.campaignId = String(v || "").trim();
    try { localStorage.setItem(KEY, state.campaignId); } catch (e) { }
  }
  function idOf(c) { return String(c.campaign_id || c.id || ""); }
  function statusOf(c) { return { RUNNING: "Running", PENDING: "Waiting to start", QUEUED: "Waiting to start", INITIALIZING: "Starting" }[String(c.status || "").toUpperCase()] || human(c.status); }
  function isActive(c) { return !/^(COMPLETED|CANCELLED|FAILED)$/i.test(c.status || ""); }

  function loadCampaigns() {
    return api("/api/campaigns" + (window.proxsynthUi.isGlobalProject() ? "" : "?project=" + encodeURIComponent(currentProject()))).then(function (r) { return r.ok ? r.json() : null; }).then(function (d) {
      if (!d) return;
      state.campaigns = d.campaigns || [];
      if (!campaignId()) {
        var first = state.campaigns.filter(isActive)[0] || state.campaigns[0];
        if (first) setCampaignId(idOf(first));
      }
      sync();
    }).catch(function () { });
  }

  var DONE = { pause: "Campaign paused", resume: "Campaign resumed", cancel: "Campaign cancelled", kill: "Running commands stopped", steer: "Note sent to the agent" };
  function send(action) {
    var cid = encodeURIComponent(campaignId());
    var json = { "Content-Type": "application/json" };
    if (action === "kill") return api("/api/commands/kill?project=" + encodeURIComponent(currentProject()), { method: "POST" });
    if (action === "resume") return api("/api/engagements/" + cid + "/resume", { method: "POST", headers: json, body: "{}" });
    if (action === "steer") return api("/api/engagements/" + cid + "/steer", { method: "POST", headers: json, body: JSON.stringify({ note: state.note.trim(), project: currentProject(), actor: "operator" }) });
    return api("/api/engagements/" + cid + "/" + action, { method: "POST" });
  }
  function confirmFirst(action) {
    if (action === "cancel") return window.proxsynthUi.confirmDialog({ title: "Cancel this campaign?", message: "Campaign " + campaignId() + " stops and cannot be resumed. Its findings are kept.", confirmText: "Cancel campaign", cancelText: "Keep it", danger: true });
    if (action === "kill") return window.proxsynthUi.confirmDialog({ title: "Stop the running commands?", message: "Every program the agent is running for " + currentProject() + " is ended.", confirmText: "Stop commands", danger: true });
    return Promise.resolve(true);
  }
  function runAction(action) {
    if (!campaignId() && action !== "kill") { toast("Choose a campaign first", "", "error"); return Promise.resolve(); }
    if (action === "steer" && !state.note.trim()) { toast("Write a note first", "", "error"); return Promise.resolve(); }
    return confirmFirst(action).then(function (ok) {
      if (!ok || state.busy) return;
      state.busy = true; sync();
      // REST POST is the single authoritative dispatch path. The backend persists the
      // action and broadcasts the new state, so nothing is sent over the socket here.
      return send(action).then(function (res) {
        return res.json().catch(function () { return {}; }).then(function (d) {
          if (!res.ok || d.success === false || d.status === "error") throw new Error(typeof d.detail === "string" ? d.detail : d.message || d.error || "the server answered " + res.status);
          if (action === "steer") state.note = "";
          toast(DONE[action], "", "success");
        });
      }).catch(function (e) { toast("That did not work", e.message, "error"); })
        .then(function () { state.busy = false; sync(); return loadCampaigns(); });
    });
  }

  /* One set of controls, used in the drawer and on the Campaigns screen. It is built
     once and then only updated, so typing is not interrupted. */
  function controls(prefix) {
    var bar = { list: el("datalist", { id: prefix + "Campaigns" }) };
    bar.id = el("input", { id: prefix + "CampaignId", type: "text", class: "ds-input ds-mono ds-fill", list: prefix + "Campaigns", placeholder: "Campaign", "aria-label": "Campaign" });
    bar.id.addEventListener("input", function () { setCampaignId(bar.id.value); sync(bar); });
    bar.note = el("input", { id: prefix + "SteerNote", type: "text", class: "ds-input ds-fill", placeholder: "Tell the agent what to look at next", "aria-label": "Note to the agent" });
    bar.note.addEventListener("input", function () { state.note = bar.note.value; sync(bar); });
    bar.status = el("span", { class: "ds-text-dim", role: "status" });
    function button(action, label, danger) {
      return bar[action] = el("button", { type: "button", class: "ds-btn" + (danger ? " ds-btn--danger" : ""), text: label, onclick: function () { runAction(action); } });
    }
    bar.root = el("div", { class: "ds-agentbar" }, [
      el("div", { class: "ds-toolbar" }, [bar.id, bar.list, bar.status, button("pause", "Pause"), button("resume", "Resume"), button("cancel", "Cancel campaign", true), button("kill", "Stop commands", true)]),
      el("form", { class: "ds-toolbar", onsubmit: function (ev) { ev.preventDefault(); runAction("steer"); } }, [bar.note, bar.steer = el("button", { type: "submit", class: "ds-btn", text: "Send note" })]),
    ]);
    bars.push(bar);
    return bar.root;
  }
  function sync(except) {
    // The Campaigns screen has nothing to control before the first campaign.
    var mount = document.getElementById("campaignAgentControls");
    if (mount) mount.hidden = !state.campaigns.length && !campaignId();
    bars = bars.filter(function (b) { return b.root.isConnected; });
    var cid = campaignId();
    var c = state.campaigns.filter(function (x) { return idOf(x) === cid; })[0];
    var st = c ? String(c.status || "").toUpperCase() : "";
    bars.forEach(function (b) {
      if (b !== except && b.id.value !== cid) b.id.value = cid;
      if (b !== except && b.note.value !== state.note) b.note.value = state.note;
      clear(b.list);
      state.campaigns.forEach(function (x) { b.list.appendChild(el("option", { value: idOf(x), text: [statusOf(x), x.target_input || x.target].filter(Boolean).join(", ") })); });
      b.status.textContent = c ? statusOf(c) : "";
      // An ID that is not in the list may still be valid, so only a known state switches a button off.
      b.pause.disabled = b.steer.disabled = state.busy || !cid || (!!c && !isActive(c));
      b.cancel.disabled = state.busy || !cid || (!!c && !isActive(c));
      b.pause.hidden = st === "PAUSED";
      b.resume.hidden = st === "RUNNING";
      b.resume.disabled = state.busy || !cid;
      b.kill.disabled = state.busy;
    });
  }

  /* ---------- Drawer ---------- */
  function open() {
    if (state.open) return;
    state.open = true;
    opener = document.activeElement;
    var closeBtn = el("button", { type: "button", class: "ds-btn ds-btn--sm", text: "Close", title: "Alt+J", onclick: close });
    stream = el("div", { id: "agentTerminalStream", class: "ds-scroll", tabindex: "0", role: "log", "aria-label": "Commands, newest first" });
    root = el("aside", { id: "agentTerminalDrawer", class: "ds-drawer", role: "dialog", "aria-label": "Live terminal" }, [
      el("div", { class: "ds-toolbar ds-toolbar--bar" }, [el("strong", { text: "Live terminal" }), el("span", { id: "agentTerminalLink", class: "ds-text-dim" }), el("div", { class: "ds-toolbar__end" }, [closeBtn])]),
    ]);
    window.proxsynthUi.renderAllProjectBanner(root);
    document.body.appendChild(root);
    root.appendChild(controls("agentControl"));
    root.appendChild(stream);
    lastStream = null;
    renderStream(); sync(); loadCampaigns();
    closeBtn.focus();
  }
  function close() {
    if (!state.open) return;
    state.open = false;
    if (root) root.remove();
    root = stream = null;
    try { if (opener && opener.isConnected) opener.focus(); } catch (e) { }
  }

  var lastStream = null;
  function renderStream() {
    if (!stream) return;
    var app = getApp();
    document.getElementById("agentTerminalLink").textContent = app && app.termWsConnected ? "Live" : "Not connected";
    var events = (app && Array.isArray(app.terminalEvents)) ? app.terminalEvents.slice(0, 50) : [];
    var sig = events.length + "|" + JSON.stringify(events[0] || null).slice(0, 400);
    if (sig === lastStream) return;
    lastStream = sig;
    var top = stream.scrollTop;
    clear(stream);
    if (!events.length) {
      stream.appendChild(el("div", { class: "ds-state" }, [el("p", { class: "ds-state__title", text: "No commands yet" }), el("p", { class: "ds-state__hint", text: "Programs that your agent runs appear here with their output as they finish." })]));
      return;
    }
    events.forEach(function (ev) {
      var tone = { SUCCESS: "ds-text-verified", BLOCKED: "ds-text-potential" }[ev.status] || "ds-text-confirmed";
      stream.appendChild(el("article", { class: "ds-entry" }, [
        el("p", { class: "ds-mono", text: ev.command || "" }),
        el("small", {}, [el("span", { class: tone, text: human(ev.status) }), ev.exit_code === null || ev.exit_code === undefined ? "" : ", exit code " + ev.exit_code]),
        ev.stdout ? el("pre", { class: "ds-codeview", text: String(ev.stdout).slice(0, 3000) }) : null,
        ev.stderr ? el("pre", { class: "ds-codeview ds-text-confirmed", text: String(ev.stderr).slice(0, 2000) }) : null,
      ]));
    });
    stream.scrollTop = top;
  }

  /* ---------- Campaigns screen ---------- */
  function renderCampaignBar() {
    var mount = document.getElementById("campaignAgentControls");
    if (!mount || mount.firstChild) return;
    mount.appendChild(controls("autoCampaign"));
    sync(); loadCampaigns();
  }

  function bindKeys() {
    window.addEventListener("keydown", function (e) {
      if (e.altKey && String(e.key).toLowerCase() === "j") {
        e.preventDefault();
        if (state.open) close(); else open();
      } else if (e.key === "Escape" && state.open && root.contains(e.target)) close();
    });
  }

  window.addEventListener("proxsynth-tab-changed", function () { setTimeout(renderCampaignBar, 0); });
  window.addEventListener("proxsynth-ws-message", function (ev) {
    var type = (ev.detail || {}).type;
    if (type === "ENGAGEMENT_CONTROL" || type === "ENGAGEMENT_STEERING_NOTE") loadCampaigns();
    if (state.open) setTimeout(renderStream, 0);
  });
  window.addEventListener("proxsynth-project-changed", function () {
    setCampaignId(""); // it belongs to the project that was open before
    if (state.open) { close(); open(); }
    loadCampaigns();
  });
  document.addEventListener("DOMContentLoaded", function () {
    setTimeout(function () {
      bindKeys();
      loadCampaigns();
      renderCampaignBar();
      window.proxsynthUi.startVisibleInterval(function () {
        renderCampaignBar();
        renderStream();
        if (bars.some(function (b) { return b.root.isConnected; })) loadCampaigns();
      }, 3000);
    }, 800);
  });

  window.proxsynthAgentControls = {
    open: open, close: close, toggle: function () { if (state.open) close(); else open(); },
    run: runAction, state: state,
  };
})();
