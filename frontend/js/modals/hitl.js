/* Proxsynth approvals: the button in the top bar and the panel it opens, with the
   actions that wait for the operator and the earlier decisions (HITL queue).
   The panel is only redrawn when the list changes, so a reason that is being typed
   stays. Polling stops while the page is hidden. */
(function () {
  if (window.proxsynthHitl) return;

  // Shared UI core (core/ui.js) — consume proxsynthUi instead of duplicating boilerplate.
  function api(path, opts) { return window.proxsynthUi.api(path, opts); }
  function currentProject() { return window.proxsynthUi.currentProject(); }
  function el(tag, attrs, children) { return window.proxsynthUi.el(tag, attrs, children); }
  function clear(n) { return window.proxsynthUi.clear(n); }
  function toast(title, message, type) { return window.proxsynthUi.toast(title, message, type); }
  function humanStatus(raw) { return window.proxsynthUi.humanStatus(raw); }
  function statusPill(raw) { return window.proxsynthUi.statusPill(raw); }

  var approvals = [];
  var recent = [];
  var open = false;
  var historyMode = false;
  var seen = {};
  var drafts = {};     // request_id -> reason typed so far
  var deciding = {};   // request_id -> true while the answer is being sent
  var drawnAs = "";
  var wrap = null;
  var pollTask = null;

  var ACTIONS = {
    tool_install: "Install a tool", ot_write: "Write to an industrial device", modbus_write: "Write to an industrial device",
    ad_acl_write: "Change Active Directory permissions", cli_high_risk: "Run a high-risk command", workflow_audit: "Run a workflow test"
  };
  // Approved once means run once for these. CONSUMED marks an approval that was used.
  var ONE_TIME = ["tool_install", "ot_write", "modbus_write", "ad_acl_write"];
  function kind(a) { return String(a.action_type || "").toLowerCase(); }
  function actionName(a) { return ACTIONS[kind(a)] || humanStatus(a.action_type || "action"); }
  function packageOf(a) { var d = a.details || {}; return String(d.package_name || d.package || a.target || "unknown"); }
  function sourceOf(a) { return String((a.details || {}).source || "apt").toLowerCase(); }

  function ensureWrap() {
    if (wrap) return wrap;
    wrap = el("div", { id: "hitlApprovalMount" });
    document.body.appendChild(wrap);
    return wrap;
  }

  function ensureHeaderMount() {
    var host = document.getElementById("headerRightControls") || document.querySelector("header");
    if (!host) return null;
    var mount = document.getElementById("hitlHeaderMount");
    if (!mount) mount = el("span", { id: "hitlHeaderMount" });
    if (mount.parentNode !== host) host.insertBefore(mount, host.firstChild);
    return mount;
  }

  function fetchPending() {
    return api("/api/hitl/approvals?status=PENDING&limit=50").then(function (res) {
      return res.ok ? res.json() : null;
    }).then(function (data) {
      if (!data) return;
      approvals = data.approvals || [];
      approvals.forEach(function (a) {
        if (seen[a.request_id]) return;
        seen[a.request_id] = true;
        if (open) return;   // It is already on the screen.
        toast("The agent needs your approval", actionName(a) + ": " + (kind(a) === "tool_install" ? packageOf(a) : a.target || ""), "warning");
      });
      render();
    }).catch(function () { });
  }

  function fetchRecent() {
    return api("/api/hitl/approvals?limit=30").then(function (res) {
      return res.ok ? res.json() : null;
    }).then(function (data) {
      if (!data) return;
      recent = data.approvals || [];
      render();
    }).catch(function () { });
  }

  function poll() {
    if (document.hidden) return;
    fetchPending();
    if (open) fetchRecent();
  }

  function decide(requestId, decision) {
    deciding[requestId] = true;
    render();
    api("/api/hitl/approvals/" + encodeURIComponent(requestId) + "/decide", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ decision: decision, reason: drafts[requestId] || "", actor: "operator" }),
    }).then(function (res) {
      if (res.ok) return res.json();
      return res.json().catch(function () { return {}; }).then(function (body) {
        throw new Error(body.detail || (body.error && body.error.message) || "The server answered " + res.status + ".");
      });
    }).then(function () {
      delete drafts[requestId];
      approvals = approvals.filter(function (a) { return a.request_id !== requestId; });
      toast(decision === "APPROVED" ? "Approved" : "Denied", decision === "APPROVED" ? "The agent can continue." : "The agent was told not to do this.", "success");
    }).catch(function (e) {
      toast("Your decision was not saved", e && e.message ? e.message : String(e), "error");
    }).then(function () {
      delete deciding[requestId];
      render();
      poll();
    });
  }

  function parseExpiryMs(value) {
    if (!value) return null;
    var str = String(value).trim();
    if (!/[zZ]|[+-]\d\d:?\d\d$/.test(str)) str += "Z";
    var ms = Date.parse(str);
    return isNaN(ms) ? null : ms;
  }

  function ttlLabel(a) {
    var ms = parseExpiryMs(a && a.expires_at);
    if (ms === null) return "";
    var diff = Math.floor((ms - Date.now()) / 1000);
    if (diff <= 0) return "Expired";
    var h = Math.floor(diff / 3600);
    var m = Math.floor((diff % 3600) / 60);
    return "Expires in " + (h ? h + " h " + m + " min" : m ? m + " min" : diff + " s");
  }

  function facts(rows) {
    return el("table", { class: "ds-kv ds-kv--named" }, [el("tbody", {}, rows.filter(function (r) { return r[1]; }).map(function (r) {
      return el("tr", {}, [el("td", { class: "k", text: r[0] }), el("td", { class: "v", text: String(r[1]) })]);
    }))]);
  }

  function card(a, interactive) {
    var details = a.details || {};
    var install = kind(a) === "tool_install";
    var rows = install ? [
      ["Package", packageOf(a)],
      ["Source", sourceOf(a) === "pipx" ? "pipx, in its own environment" : sourceOf(a)],
      ["Container", details.container || "proxsynth-kali-worker"],
      ["Reason", details.reason || details.agent_reason || details.message || a.reason],
    ] : [["Target", a.target]];
    rows.push(["Asked by", a.requested_by || "agent"]);
    if (String(currentProject()).toUpperCase() === "ALL") rows.push(["Project", a.project || "default"]);
    if (a.campaign_id) rows.push(["Campaign", a.campaign_id]);

    var node = el("article", { class: "ds-entry" }, [
      el("div", { class: "ds-toolbar" }, [
        el("strong", { text: actionName(a) }),
        interactive ? window.proxsynthUi.badge(humanStatus(a.risk_level || "HIGH") + " risk", String(a.risk_level || "HIGH").toLowerCase()) : statusPill(a.status || "UNKNOWN"),
      ]),
      facts(rows),
    ]);
    if (!install && Object.keys(details).length) node.appendChild(el("pre", { class: "ds-codeview", text: JSON.stringify(details, null, 2) }));

    if (!interactive) {
      var when = function (v) { return String(v).replace("T", " ").slice(0, 16); };
      node.appendChild(el("small", { text: [
        a.created_at && "Asked " + when(a.created_at), a.decided_at && "decided " + when(a.decided_at) + (a.decided_by ? " by " + a.decided_by : ""),
        a.consumed_at && "used " + when(a.consumed_at)].filter(Boolean).join(", ") }));
      if (a.reason && !install) node.appendChild(el("p", { text: a.reason }));
      return node;
    }

    var print = String(a.action_fingerprint || "").slice(0, 12);
    node.appendChild(el("small", { title: String(a.action_fingerprint || "") }, [
      el("span", { dataset: { expires: a.request_id }, text: ttlLabel(a) }),
      (ttlLabel(a) ? ". " : "") + "Your approval counts for exactly this action" + (ONE_TIME.indexOf(kind(a)) === -1 ? "" : ", one time") + (print ? " (" + print + ")." : "."),
    ]));
    var reason = el("input", {
      id: "hitlReason_" + a.request_id, class: "ds-input", type: "text", value: drafts[a.request_id] || "",
      oninput: function () { drafts[a.request_id] = reason.value; },
    });
    node.appendChild(window.proxsynthUi.field("Reason (optional)", reason));
    var busy = Boolean(deciding[a.request_id]);
    node.appendChild(el("div", { class: "ds-toolbar" }, [
      el("button", { type: "button", class: "ds-btn ds-btn--primary", text: "Approve", disabled: busy, onclick: function () { decide(a.request_id, "APPROVED"); } }),
      el("button", { type: "button", class: "ds-btn ds-btn--danger", text: "Deny", disabled: busy, onclick: function () { decide(a.request_id, "DENIED"); } }),
    ]));
    return node;
  }

  function inProject(a) {
    var proj = currentProject();
    return proj === "ALL" || !a.project || a.project === proj;
  }

  function renderButton(count) {
    var mount = ensureHeaderMount();
    if (!mount) return;
    var btn = document.getElementById("hitlApprovalFab");
    if (!btn) {
      btn = el("button", { id: "hitlApprovalFab", type: "button", title: "Actions waiting for your approval", onclick: function () { toggle(!open); } },
        ["Approvals", el("span", { id: "hitlPendingCount" })]);
      mount.appendChild(btn);
    }
    btn.className = "ds-icon-btn" + (count ? " ds-pill--potential" : "");
    btn.setAttribute("aria-label", "Approvals, " + count + " waiting");
    btn.setAttribute("aria-expanded", open ? "true" : "false");
    var badge = document.getElementById("hitlPendingCount");
    badge.className = "hitl-count-badge" + (count ? "" : " is-zero");
    badge.textContent = String(count);
  }

  function tab(label, count, history) {
    return el("button", {
      type: "button", role: "tab", class: "ds-tab", "aria-selected": historyMode === history ? "true" : "false",
      onclick: function () { historyMode = history; if (history) fetchRecent(); render(); },
    }, [el("span", { text: label }), el("span", { text: String(count) })]);
  }

  function render() {
    var waiting = approvals.filter(inProject);
    var history = recent.filter(function (a) { return inProject(a) && String(a.status || "").toUpperCase() !== "PENDING"; });
    renderButton(waiting.length);
    var root = ensureWrap();
    if (!open) { clear(root); drawnAs = ""; return; }

    // Same list as before: only the remaining time changes.
    var now = JSON.stringify([historyMode, currentProject(), waiting, history, deciding]);
    if (now === drawnAs) {
      waiting.forEach(function (a) {
        Array.prototype.forEach.call(root.querySelectorAll("[data-expires]"), function (n) { if (n.dataset.expires === String(a.request_id)) n.textContent = ttlLabel(a); });
      });
      return;
    }
    drawnAs = now;
    var focused = root.contains(document.activeElement) ? document.activeElement : null;
    var keep = focused && focused.id ? { id: focused.id, at: focused.selectionStart } : null;
    clear(root);

    var list = historyMode ? history : waiting;
    var ui = window.proxsynthUi;
    var body = el("div", { class: "ds-approvals__list" }, list.length ? list.map(function (a) { return card(a, !historyMode); }) : [
      historyMode
        ? ui.emptyState({ title: "No decisions yet", hint: "What you approve or deny is listed here." })
        : ui.emptyState({ title: "Nothing is waiting", hint: "The agent stops and asks here before it writes to industrial devices, changes Active Directory, installs a tool or runs a high-risk command." }),
    ]);
    root.appendChild(el("div", { id: "hitlApprovalDrawer", class: "ds-approvals", role: "dialog", "aria-label": "Approvals", onkeydown: function (ev) { if (ev.key === "Escape") { ev.stopPropagation(); toggle(false); } } }, [
      el("div", { class: "ds-approvals__head" }, [
        el("h2", { class: "ds-modal__title", text: "Approvals" }),
        el("button", { type: "button", class: "ds-btn ds-btn--sm ds-btn--quiet ds-icon-only", "aria-label": "Close approvals", onclick: function () { toggle(false); } }, [el("i", { "data-lucide": "x" })]),
      ]),
      el("div", { class: "ds-tabs", role: "tablist" }, [tab("Waiting", waiting.length, false), tab("History", history.length, true)]),
      body,
    ]));
    ui.refreshIcons(root);
    var again = keep && document.getElementById(keep.id);
    if (again) {
      again.focus();
      try { again.setSelectionRange(keep.at, keep.at); } catch (e) { }
    }
  }

  function toggle(show) {
    open = Boolean(show);
    render();
    if (open) return poll();
    var btn = document.getElementById("hitlApprovalFab");
    if (btn) btn.focus();
  }

  function init() {
    ensureWrap();
    render();
    poll();
    if (!pollTask) pollTask = window.proxsynthUi.startVisibleInterval(poll, 5000);
  }

  window.addEventListener("proxsynth-ws-message", function (ev) {
    var msg = ev.detail || {};
    if (msg.type === "HITL_APPROVAL_REQUIRED") { open = true; historyMode = false; poll(); }
    else if (msg.type === "HITL_APPROVAL_DECIDED") poll();
  });
  window.addEventListener("proxsynth-auth-changed", function () { poll(); });
  window.addEventListener("proxsynth-project-changed", function () { if (open) poll(); render(); });
  document.addEventListener("DOMContentLoaded", function () { setTimeout(init, 500); });
  // The top bar can appear after this file has loaded.
  var tries = 0;
  (function waitForHeader() {
    tries += 1;
    if (ensureHeaderMount()) return render();
    if (tries <= 40) setTimeout(waitForHeader, 150);
  })();

  window.proxsynthHitl = {
    refresh: poll,
    open: function () { toggle(true); },
    close: function () { toggle(false); },
    setHistory: function (flag) { historyMode = !!flag; if (historyMode) fetchRecent(); render(); },
    pendingCount: function () { return approvals.length; },
  };
})();
