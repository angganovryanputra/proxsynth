/* Audit log: what was changed, by whom, with a check that no entry was altered afterwards. */
(function () {
  if (window.proxsynthAudit) return;

  function api(path, opts) { return window.proxsynthUi.api(path, opts); }
  function currentProject() { return window.proxsynthUi.concreteProject(); }
  function el(tag, attrs, children) { return window.proxsynthUi.el(tag, attrs, children); }
  function clear(n) { return window.proxsynthUi.clear(n); }
  function human(v) { return window.proxsynthUi.humanStatus(v); }
  var state = { entries: [], integrity: null, loading: false, error: "" };
  var seq = 0;

  function refresh() {
    if (!document.getElementById("auditLogMount")) return;
    var mine = ++seq;
    state.loading = true; state.error = "";
    render();
    api("/api/audit/log?project=" + encodeURIComponent(currentProject()) + "&limit=500").then(function (res) {
      if (!res.ok) throw new Error("the server answered " + res.status);
      return res.json();
    }).then(function (data) {
      if (mine !== seq) return;
      state.entries = data.entries || [];
      state.integrity = data.integrity || null;
    }).catch(function (err) {
      if (mine === seq) state.error = "The audit log did not load: " + (err && err.message ? err.message : err);
    }).then(function () { if (mine === seq) { state.loading = false; render(); } });
  }

  function verify() {
    var mine = seq;
    api("/api/audit/log/verify?project=" + encodeURIComponent(currentProject()), { method: "POST" }).then(function (r) {
      if (!r.ok) throw new Error("the server answered " + r.status);
      return r.json();
    }).then(function (d) {
      if (mine !== seq) return;
      state.integrity = d.integrity || null;
      render();
      if (state.integrity && state.integrity.valid) window.proxsynthUi.toast("The log is intact", state.integrity.entries + " entries checked.", "success");
    }).catch(function (e) { window.proxsynthUi.toast("The check did not run", e.message, "error"); });
  }

  function row(e) {
    var details = e.details && Object.keys(e.details).length ? JSON.stringify(e.details) : "";
    return el("tr", {}, [
      el("td", { "data-label": "Time", text: String(e.created_at || "").replace("T", " ").slice(0, 19) }),
      el("td", { "data-label": "Who", text: [e.actor_type, e.actor_id].filter(Boolean).join(" ") }),
      el("td", { "data-label": "What" }, [el("strong", { text: human(e.action) })]),
      el("td", { "data-label": "Object", class: "ds-cell-wrap", text: [e.resource_type, e.resource_id].filter(Boolean).join(" ") }),
      el("td", { "data-label": "Details", class: "ds-mono ds-cell-wrap", text: details }),
      el("td", { "data-label": "Hash", class: "ds-mono ds-text-mute", title: "Entry " + (e.entry_hash || "") + "\nPrevious " + (e.prev_hash || ""), text: String(e.entry_hash || "").slice(0, 12) }),
    ]);
  }

  function render() {
    var mount = document.getElementById("auditLogMount");
    if (!mount) return;
    var old = mount.querySelector(".ds-scroll");
    var top = old ? old.scrollTop : 0;
    clear(mount);
    var integrity = state.integrity;
    var head = el("div", { class: "ds-toolbar ds-toolbar--bar" }, [
      el("button", { type: "button", class: "ds-btn", text: "Check the log", onclick: verify }),
      el("button", { type: "button", class: "ds-btn", text: "Refresh", onclick: refresh }),
      integrity ? el("span", { class: integrity.valid ? "ds-text-verified" : "ds-text-confirmed", text: integrity.valid ? integrity.entries + " entries, none altered" : "Some entries were altered" }) : null,
      el("span", { class: "ds-text-dim", text: "Project " + currentProject() }),
    ]);
    var body = el("div", { class: "ds-pane ds-pane--list" });
    window.proxsynthUi.renderAllProjectBanner(body);
    if (state.error) body.appendChild(el("p", { class: "ds-banner ds-banner--error", role: "alert", text: state.error }));
    if (integrity && !integrity.valid) {
      body.appendChild(el("p", { class: "ds-banner ds-banner--error", role: "alert", text: "The hash chain is broken: " + JSON.stringify(integrity.problems || []) }));
    }
    if (state.entries.length) {
      body.appendChild(el("div", { class: "ds-scroll", tabindex: "0", role: "region", "aria-label": "Audit entries" }, [
        el("table", { class: "ds-table ds-table--stack" }, [
          el("thead", {}, [el("tr", {}, ["Time", "Who", "What", "Object", "Details", "Hash"].map(function (h) { return el("th", { text: h }); }))]),
          el("tbody", {}, state.entries.slice().reverse().map(row)),
        ]),
      ]));
    } else if (!state.error) {
      body.appendChild(el("div", { class: "ds-state" }, state.loading ? [el("p", { class: "ds-state__title", text: "Loading the audit log" })] : [
        el("p", { class: "ds-state__title", text: "Nothing recorded yet" }),
        el("p", { class: "ds-state__hint", text: "Scope changes, approvals, finding decisions, high-risk commands, exports and deletions of this project are listed here. Entries cannot be edited." }),
      ]));
    }
    mount.appendChild(el("div", { class: "ds-work" }, [head, body]));
    var fresh = mount.querySelector(".ds-scroll");
    if (fresh) fresh.scrollTop = top;
  }

  window.proxsynthAudit = { refresh: refresh, verify: verify, state: state };
  window.addEventListener("proxsynth-project-changed", function () { state.entries = []; state.integrity = null; refresh(); });
  document.addEventListener("DOMContentLoaded", function () { setTimeout(refresh, 800); });
})();
