/* Proxsynth Findings: every finding of a project, from web traffic, other systems and manual review.
   The list is on the left, the selected finding with its evidence on the right.
   Zero-build module. Data is written with textContent, never as HTML. */
(function () {
  if (window.proxsynthFindings) return;

  function ui() { return window.proxsynthUi; }
  function api(path, opts) { return ui().api(path, opts); }
  function getApp() { return ui().getApp(); }
  function currentProject() { return ui().currentProject(); }
  function el(tag, attrs, children) { return ui().el(tag, attrs, children); }
  function clear(n) { return ui().clear(n); }
  function notifyError(title, message) { ui().toast(title, message, "error"); }

  var STATUSES = ["VERIFIED_BY_ORACLE", "CONFIRMED", "UNVERIFIED", "MANUAL_REVIEW_REQUIRED", "MANUAL_OPERATOR", "FALSE_POSITIVE"];
  var STATUS_NAMES = {
    VERIFIED_BY_ORACLE: "Verified by a check", CONFIRMED: "Confirmed by you", UNVERIFIED: "Unverified",
    MANUAL_REVIEW_REQUIRED: "Needs review", MANUAL_OPERATOR: "Added by hand", FALSE_POSITIVE: "False positive"
  };
  var SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
  var SYSTEMS = [["WEB", "Web"], ["NETWORK", "Network"], ["AD", "Active Directory"], ["MOBILE", "Mobile"], ["FIRMWARE", "Firmware"], ["OT", "OT"]];
  function noFilters() { return { severity: "ALL", status: "ALL", domain: "ALL", search: "" }; }

  var state = {
    findings: [], selectedId: null, selected: {}, filters: noFilters(),
    loading: false, loaded: false, error: "", seq: 0,
    drafts: {} // text typed but not saved yet, kept while the list refreshes
  };
  var els = {};

  function readApiError(res) {
    return res.text().then(function (raw) {
      if (!raw) return "The server answered " + res.status;
      try {
        var j = JSON.parse(raw);
        var d = j.detail || j.error || j.message;
        if (Array.isArray(d)) d = d.map(function (x) { return x.msg || JSON.stringify(x); }).join(", ");
        else if (d && typeof d === "object") d = d.message || JSON.stringify(d);
        return String(d || raw);
      } catch (e) {
        return String(raw).slice(0, 300);
      }
    });
  }
  function send(path, method, body) {
    var opts = { method: method };
    if (body) { opts.headers = { "Content-Type": "application/json" }; opts.body = JSON.stringify(body); }
    return api(path, opts).then(function (res) {
      if (!res.ok) return readApiError(res).then(function (msg) { throw new Error(msg); });
      return res.json();
    });
  }

  function systemOf(f) {
    if (f.platform) return String(f.platform).toUpperCase();
    return f.evidence_id && !f.log_id ? "OTHER" : "WEB";
  }
  function systemName(key) {
    var hit = SYSTEMS.filter(function (s) { return s[0] === key; })[0];
    return hit ? hit[1] : ui().humanStatus(key);
  }
  function statusOf(f) { return String(f.verification_status || "UNVERIFIED").toUpperCase(); }
  function statusPill(f) {
    var s = statusOf(f);
    return ui().badge(STATUS_NAMES[s] || ui().humanStatus(s), s === "MANUAL_OPERATOR" ? "neutral" : ui().statusTone(s));
  }
  function references(f) { return [f.control_ref, f.mitre_attack_id, f.iec62443_ref].filter(Boolean).join(", "); }

  function filtered() {
    var f = state.filters;
    var words = f.search.trim().toLowerCase().split(/\s+/).filter(Boolean);
    return state.findings.filter(function (x) {
      if (f.severity !== "ALL" && String(x.severity || "").toUpperCase() !== f.severity) return false;
      if (f.status !== "ALL" && statusOf(x) !== f.status) return false;
      if (f.domain !== "ALL" && systemOf(x) !== f.domain) return false;
      var text = [x.title, x.description, x.category, x.evidence, x.remediation, x.project, x.control_ref, x.mitre_attack_id].join(" ").toLowerCase();
      return words.every(function (w) { return text.indexOf(w) !== -1; });
    });
  }
  // Worst first, then newest.
  function bySeverity(a, b) {
    function rank(f) { var i = SEVERITIES.indexOf(String(f.severity || "").toUpperCase()); return i < 0 ? 9 : i; }
    return rank(a) - rank(b) || Number(b.id) - Number(a.id);
  }

  function refresh() {
    var seq = ++state.seq;
    var proj = currentProject();
    state.loading = true;
    render();
    return api("/api/findings?project=" + encodeURIComponent(proj)).then(function (res) {
      if (!res.ok) return readApiError(res).then(function (msg) { throw new Error(msg); });
      return res.json();
    }).then(function (data) {
      if (seq !== state.seq) return;
      state.findings = (Array.isArray(data) ? data : data.findings || []).slice().sort(bySeverity);
      state.error = "";
      state.loaded = true;
      var app = getApp();
      if (app) { try { app.fetchStats(); } catch (e) { } }
    }).catch(function (err) {
      if (seq === state.seq) state.error = "Findings could not be loaded: " + (err && err.message ? err.message : err);
    }).then(function () {
      if (seq !== state.seq) return;
      state.loading = false;
      render();
    });
  }

  function selectedFinding() {
    return state.findings.filter(function (f) { return String(f.id) === String(state.selectedId); })[0] || null;
  }
  function selectedIds() {
    return state.findings.filter(function (f) { return state.selected[f.id]; }).map(function (f) { return f.id; });
  }

  /* ---------- changing findings ---------- */

  function setStatus(id, status, reason) {
    return send("/api/findings/" + id, "PATCH", { verification_status: status, reason: reason || undefined }).then(refresh)
      .catch(function (e) { notifyError("The status was not changed", e.message); });
  }
  // A false positive needs a reason: it goes into the audit log.
  function askReason(count) {
    var input = el("input", { class: "ds-input", placeholder: "The value is escaped before it is shown" });
    return ui().confirmDialog({
      title: count > 1 ? "Mark " + count + " findings as false positives?" : "Mark as a false positive?",
      field: ui().field("Why is it not a real problem?", input), confirmText: "Mark as false positive"
    }).then(function (ok) {
      if (!ok) return null;
      if (input.value.trim()) return input.value.trim();
      notifyError("Give a reason", "It is kept in the audit log, so others can follow the decision.");
      return null;
    });
  }
  function markFalsePositive(f) {
    askReason(1).then(function (reason) { if (reason) setStatus(f.id, "FALSE_POSITIVE", reason); });
  }
  function applyToSelected(status) {
    var ids = selectedIds();
    (status === "FALSE_POSITIVE" ? askReason(ids.length) : Promise.resolve("")).then(function (reason) {
      if (reason === null) return;
      Promise.all(ids.map(function (id) {
        return send("/api/findings/" + id, "PATCH", { verification_status: status, reason: reason || undefined })
          .then(function () { delete state.selected[id]; return 0; }, function () { return 1; });
      })).then(function (failures) {
        var failed = failures.reduce(function (a, b) { return a + b; }, 0);
        if (failed) notifyError(failed + " of " + ids.length + " findings were not changed", "They are still selected. Try again.");
        else ui().toast(ids.length === 1 ? "1 finding changed" : ids.length + " findings changed", "Status: " + STATUS_NAMES[status], "success");
        refresh();
      });
    });
  }
  function saveText(f) {
    var draft = state.drafts[f.id];
    if (!draft) return;
    send("/api/findings/" + f.id, "PATCH", draft).then(function () {
      delete state.drafts[f.id];
      els.detailFor = null;
      ui().toast("Finding saved", "", "success");
      return refresh();
    }).catch(function (e) { notifyError("The finding was not saved", e.message); });
  }
  function deleteFinding(f) {
    ui().confirmDialog({ title: "Delete this finding?", message: "\u201c" + (f.title || "Untitled") + "\u201d is removed for good. This cannot be undone.", confirmText: "Delete finding", danger: true }).then(function (ok) {
      if (!ok) return;
      send("/api/findings/" + f.id, "DELETE").then(function () {
        if (String(state.selectedId) === String(f.id)) state.selectedId = null;
        delete state.selected[f.id];
        delete state.drafts[f.id];
        return refresh();
      }).catch(function (e) { notifyError("The finding was not deleted", e.message); });
    });
  }

  function openLog(logId) {
    var app = getApp();
    if (!app || !logId) return;
    app.currentAppTab = "proxy";
    if (typeof app.openInspectorModal === "function") app.openInspectorModal(logId);
  }
  function exportAll(format) {
    var url = "/api/findings/export?project=" + encodeURIComponent(currentProject()) + "&format=" + encodeURIComponent(format);
    if (window.proxsynthApi && window.proxsynthApi.appendKey) url = window.proxsynthApi.appendKey(url);
    window.open(url, "_blank");
  }

  /* ---------- adding a finding by hand ---------- */

  function sanitizeExcerpt(text, maxLen) {
    return String(text === null || text === undefined ? "" : text)
      .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, " ").trim().slice(0, maxLen);
  }
  function buildEvidenceExcerpt(ctx) {
    var lines = [String(ctx.method || "HTTP").toUpperCase() + " " + (ctx.url || ctx.path || "/")];
    if (ctx.status_code) lines.push("Status: " + ctx.status_code);
    if (ctx.request_body) lines.push("Request excerpt: " + sanitizeExcerpt(ctx.request_body, 400));
    if (ctx.response_body) lines.push("Response excerpt: " + sanitizeExcerpt(ctx.response_body, 500));
    return lines.join("\n").slice(0, 1500);
  }
  function concrete(name) { return name && String(name).toUpperCase() !== "ALL" ? String(name).toLowerCase() : ""; }

  function openManualModal(prefill) {
    var pf = prefill || {};
    var app = getApp();
    var chosen = concrete(pf.project) || concrete(app && app.selectedProject);
    var names = ((app && app.projects) || []).map(function (p) { return concrete(p && p.name ? p.name : p); }).filter(Boolean);
    if (chosen && names.indexOf(chosen) === -1) names.unshift(chosen);
    if (!names.length) names = ["default"];

    function text(value, rows) { return el(rows ? "textarea" : "input", { class: rows ? "ds-textarea" : "ds-input", rows: rows || null, value: value || "" }); }
    var project = ui().selectOf((chosen ? [] : [["", "Choose a project"]]).concat(names), chosen);
    var title = text(pf.title), severity = ui().selectOf(SEVERITIES.map(function (s) { return [s, ui().humanStatus(s)]; }), pf.severity || "MEDIUM");
    var system = ui().selectOf(SYSTEMS, pf.platform || "WEB"), category = text(pf.category || "MANUAL");
    var description = text(pf.description, 3), remediation = text(pf.remediation, 2), evidence = text(pf.evidence_text, 5), reference = text(pf.control_ref);
    evidence.classList.add("ds-mono");
    ui().dialog({
      title: "Add a finding", submitText: "Add finding",
      body: [
        pf.log_id ? el("p", { class: "ds-text-dim", text: "Linked to request #" + pf.log_id }) : null,
        ui().field("Title", title),
        el("div", { class: "ds-form-pair" }, [ui().field("Severity", severity), ui().field("Project", project), ui().field("System", system), ui().field("Category", category)]),
        ui().field("What is wrong?", description), ui().field("Evidence", evidence), ui().field("How to fix it", remediation),
        ui().field("Reference (optional)", reference, "For example CWE-639 or T1190")
      ],
      onSubmit: function () {
        if (!title.value.trim()) throw new Error("Enter a title.");
        if (!project.value) throw new Error("Choose the project this finding belongs to.");
        return send("/api/findings/manual", "POST", {
          project: project.value, log_id: pf.log_id ? Number(pf.log_id) : null, title: title.value.trim(), severity: severity.value, platform: system.value,
          category: category.value.trim() || "MANUAL", description: description.value, remediation: remediation.value, evidence_text: evidence.value, control_ref: reference.value
        }).then(function (data) {
          ui().toast("Finding added", title.value.trim(), "success");
          if (data && data.finding && data.finding.id) state.selectedId = data.finding.id;
          refresh();
        });
      }
    });
  }

  /* Used by Traffic, Repeater and WebSockets: the dialog opens on top of the screen you are on. */
  function openManualWithContext(ctx) {
    ctx = ctx || {};
    var method = String(ctx.method || "GET").toUpperCase();
    var path = ctx.path || "";
    if (!path && ctx.url) {
      try { var u = new URL(ctx.url); path = u.pathname + (u.search || ""); } catch (e) { path = String(ctx.url); }
    }
    openManualModal({
      project: ctx.project, log_id: ctx.log_id || null, platform: ctx.platform, severity: ctx.severity, category: ctx.category,
      title: ctx.title || (method + " " + (path || "/")).slice(0, 200),
      description: ctx.description || "", remediation: ctx.remediation || "",
      evidence_text: ctx.evidence || buildEvidenceExcerpt(ctx), control_ref: ctx.control_ref || ""
    });
  }

  /* ---------- drawing ---------- */

  function button(label, onclick, cls) { return el("button", { type: "button", class: "ds-btn ds-btn--sm" + (cls ? " " + cls : ""), text: label, onclick: onclick }); }
  function menu(label, items, cls) {
    var listEl = el("div", { class: "ds-menu-pop__list" }, items.map(function (i) {
      return i ? el("button", { type: "button", class: i[2] || "", text: i[0], onclick: i[1] }) : el("hr");
    }));
    var box = el("details", { class: "ds-menu-pop " + (cls || "") }, [el("summary", { class: "ds-btn" + (cls ? " ds-btn--sm" : ""), text: label }), listEl]);
    listEl.addEventListener("click", function () { box.open = false; });
    return box;
  }

  function select(id) { state.selectedId = id; drawList(); drawDetail(true); }

  function drawList() {
    var list = filtered();
    var chosen = selectedIds();
    els.busy.hidden = !state.loading;
    clear(els.bulk);
    els.bulk.hidden = !chosen.length;
    if (chosen.length) {
      var target = ui().selectOf(STATUSES.filter(function (s) { return s !== "VERIFIED_BY_ORACLE" && s !== "MANUAL_OPERATOR"; }).map(function (s) { return [s, STATUS_NAMES[s]]; }), "CONFIRMED", { "aria-label": "New status", class: "ds-select ds-select--sm" });
      [el("strong", { text: chosen.length + " selected" }), target, button("Set status", function () { applyToSelected(target.value); }, "ds-btn--primary"),
        button("Clear selection", function () { state.selected = {}; drawList(); }, "ds-btn--quiet")].forEach(function (n) { els.bulk.appendChild(n); });
    }

    var top = els.list.scrollTop;
    clear(els.list);
    if (state.error) {
      els.list.appendChild(el("div", { class: "ds-banner ds-banner--error", role: "alert" }, [el("p", { text: state.error }), button("Try again", refresh)]));
    }
    if (!list.length) {
      if (state.loaded) {
        els.list.appendChild(ui().emptyState(state.findings.length ? {
          title: "No findings match", hint: state.findings.length + " findings are hidden by the search or filters.",
          actions: [{ label: "Show all findings", primary: true, onclick: function () { state.filters = noFilters(); syncFilters(); drawList(); } }]
        } : {
          title: "No findings yet", hint: "Problems reported by your agent or by the built-in checks appear here with their evidence.",
          actions: [{ label: "Connect AI", primary: true, onclick: function () { ui().openConnectAi(); } }, { label: "Add a finding", onclick: function () { openManualModal(); } }]
        }));
      }
      return;
    }
    var everyProject = !concrete(currentProject());
    var heads = ["Severity", "Finding", "Status", "System"].concat(everyProject ? ["Project"] : [], ["Reference"]);
    var all = el("input", { type: "checkbox", "aria-label": "Select every finding shown", checked: list.every(function (f) { return state.selected[f.id]; }) });
    all.addEventListener("change", function () { list.forEach(function (f) { state.selected[f.id] = all.checked; }); drawList(); });
    var body = el("tbody");
    list.forEach(function (f) {
      var check = el("input", { type: "checkbox", "aria-label": "Select " + (f.title || "finding"), checked: Boolean(state.selected[f.id]) });
      check.addEventListener("change", function () { state.selected[f.id] = check.checked; drawList(); });
      var cells = [
        ui().severityPill(f.severity),
        el("div", null, [el("button", { type: "button", class: "ds-cell-link", text: f.title || "Untitled", onclick: function () { select(f.id); } }),
          f.evidence ? el("p", { class: "ds-cell-note ds-mono", text: String(f.evidence).split("\n")[0].slice(0, 160) }) : null]),
        statusPill(f), systemName(systemOf(f))
      ].concat(everyProject ? [f.project || "default"] : [], [references(f)]);
      var row = el("tr", { "aria-selected": String(f.id) === String(state.selectedId) ? "true" : "false" }, [el("td", { class: "ds-cell-check" }, [check])].concat(cells.map(function (c, i) {
        return el("td", { "data-label": heads[i] }, [c]);
      })));
      row.addEventListener("click", function (ev) { if (!ev.target.closest("input, button")) select(f.id); });
      body.appendChild(row);
    });
    els.list.appendChild(el("table", { class: "ds-table ds-table--stack ds-table--lead" }, [
      el("thead", null, [el("tr", null, [el("th", { class: "ds-cell-check" }, [all])].concat(heads.map(function (h) { return el("th", { scope: "col", text: h }); })))]), body
    ]));
    els.list.scrollTop = top;
  }

  function drawDetail(force) {
    var f = selectedFinding();
    var id = f ? f.id : null;
    els.root.classList.toggle("has-detail", Boolean(f));
    els.detail.style.display = f ? "" : "none";
    // A live update must not take the text field away while someone types in it.
    if (!force && id === els.detailFor && els.detail.contains(document.activeElement) && document.activeElement.tagName === "TEXTAREA") return;
    els.detailFor = id;
    clear(els.detail);
    if (!f) return;
    var app = getApp();
    var status = statusOf(f);
    var done = status === "CONFIRMED" || status === "FALSE_POSITIVE";

    var facts = [
      ["Found by", f.oracle_name && f.oracle_name !== "NONE" ? f.oracle_name : f.agent_id], ["Check result", f.oracle_verdict], ["Category", f.category],
      ["System", systemName(systemOf(f))], ["Project", f.project], ["Reference", references(f)], ["Evidence ID", f.evidence_id]
    ].filter(function (r) { return r[1]; });
    var area = {};
    function textField(key, label, rows) {
      area[key] = el("textarea", { class: "ds-textarea ds-textarea--text", rows: rows, value: (state.drafts[f.id] || f)[key] || "" });
      area[key].addEventListener("input", function () {
        state.drafts[f.id] = { description: area.description.value, remediation: area.remediation.value };
        save.disabled = false;
      });
      return ui().field(label, area[key]);
    }
    var save = button("Save text", function () { saveText(f); });
    save.disabled = !state.drafts[f.id];
    var shot = f.screenshot_url;
    if (shot && window.proxsynthApi && window.proxsynthApi.appendKey) shot = window.proxsynthApi.appendKey(shot);

    els.detail.appendChild(el("div", { class: "ds-detail" }, [
      el("div", { class: "ds-detail__head" }, [ui().severityPill(f.severity), statusPill(f), el("span", { class: "ds-text-dim", text: "#" + f.id }),
        el("div", { class: "ds-toolbar__end" }, [el("button", { type: "button", class: "ds-btn ds-btn--sm ds-icon-only ds-btn--quiet", "aria-label": "Close detail", title: "Close (Esc)", onclick: function () { select(null); } }, [el("i", { "data-lucide": "x" })])])]),
      el("h2", { class: "ds-detail__title", text: f.title || "Untitled" }),
      el("div", { class: "ds-toolbar ds-detail__actions" }, [
        status !== "CONFIRMED" ? button("Confirm", function () { setStatus(f.id, "CONFIRMED"); }, done ? "" : "ds-btn--primary") : null,
        status !== "FALSE_POSITIVE" ? button("False positive", function () { markFalsePositive(f); }) : null,
        f.log_id ? button("Open request #" + f.log_id, function () { openLog(f.log_id); }) : null,
        menu("More", [
          status !== "MANUAL_REVIEW_REQUIRED" ? ["Mark as needs review", function () { setStatus(f.id, "MANUAL_REVIEW_REQUIRED"); }] : null,
          status !== "UNVERIFIED" ? ["Mark as unverified", function () { setStatus(f.id, "UNVERIFIED"); }] : null,
          app && app.generateFindingDossier ? ["Create proof of concept", function () { app.generateFindingDossier(f.id); }] : null,
          app && app.openNucleiFromFinding ? ["Create Nuclei template", function () { app.openNucleiFromFinding(f.id); }] : null,
          ["Copy as JSON", function () { ui().copyText(JSON.stringify(f, null, 2)); }],
          ["Delete finding\u2026", function () { deleteFinding(f); }, "is-danger"]
        ].filter(Boolean), "ds-menu-pop--start")
      ]),
      el("div", { class: "ds-detail__scroll" }, [
        f.evidence ? el("h3", { text: "Evidence" }) : null,
        f.evidence ? el("pre", { class: "ds-codeview", text: String(f.evidence) }) : null,
        shot ? el("img", { src: shot, alt: "Screenshot taken while the finding was verified", class: "ds-shot" }) : null,
        !f.evidence && !shot ? el("p", { class: "ds-text-dim", text: "No evidence was attached. Check it yourself before you confirm it." }) : null,
        textField("description", "What is wrong", 4), textField("remediation", "How to fix it", 3),
        el("div", null, [save]),
        el("table", { class: "ds-kv ds-kv--named" }, [el("tbody", null, facts.map(function (r) {
          return el("tr", null, [el("td", { class: "k", text: r[0] }), el("td", { class: "v", text: String(r[1]) })]);
        }))])
      ])
    ]));
    ui().refreshIcons(els.detail);
  }

  function syncFilters() {
    els.search.value = state.filters.search;
    els.severity.value = state.filters.severity;
    els.status.value = state.filters.status;
    els.system.value = state.filters.domain;
  }
  function filterSelect(key, every, options, label) {
    var node = ui().selectOf([["ALL", every]].concat(options), state.filters[key], { "aria-label": label });
    node.addEventListener("change", function () { state.filters[key] = node.value; drawList(); });
    return node;
  }
  function onKey(ev) {
    if (ev.target.closest("input, select, textarea, button, summary") || ev.ctrlKey || ev.metaKey || ev.altKey) return;
    var rows = filtered();
    var at = rows.map(function (f) { return String(f.id); }).indexOf(String(state.selectedId));
    if (ev.key === "ArrowDown" || ev.key === "j") at = Math.min(rows.length - 1, at + 1);
    else if (ev.key === "ArrowUp" || ev.key === "k") at = Math.max(0, at - 1);
    else return;
    ev.preventDefault();
    if (!rows[at]) return;
    select(rows[at].id);
    var row = els.list.querySelector('tr[aria-selected="true"]');
    if (row) row.scrollIntoView({ block: "nearest" });
  }

  function mount() {
    var host = document.getElementById("findingsHubMount");
    if (!host) { els = {}; return false; }
    if (els.root && els.root.parentNode === host) return true;
    clear(host);
    els = {};
    els.search = el("input", { type: "search", class: "ds-input ds-grow", placeholder: "Search title, evidence or reference", "aria-label": "Search findings" });
    els.search.addEventListener("input", function () { state.filters.search = els.search.value; drawList(); });
    els.severity = filterSelect("severity", "Every severity", SEVERITIES.map(function (s) { return [s, ui().humanStatus(s)]; }), "Severity");
    els.status = filterSelect("status", "Every status", STATUSES.map(function (s) { return [s, STATUS_NAMES[s]]; }), "Status");
    els.system = filterSelect("domain", "Every system", SYSTEMS, "System");
    els.bulk = el("div", { class: "ds-toolbar ds-toolbar--bar ds-selectbar", hidden: true });
    els.busy = el("div", { class: "ds-loadbar", hidden: true });
    els.list = el("div", { class: "ds-scroll", tabindex: "0", role: "region", "aria-label": "Findings. Use the arrow keys to move." });
    els.list.addEventListener("keydown", onKey);
    els.detail = el("section", { class: "ds-split__detail", "aria-label": "Finding" });
    els.root = el("div", { class: "ds-split", style: { height: "100%" } }, [
      el("section", { class: "ds-split__list" }, [
        el("div", { class: "ds-toolbar ds-toolbar--bar" }, [els.search, els.severity, els.status, els.system, el("div", { class: "ds-toolbar__end" }, [
          el("button", { type: "button", class: "ds-btn ds-btn--primary", text: "Add finding", onclick: function () { openManualModal(); } }),
          menu("More", [["Refresh", refresh], null, ["Export as SARIF", function () { exportAll("sarif"); }], ["Export as Markdown", function () { exportAll("markdown"); }], ["Export as Nuclei templates", function () { exportAll("nuclei"); }]])
        ])]), els.bulk, els.busy, els.list
      ]), els.detail
    ]);
    els.root.style.setProperty("--split", "56%");
    els.root.addEventListener("keydown", function (ev) { if (ev.key === "Escape" && state.selectedId !== null) { ev.stopPropagation(); select(null); els.list.focus(); } });
    host.appendChild(els.root);
    syncFilters();
    return true;
  }
  function render() { if (mount()) { drawList(); drawDetail(false); } }

  window.proxsynthFindings = {
    refresh: refresh, open: function () { var app = getApp(); if (app) app.currentAppTab = "findings"; refresh(); },
    openManualModal: openManualModal, openManualWithContext: openManualWithContext, state: state
  };
  window.addEventListener("proxsynth-ws-message", function (ev) {
    var type = (ev.detail || {}).type;
    if (type === "FINDING_CREATED" || type === "FINDING_UPDATED" || type === "FINDING_DELETED") {
      var host = document.getElementById("findingsHubMount");
      if (host && host.offsetParent !== null) refresh();
    }
  });
  window.addEventListener("proxsynth-project-changed", function () { state.selected = {}; state.selectedId = null; state.loaded = false; });
  document.addEventListener("DOMContentLoaded", function () { setTimeout(refresh, 600); });
})();
