/* Proxsynth "Other systems": Network, Active Directory, Mobile, Firmware, OT (and Web findings).
 *
 * Same pattern as Website and API: what was found on the left, the selected row on the right.
 * Vanilla JS, no build step. All API data goes through DOM nodes and textContent
 * (createElement / createTextNode in core/ui.js), so it is never read as HTML.
 */
(function () {
  "use strict";

  if (window.__proxsynthDomainsLoaded) return;
  window.__proxsynthDomainsLoaded = true;

  var TABS = ["NETWORK", "AD", "MOBILE", "FIRMWARE", "OT", "WEB"];
  var TAB_LABELS = { NETWORK: "Network", AD: "Active Directory", MOBILE: "Mobile", FIRMWARE: "Firmware", OT: "OT", WEB: "Web" };
  var SEVERITIES = ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
  var EMPTY_HINTS = {
    NETWORK: "Start a campaign against a host or range, or run a port scan from the agent.",
    AD: "Start a campaign with domain credentials, or import a BloodHound or Certipy file.",
    MOBILE: "Upload an APK or IPA when you start a campaign.",
    FIRMWARE: "Upload a firmware image when you start a campaign.",
    OT: "Upload a packet capture, or start a campaign against a controller. Writes always ask for approval.",
    WEB: "Web findings appear here. Hosts and endpoints are under Website and API."
  };

  function ui() { return window.proxsynthUi; }
  function h(tag, attrs, children) { return ui().el(tag, attrs, children); }
  function clear(node) { return ui().clear(node); }

  // Shared auth-aware fetch: adds the Proxsynth API key when one is set.
  function psFetch(url, options) {
    if (window.proxsynthApi && typeof window.proxsynthApi.apiFetch === "function") {
      return window.proxsynthApi.apiFetch(url, options);
    }
    return fetch(url, options);
  }

  var state = {
    tab: "NETWORK", chosen: false, project: "all",
    summary: null, error: "", loading: false, seq: 0,
    caps: {}, capsError: {}, capsBusy: {}, toolsOpen: false,
    q: "", severity: "ALL",
    detail: null, pruneHidden: false
  };
  var els = {};

  /* ---------- reading values ---------- */

  function num(value) { var n = Number(value); return isFinite(n) ? n : 0; }
  function list(value) { return Array.isArray(value) ? value : []; }
  function text(value) {
    if (value === undefined || value === null || value === "") return "";
    if (Array.isArray(value)) return value.map(text).filter(Boolean).join(", ");
    if (typeof value === "object") { try { return JSON.stringify(value); } catch (e) { return String(value); } }
    var s = String(value).trim();
    if (s === "[]" || s === "{}") return "";
    if (s.charAt(0) === "[") { try { return text(JSON.parse(s)); } catch (e) { /* plain text */ } }
    return s;
  }
  function pickKey(obj, key) {
    if (!obj) return undefined;
    var hit = Object.keys(obj).filter(function (k) { return k.toLowerCase() === String(key).toLowerCase(); })[0];
    return hit === undefined ? undefined : obj[hit];
  }
  function platformForTab(tab) { return tab === "WEB" ? "all" : tab.toLowerCase(); }
  function plural(n, one, many) { return n + " " + (n === 1 ? one : many); }

  function normalizeProject(value) {
    var p = String(value === undefined || value === null ? "" : value).trim();
    return !p || p.toLowerCase() === "all" || p === "*" ? "all" : p;
  }
  function currentProject() {
    var app = ui().getApp && ui().getApp();
    var p = app && app.selectedProject;
    if (!p) { try { p = localStorage.getItem("proxsynth_selected_project"); } catch (e) { p = ""; } }
    return normalizeProject(p);
  }

  /* ---------- small pieces ---------- */

  function pill(label, tone, title) { return h("span", { class: "ds-pill ds-pill--" + (tone || "neutral"), title: title || null, text: label }); }
  function severityBadge(sev) {
    var s = String(sev || "").toUpperCase();
    return pill(ui().humanStatus(s || "UNKNOWN"), s === "CRITICAL" || s === "HIGH" ? "confirmed" : s === "MEDIUM" ? "potential" : "neutral");
  }
  function verificationBadge(status) {
    var raw = String(status || "UNKNOWN");
    var tones = { verified: "verified", pending: "pending", danger: "danger" };
    return pill(ui().humanStatus(raw), tones[ui().statusTone(raw)] || "neutral", raw);
  }
  function toolBadge(status) {
    var s = String(status || "unknown").toLowerCase();
    return pill(ui().humanStatus(status || "unknown"), s.indexOf("ready") === 0 ? "verified" : s.indexOf("fallback") >= 0 ? "pending" : "neutral");
  }
  function extractionBadge(status) {
    var s = String(status || "unknown").toLowerCase();
    var tone = /fail|error/.test(s) ? "danger" : /pending|partial|not/.test(s) ? "pending" : /extract|done|complete|ok/.test(s) ? "verified" : "neutral";
    return pill(ui().humanStatus(status || "unknown"), tone);
  }
  function mono(value) { return h("span", { class: "ds-mono", text: text(value) }); }

  function matches(record) {
    var words = state.q.trim().toLowerCase().split(/\s+/).filter(Boolean);
    if (!words.length) return true;
    var hay;
    try { hay = JSON.stringify(record).toLowerCase(); } catch (e) { hay = ""; }
    return words.every(function (w) { return hay.indexOf(w) >= 0; });
  }

  /* A titled table. Each row keeps its full record, shown on the right when it is opened. */
  function table(title, headers, records, cells, opts) {
    opts = opts || {};
    var shown = records.filter(matches);
    if (!records.length && !opts.always) return null;
    var section = h("section", { class: "ds-block" }, [
      h("h2", { class: "ds-block__title", text: title + " (" + (shown.length === records.length ? records.length : shown.length + " of " + records.length) + ")" })
    ]);
    if (!shown.length) {
      section.appendChild(h("p", { class: "ds-block__note", text: records.length ? "Nothing here matches the search." : opts.empty || "None recorded." }));
      return section;
    }
    var body = h("tbody");
    shown.forEach(function (record) {
      var row = cells(record);
      var name = opts.name ? opts.name(record) : text(row[0]);
      var tr = h("tr", { "aria-selected": state.detail && state.detail.record === record ? "true" : "false" });
      row.forEach(function (cell, i) {
        var content = cell && cell.nodeType ? cell : document.createTextNode(text(cell) || "");
        if (i === (opts.nameColumn || 0)) {
          content = h("button", { type: "button", class: "ds-cell-link" }, [content]);
          content.addEventListener("click", function () { openDetail(title, name, record); });
        }
        tr.appendChild(h("td", { "data-label": headers[i] }, [content]));
      });
      tr.addEventListener("click", function (ev) { if (!ev.target.closest("button, a")) openDetail(title, name, record); });
      body.appendChild(tr);
    });
    section.appendChild(h("table", { class: "ds-table ds-table--stack" }, [
      h("thead", null, [h("tr", null, headers.map(function (t) { return h("th", { scope: "col", text: t }); }))]), body
    ]));
    return section;
  }
  function note(label, value) {
    return value ? h("p", { class: "ds-block__note" }, [h("strong", { text: label + " " }), document.createTextNode(value)]) : null;
  }

  /* ---------- one block per kind of system ---------- */

  function buildNetworkBlock(network) {
    return [table("Services", ["Port", "Service", "Product", "Banner", "State"], list(network && network.services), function (s) {
      return [mono(s.port + "/" + (s.protocol || s.transport || "tcp")), s.service_name, [s.product, s.version].filter(Boolean).join(" "), s.banner, s.state];
    }, { name: function (s) { return s.port + "/" + (s.protocol || s.transport || "tcp"); } })];
  }

  function buildAdBlock(ad) {
    if (!ad) return [];
    return [
      ad.objects || ad.edges ? note("Collected:", plural(num(ad.objects), "object", "objects") + " and " + plural(num(ad.edges), "relation", "relations")) : null,
      table("Attack paths", ["From", "Can do", "To"], list(ad.attack_paths), function (p) {
        return [mono(p.src), pill(text(p.relation), "danger"), mono(p.dst)];
      }, { name: function (p) { return text(p.src) + " to " + text(p.dst); } }),
      table("Certificate templates", ["Template", "Weaknesses"], list(ad.templates), function (t) { return [t.name, text(t.esc_flags) || "None found"]; })
    ];
  }

  function buildMobileBlock(mobile) {
    if (!mobile) return [];
    return [
      mobile.components ? note("Components:", String(num(mobile.components))) : null,
      table("Apps", ["Package", "Name", "Version", "Platform", "Risky settings"], list(mobile.apps), function (app) {
        var risky = [app.debuggable && "debuggable", app.allow_backup && "allows backup", app.uses_cleartext && "allows plain HTTP"].filter(Boolean);
        return [mono(app.package), app.app_label, app.version, app.platform, risky.length ? pill(risky.join(", "), "danger") : "None"];
      }, { name: function (a) { return text(a.package); } })
    ];
  }

  function buildFirmwareBlock(fw) {
    if (!fw) return [];
    var sbom = fw.cyclonedx;
    return [
      note("Inside:", [num(fw.components) && plural(num(fw.components), "component", "components"), num(fw.secrets) && plural(num(fw.secrets), "secret", "secrets"),
        sbom && "CycloneDX parts list with " + plural(list(sbom.components).length, "entry", "entries")].filter(Boolean).join(", ")),
      table("Images", ["File", "Vendor and model", "Format", "Unpacked"], list(fw.images), function (img) {
        return [mono(img.filename), [img.vendor, img.model, img.version].filter(Boolean).join(" "), img.format, extractionBadge(img.extraction_status)];
      }, { name: function (i) { return text(i.filename); } }),
      table("Known vulnerabilities", ["CVE", "Component", "Severity", "Source"], list(fw.vulnerabilities), function (v) {
        return [mono(v.cve_id), v.component_name || v.component, severityBadge(v.severity), v.source];
      }, { name: function (v) { return text(v.cve_id); } })
    ];
  }

  function buildOtBlock(ot) {
    if (!ot) return [];
    var levels = Object.keys(ot.purdue || {}).sort();
    return [
      note("Devices per Purdue level:", levels.map(function (l) { return "level " + l + ": " + ot.purdue[l]; }).join(", ")),
      table("Devices", ["Address", "Vendor and model", "Firmware", "Purdue level", "Protocols"], list(ot.devices), function (d) {
        return [mono(d.ip), [d.vendor, d.model].filter(Boolean).join(" "), d.firmware_version, d.purdue_level, d.protocols];
      }, { name: function (d) { return text(d.ip); } }),
      table("Network flows", ["From", "To", "Protocol", "Function codes", "Packets", "Unusual"], list(ot.flows), function (f) {
        return [mono(f.src), mono(f.dst), f.protocol, f.function_codes, String(num(f.packet_count)), f.anomaly ? pill(String(f.anomaly), "danger") : ""];
      }, { name: function (f) { return text(f.src) + " to " + text(f.dst); } })
    ];
  }

  function buildFindings(summary) {
    var block = pickKey(summary.by_platform, state.tab) || {};
    var all = list(block.findings);
    var findings = state.severity === "ALL" ? all : all.filter(function (f) { return String(f.severity || "").toUpperCase() === state.severity; });
    return table("Findings", ["Severity", "Title", "Category", "Check", "Reference"], findings, function (f) {
      return [severityBadge(f.severity), f.title, f.category, verificationBadge(f.verification_status), [f.control_ref, f.mitre_attack_id, f.iec62443_ref].filter(Boolean).join(", ")];
    }, { always: all.length > 0, nameColumn: 1, name: function (f) { return text(f.title); }, empty: "No findings with this severity." });
  }

  function buildCoverage(summary) {
    var cov = summary.coverage || {};
    var own = pickKey(cov.by_domain, state.tab);
    if (!own || !num(own.total)) return null;
    var done = num(own.tested), total = num(own.total);
    var rest = [
      num(own.vulnerable) && num(own.vulnerable) + " vulnerable", num(own.untested) && num(own.untested) + " not tested",
      num(own.skipped_no_tool) && num(own.skipped_no_tool) + " skipped because a tool is missing", num(own.out_of_scope) && num(own.out_of_scope) + " out of scope"
    ].filter(Boolean).join(", ");
    return h("section", { class: "ds-block" }, [
      h("h2", { class: "ds-block__title", text: "Checklist" }),
      h("div", { class: "ds-block__note" }, [
        h("progress", { class: "ds-progress", max: String(total), value: String(done), "aria-label": "Checks done" }),
        h("p", { text: done + " of " + total + " checks done" + (rest ? ": " + rest : "") + "." })
      ])
    ]);
  }

  /* ---------- tools and worker ---------- */

  function capsKey() { return state.project + "|" + platformForTab(state.tab); }
  function loadTools() {
    var key = capsKey();
    if (state.caps[key] || state.capsBusy[key]) return;
    state.capsBusy[key] = true;
    delete state.capsError[key];
    psFetch("/api/tools/capabilities?project=" + encodeURIComponent(state.project) + "&platform=" + encodeURIComponent(platformForTab(state.tab)))
      .then(function (res) { return res.ok ? res.json() : httpError(res); })
      .then(function (data) { state.caps[key] = data || {}; })
      .catch(function (err) { state.capsError[key] = err.message || String(err); })
      .then(function () { delete state.capsBusy[key]; if (key === capsKey()) render(); });
  }
  function buildTools() {
    var key = capsKey(), caps = state.caps[key];
    var box = h("details", { class: "ds-block ds-more" });
    box.open = state.toolsOpen;
    box.addEventListener("toggle", function () { if (box.isConnected) { state.toolsOpen = box.open; if (box.open) loadTools(); } });
    var statuses = (caps && caps.statuses) || {};
    var ids = Object.keys(statuses).sort();
    var ready = ids.filter(function (id) { return String((statuses[id] || {}).status || "").toLowerCase().indexOf("ready") === 0; }).length;
    box.appendChild(h("summary", { text: "Tools for this kind of system" + (caps ? ": " + ready + " of " + ids.length + " ready" : "") }));
    if (state.capsError[key]) {
      box.appendChild(h("p", { class: "ds-banner ds-banner--error", text: "The tool list could not be loaded: " + state.capsError[key] }));
    } else if (!caps) {
      box.appendChild(h("p", { class: "ds-block__note", text: "Loading" }));
    } else {
      var w = caps.worker || {};
      box.appendChild(h("p", { class: "ds-block__note", text: (w.container_running ? "The worker is running." : "The worker is not running, so missing tools fall back to built-in checks.") }));
      box.appendChild(facts({ provider: w.provider, container: w.container, "docker command": w.docker_cli ? "available" : "not available", workdir: w.workdir, "evidence in the worker": w.worker_evidence_root, "evidence on this computer": w.host_evidence_root }));
      box.appendChild(h("table", { class: "ds-table ds-table--stack" }, [
        h("thead", null, [h("tr", null, ["Tool", "Status", "Version", "Installed from", "Program"].map(function (t) { return h("th", { scope: "col", text: t }); }))]),
        h("tbody", null, ids.map(function (id) {
          var s = statuses[id] || {};
          return h("tr", null, [[mono(id), "Tool"], [toolBadge(s.status), "Status"], [text(s.version), "Version"], [text(s.source), "Installed from"], [mono(s.binary), "Program"]].map(function (c) {
            return h("td", { "data-label": c[1] }, [c[0].nodeType ? c[0] : document.createTextNode(c[0])]);
          }));
        }))
      ]));
    }
    return box;
  }

  /* ---------- detail ---------- */

  function facts(record) {
    var body = h("tbody");
    Object.keys(record || {}).forEach(function (k) {
      var value = record[k];
      var shown = value && typeof value === "object" && !Array.isArray(value) ? JSON.stringify(value, null, 1) : text(value);
      if (typeof value === "boolean") shown = value ? "yes" : "no";
      if (shown) body.appendChild(h("tr", null, [h("td", { class: "k", text: k.replace(/_/g, " ") }), h("td", { class: "v", text: shown })]));
    });
    return h("table", { class: "ds-kv ds-kv--named" }, [body]);
  }
  function openDetail(kind, name, record) { state.detail = { kind: kind, name: name, record: record }; render(); }
  function closeDetail() { state.detail = null; render(); }
  function buildDetail() {
    var d = state.detail;
    if (!d) return null;
    var isFinding = d.kind === "Findings" && d.record.id;
    var close = h("button", { type: "button", class: "ds-btn ds-btn--sm ds-icon-only ds-btn--quiet", "aria-label": "Close detail", title: "Close (Esc)", onclick: closeDetail }, [h("i", { "data-lucide": "x" })]);
    return h("div", { class: "ds-detail" }, [
      h("div", { class: "ds-detail__head" }, [h("strong", { text: d.name }), h("div", { class: "ds-toolbar__end" }, [close])]),
      h("div", { class: "ds-toolbar ds-detail__actions", style: { paddingTop: "8px" } }, [
        isFinding ? h("button", { type: "button", class: "ds-btn ds-btn--sm ds-btn--primary", text: "Open finding", onclick: function () { var a = ui().getApp(); if (a && a.openFinding) a.openFinding(d.record.id); } }) : null,
        h("button", { type: "button", class: "ds-btn ds-btn--sm", text: "Copy as JSON", onclick: function () { ui().copyText(JSON.stringify(d.record, null, 2)); } })
      ].filter(Boolean)),
      h("div", { class: "ds-detail__scroll" }, [facts(d.record)])
    ]);
  }

  /* ---------- drawing ---------- */

  function render() {
    if (!els.root) return;
    clear(els.tabs);
    TABS.forEach(function (tab) {
      var block = state.summary && pickKey(state.summary.by_platform, tab);
      var count = block && num(block.count);
      els.tabs.appendChild(h("button", {
        type: "button", role: "tab", class: "ds-tab", "aria-selected": state.tab === tab ? "true" : "false",
        onclick: function () { switchTab(tab); }
      }, [h("span", { text: TAB_LABELS[tab] }), count ? h("span", { text: String(count), title: plural(count, "finding", "findings") }) : null].filter(Boolean)));
    });

    var top = els.body.scrollTop;
    clear(els.body);
    els.busy.hidden = !state.loading;
    if (state.error) {
      els.body.appendChild(h("div", { class: "ds-banner ds-banner--error", role: "alert" }, [
        h("p", { text: state.error }), h("button", { type: "button", class: "ds-btn ds-btn--sm", text: "Try again", onclick: function () { refresh(); } })
      ]));
    }
    if (state.summary) {
      var s = state.summary;
      var own = { NETWORK: buildNetworkBlock, AD: buildAdBlock, MOBILE: buildMobileBlock, FIRMWARE: buildFirmwareBlock, OT: buildOtBlock }[state.tab];
      var parts = (own ? own(s[state.tab.toLowerCase()]) : []).concat([buildFindings(s), buildCoverage(s)]).filter(Boolean);
      parts.forEach(function (p) { els.body.appendChild(p); });
      if (!parts.length) {
        els.body.appendChild(ui().emptyState({
          title: "Nothing recorded for " + TAB_LABELS[state.tab] + " yet", hint: EMPTY_HINTS[state.tab],
          actions: state.tab === "WEB" ? [{ label: "Open Website and API", onclick: function () { window.proxsynthStore.setTab("attack_surface"); } }]
            : [{ label: "Open Campaigns", onclick: function () { window.proxsynthStore.setTab("campaign"); } }]
        }));
      }
      els.body.appendChild(buildTools());
    }
    els.body.scrollTop = top;

    clear(els.detail);
    var detail = buildDetail();
    els.root.classList.toggle("has-detail", Boolean(detail));
    els.detail.style.display = detail ? "" : "none";
    if (detail) els.detail.appendChild(detail);
    ui().refreshIcons(els.root);
  }

  /* ---------- loading ---------- */

  function httpError(res) {
    return res.text().then(function (raw) {
      var detail = "";
      try { var j = JSON.parse(raw); detail = j.detail || j.error || j.message || ""; } catch (e) { detail = raw.slice(0, 180); }
      throw new Error((typeof detail === "string" ? detail : JSON.stringify(detail)) || "the server answered " + res.status);
    });
  }
  function fetchSummary(project) {
    var q = encodeURIComponent(project);
    return psFetch("/api/domains/summary?project=" + q).then(function (res) {
      if (res.status === 404) {
        // Older servers only have the summary of the latest campaign.
        return psFetch("/api/engagements/latest/domain-summary?project=" + q).then(function (older) {
          return older.ok ? older.json() : httpError(older);
        });
      }
      return res.ok ? res.json() : httpError(res);
    });
  }
  function hasData(summary, tab) {
    var block = pickKey(summary.by_platform, tab);
    if (block && num(block.count)) return true;
    var own = summary[tab.toLowerCase()];
    return Boolean(own && Object.keys(own).some(function (k) { return Array.isArray(own[k]) && own[k].length; }));
  }
  function refresh(explicitProject) {
    var project = normalizeProject(explicitProject !== undefined ? explicitProject : currentProject());
    if (project !== state.project) { state.summary = null; state.detail = null; state.chosen = false; }
    state.project = project;
    state.caps = {};
    state.loading = true;
    var seq = ++state.seq;
    if (!mount()) return;
    render();
    if (state.toolsOpen) loadTools();
    fetchSummary(project).then(function (data) {
      if (seq !== state.seq) return;
      state.summary = data || {};
      state.error = "";
      // Open on the kind of system that has something to show.
      if (!state.chosen) state.tab = TABS.filter(function (t) { return t !== "WEB" && hasData(state.summary, t); })[0] || state.tab;
    }).catch(function (err) {
      if (seq === state.seq) state.error = "Other systems could not be loaded: " + (err.message || err);
    }).then(function () {
      if (seq !== state.seq) return;
      state.loading = false;
      render();
    });
  }
  function switchTab(tab) {
    if (TABS.indexOf(tab) === -1) return;
    state.tab = tab;
    state.chosen = true;
    state.detail = null;
    render();
    if (state.toolsOpen) loadTools();
  }

  /* Dry run only: says what a clean-up would remove. */
  function runPruneDryRun() {
    var url = "/api/evidence/prune?project=" + encodeURIComponent(state.project) + "&dry_run=true";
    psFetch(url, { method: "POST" }).then(function (res) {
      if (res.status === 404 || res.status === 405) { ui().toast("Not available", "This server cannot check old evidence.", "info"); return null; }
      return res.ok ? res.json() : httpError(res);
    }).then(function (data) {
      if (data) openDetail("Evidence", "Old evidence that could be removed (nothing was deleted)", data);
    }).catch(function (err) { ui().toast("The evidence check did not run", err.message || String(err), "error"); });
  }

  /* ---------- mounting ---------- */

  function menuItem(label, onclick) { return h("button", { type: "button", text: label, onclick: onclick }); }
  function mount() {
    var host = document.getElementById("domainsWorkspaceMount");
    if (!host) { els = {}; return false; }
    if (els.root && els.root.parentNode === host) return true;
    clear(host);
    els = {};
    var search = h("input", { type: "search", class: "ds-input ds-grow", placeholder: "Search this kind of system", "aria-label": "Search other systems", value: state.q });
    search.addEventListener("input", function () { state.q = search.value; render(); });
    var severity = h("select", { class: "ds-select", "aria-label": "Severity of findings" }, SEVERITIES.map(function (s) {
      return h("option", { value: s, text: s === "ALL" ? "Every severity" : ui().humanStatus(s) });
    }));
    severity.value = state.severity;
    severity.addEventListener("change", function () { state.severity = severity.value; render(); });
    var menuList = h("div", { class: "ds-menu-pop__list" }, [
      menuItem("Refresh", function () { refresh(); }),
      menuItem("Export findings as SARIF", function () {
        var url = "/api/domains/sarif?project=" + encodeURIComponent(state.project);
        window.location.href = window.proxsynthApi ? window.proxsynthApi.appendKey(url) : url;
      }),
      menuItem("Check for old evidence", runPruneDryRun)
    ]);
    var menu = h("details", { class: "ds-menu-pop" }, [h("summary", { class: "ds-btn", text: "More" }), menuList]);
    menuList.addEventListener("click", function () { menu.open = false; });
    var showMap = h("button", { type: "button", class: "ds-btn", text: "Show map", onclick: function () { var a = ui().getApp(); if (a && a.openTargetMap) a.openTargetMap("structure"); } });

    els.tabs = h("div", { class: "ds-tabs", role: "tablist", "aria-label": "Kind of system" });
    els.busy = h("div", { class: "ds-loadbar" });
    els.body = h("div", { class: "ds-blocks", tabindex: "0", role: "region", "aria-label": "Other systems" });
    els.detail = h("section", { class: "ds-split__detail", "aria-label": "Detail" });
    els.root = h("div", { class: "ds-split", style: { height: "100%" } }, [
      h("section", { class: "ds-split__list" }, [
        els.tabs, h("div", { class: "ds-toolbar ds-toolbar--bar" }, [search, severity, h("div", { class: "ds-toolbar__end" }, [showMap, menu])]), els.busy, els.body
      ]),
      els.detail
    ]);
    els.root.style.setProperty("--split", "60%");
    els.root.addEventListener("keydown", function (ev) { if (ev.key === "Escape" && state.detail) { ev.stopPropagation(); closeDetail(); } });
    host.appendChild(els.root);
    return true;
  }
  function isOpen() { return Boolean(els.root && els.root.isConnected); }

  var timer = null;
  window.addEventListener("proxsynth-project-changed", function () { if (isOpen()) refresh(); });
  window.addEventListener("proxsynth-ws-message", function (ev) {
    var type = String((ev.detail && ev.detail.type) || "");
    if (!isOpen() || timer || !/FINDING|ENGAGEMENT|EVIDENCE|DOMAIN|ASSET/.test(type)) return;
    timer = setTimeout(function () { timer = null; if (isOpen()) refresh(); }, 1500);
  });

  window.proxsynthDomains = {
    open: function () { refresh(); },
    refresh: refresh,
    switchTab: switchTab,
    verificationBadge: verificationBadge,
    getProject: function () { return state.project; },
    setProject: function (project) { refresh(project); }
  };
})();
