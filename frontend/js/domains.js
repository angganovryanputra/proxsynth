/* Proxsynth Multi-Domain Console — Web / Network / AD / Mobile / Firmware / OT
 *
 * Vanilla JS, no build step, no external dependencies.
 * Self-mounts a floating "Domains" launcher in the bottom-right corner and opens
 * a wide modal console. All API data is rendered through DOM nodes + textContent
 * so untrusted values can never be interpreted as HTML.
 */
(function () {
  "use strict";

  if (window.__proxsynthDomainsLoaded) return;
  window.__proxsynthDomainsLoaded = true;

  var TABS = ["WEB", "NETWORK", "AD", "MOBILE", "FIRMWARE", "OT"];
  var SEVERITIES = ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
  var STYLE_ID = "pxd-styles";

  // Shared auth-aware fetch: uses Proxsynth API key helper when available so
  // every Multi-Domain Console REST call works with PROXSYNTH_API_KEY enabled.
  function psFetch(url, options) {
    if (window.proxsynthApi && typeof window.proxsynthApi.apiFetch === "function") {
      return window.proxsynthApi.apiFetch(url, options);
    }
    return fetch(url, options);
  }

  var state = {
    open: false,
    tab: "WEB",
    project: "",
    summary: null,
    summaryKey: "",
    summaryLoading: false,
    summaryError: null,
    summarySeq: 0,
    capsCache: {},
    capsLoading: {},
    capsErrors: {},
    capsEpoch: 0,
    filters: {},
    pruneHidden: false,
    pruneResult: null,
    pruneError: null,
    toolsBody: null,
    els: {}
  };

  /* ------------------------------------------------------------------ */
  /* DOM helpers (XSS-safe: createElement / textContent / createTextNode) */
  /* ------------------------------------------------------------------ */

  function appendChildren(node, children) {
    if (children === undefined || children === null) return;
    var list = Array.isArray(children) ? children : [children];
    for (var i = 0; i < list.length; i++) {
      var child = list[i];
      if (child === undefined || child === null || child === false) continue;
      if (Array.isArray(child)) {
        appendChildren(node, child);
      } else if (typeof child === "string" || typeof child === "number") {
        node.appendChild(document.createTextNode(String(child)));
      } else if (child.nodeType) {
        node.appendChild(child);
      }
    }
  }

  function h(tag, attrs, children) {
    var node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (key) {
        var val = attrs[key];
        if (val === undefined || val === null) return;
        if (key === "class") {
          node.className = String(val);
        } else if (key === "text") {
          node.textContent = String(val);
        } else if (key === "style" && typeof val === "object") {
          Object.assign(node.style, val);
        } else if (key === "dataset" && typeof val === "object") {
          Object.keys(val).forEach(function (dk) {
            node.dataset[dk] = String(val[dk]);
          });
        } else if (key.length > 2 && key.indexOf("on") === 0 && typeof val === "function") {
          node.addEventListener(key.slice(2), val);
        } else if (key === "disabled" || key === "checked" || key === "hidden" || key === "selected") {
          node[key] = Boolean(val);
        } else if (key === "value") {
          node.value = String(val);
        } else {
          node.setAttribute(key, String(val));
        }
      });
    }
    appendChildren(node, children);
    return node;
  }

  function clearNode(node) {
    if (!node) return;
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function badge(text, className, title) {
    return h("span", {
      class: className || "pxd-badge",
      title: title || null
    }, [String(text === undefined || text === null || text === "" ? "—" : text)]);
  }

  function severityBadge(sev) {
    var s = String(sev || "UNKNOWN").toUpperCase();
    var cls = "pxd-badge pxd-sev-info";
    if (s === "CRITICAL") cls = "pxd-badge pxd-sev-critical";
    else if (s === "HIGH") cls = "pxd-badge pxd-sev-high";
    else if (s === "MEDIUM") cls = "pxd-badge pxd-sev-medium";
    else if (s === "LOW") cls = "pxd-badge pxd-sev-low";
    return badge(s, cls, s);
  }

  function verificationBadge(status) {
    var raw = String(status || "UNKNOWN");
    var lower = raw.toLowerCase();
    var cls = "pxd-badge pxd-neutral";
    if (lower.indexOf("verif") !== -1 || lower.indexOf("confirm") !== -1) cls = "pxd-badge pxd-good";
    else if (lower.indexOf("unverif") !== -1 || lower.indexOf("reject") !== -1 || lower.indexOf("false") !== -1) cls = "pxd-badge pxd-warn";
    else if (lower.indexOf("potential") !== -1) cls = "pxd-badge pxd-warn";
    return badge(raw, cls, raw);
  }

  function statusBadge(status) {
    var raw = String(status || "unknown");
    var s = raw.toLowerCase();
    var cls = "pxd-badge pxd-neutral";
    if (s === "ready" || s === "ready_with_fallback") cls = "pxd-badge pxd-good";
    else if (s.indexOf("fallback") !== -1) cls = "pxd-badge pxd-warn";
    else if (s.indexOf("missing") !== -1 || s.indexOf("unavailable") !== -1 || s.indexOf("skipped") !== -1) cls = "pxd-badge pxd-bad";
    return badge(raw, cls, raw);
  }

  function extractionBadge(status) {
    var raw = String(status || "unknown");
    var s = raw.toLowerCase();
    var cls = "pxd-badge pxd-neutral";
    if (s.indexOf("extract") !== -1 || s === "done" || s === "complete" || s === "completed" || s === "ok") cls = "pxd-badge pxd-good";
    else if (s.indexOf("fail") !== -1 || s.indexOf("error") !== -1) cls = "pxd-badge pxd-bad";
    else if (s.indexOf("pending") !== -1 || s.indexOf("partial") !== -1) cls = "pxd-badge pxd-warn";
    return badge(raw, cls, raw);
  }

  /* ------------------------------------------------------------------ */
  /* Formatting helpers                                                  */
  /* ------------------------------------------------------------------ */

  function num(value) {
    var n = Number(value);
    return isFinite(n) ? n : 0;
  }

  function asText(value, fallback) {
    if (value === undefined || value === null || value === "") return fallback === undefined ? "—" : fallback;
    return String(value);
  }

  function shortText(value, maxLen) {
    var s = asText(value, "—");
    var limit = maxLen || 60;
    if (s.length <= limit) return s;
    return s.slice(0, Math.max(1, limit - 1)) + "…";
  }

  function shortCode(value, maxLen) {
    var s = asText(value, "—");
    var limit = maxLen || 14;
    if (s.length <= limit) return s;
    return s.slice(0, limit) + "…";
  }

  function truncatedSpan(value, maxLen) {
    var full = asText(value, "—");
    var limit = maxLen || 60;
    return h("span", { class: "pxd-truncate", title: full }, [shortText(full, limit)]);
  }

  function formatScalar(value) {
    if (value === undefined || value === null || value === "") return "—";
    if (typeof value === "object") {
      try { return JSON.stringify(value); } catch (e) { return String(value); }
    }
    return String(value);
  }

  function asList(value) {
    if (value === undefined || value === null || value === "") return "—";
    if (Array.isArray(value)) {
      if (!value.length) return "—";
      return value.map(formatScalar).join(", ");
    }
    if (typeof value === "string") {
      var t = value.trim();
      if (!t) return "—";
      if (t.charAt(0) === "[") {
        try {
          var arr = JSON.parse(t);
          if (Array.isArray(arr)) {
            return arr.length ? arr.map(formatScalar).join(", ") : "—";
          }
        } catch (e) { /* fall through as plain text */ }
      }
      if (t === "[]" || t === "{}") return "—";
      return value;
    }
    return formatScalar(value);
  }

  function summarizeJson(value, maxLen) {
    if (value === undefined || value === null || value === "") return "—";
    if (typeof value === "string") return value;
    try {
      var json = JSON.stringify(value);
      if (!json || json === "{}" || json === "[]") return "—";
      return truncatedSpan(json, maxLen || 90);
    } catch (e) {
      return String(value);
    }
  }

  function pickKey(obj, key) {
    if (!obj || typeof obj !== "object") return undefined;
    if (Object.prototype.hasOwnProperty.call(obj, key)) return obj[key];
    var lower = String(key).toLowerCase();
    var keys = Object.keys(obj);
    for (var i = 0; i < keys.length; i++) {
      if (keys[i].toLowerCase() === lower) return obj[keys[i]];
    }
    return undefined;
  }

  function platformForTab(tab) {
    return tab === "WEB" ? "all" : String(tab).toLowerCase();
  }

  /* ------------------------------------------------------------------ */
  /* Project + API helpers                                               */
  /* ------------------------------------------------------------------ */

  function normalizeProject(value) {
    var p = String(value === undefined || value === null ? "" : value).trim();
    if (!p || p.toLowerCase() === "all" || p === "*") return "all";
    return p;
  }

  function currentProject() {
    var p = "";
    try {
      var inst = window.proxsynthAppInstance;
      if (!inst && window.Alpine && typeof Alpine.$data === "function") {
        var root = document.querySelector('[x-data="proxsynthApp()"]');
        if (root) inst = Alpine.$data(root);
      }
      if (inst && typeof inst.selectedProject === "string") {
        p = inst.selectedProject;
      }
    } catch (e) { /* ignore */ }
    if (!p) {
      try { p = localStorage.getItem("proxsynth_selected_project") || ""; } catch (e) { /* ignore */ }
    }
    if (!p) {
      try {
        var sel = document.querySelector('select[aria-label="Target Project Scope Selector"]');
        if (sel && typeof sel.value === "string") p = sel.value;
      } catch (e) { /* ignore */ }
    }
    return normalizeProject(p || "all");
  }

  function httpError(res, label) {
    return res.text().then(function (txt) {
      var detail = "";
      if (txt) {
        try {
          var parsed = JSON.parse(txt);
          detail = parsed.detail || parsed.error || parsed.message || "";
          if (detail && typeof detail !== "string") detail = JSON.stringify(detail);
        } catch (e) {
          detail = txt.slice(0, 180);
        }
      }
      var msg = label + " (HTTP " + res.status + (detail ? ": " + detail : "") + ")";
      throw new Error(msg);
    });
  }

  function networkErrorMessage(err, label) {
    if (err && err.name === "TypeError") {
      return label + ": network error (" + (err.message || "request failed") + ")";
    }
    return (err && err.message) ? err.message : String(err);
  }

  function fetchSummary(project) {
    var q = encodeURIComponent(project);
    return psFetch("/api/domains/summary?project=" + q).then(function (res) {
      if (res.status === 404) {
        // Alias endpoint not available yet — fall back to latest campaign summary.
        return psFetch("/api/engagements/latest/domain-summary?project=" + q).then(function (res2) {
          if (!res2.ok) return httpError(res2, "Domain summary unavailable");
          return res2.json();
        });
      }
      if (!res.ok) return httpError(res, "Domain summary unavailable");
      return res.json();
    }).catch(function (err) {
      throw new Error(networkErrorMessage(err, "Failed to load domain summary"));
    });
  }

  function fetchCapabilities(project, platform) {
    var url = "/api/tools/capabilities?project=" + encodeURIComponent(project) +
      "&platform=" + encodeURIComponent(platform);
    return psFetch(url).then(function (res) {
      if (!res.ok) return httpError(res, "Capabilities unavailable");
      return res.json();
    }).catch(function (err) {
      throw new Error(networkErrorMessage(err, "Failed to load tools & worker"));
    });
  }

  /* ------------------------------------------------------------------ */
  /* Summary loading                                                     */
  /* ------------------------------------------------------------------ */

  function loadSummary(project) {
    var seq = ++state.summarySeq;
    state.summaryKey = project;
    state.summaryLoading = true;
    state.summaryError = null;
    fetchSummary(project).then(function (data) {
      if (seq !== state.summarySeq) return;
      state.summary = data && typeof data === "object" ? data : {};
      state.summaryLoading = false;
      state.summaryError = null;
      state.summaryKey = project;
      if (state.project === project) {
        renderTabs();
        renderContent();
      }
    }).catch(function (err) {
      if (seq !== state.summarySeq) return;
      state.summary = null;
      state.summaryLoading = false;
      state.summaryError = (err && err.message) ? err.message : String(err);
      if (state.project === project) {
        renderTabs();
        renderContent();
      }
    });
  }

  function currentCapsKey() {
    return state.project + "|" + platformForTab(state.tab);
  }

  function requestCapabilities(project, platform, force) {
    var key = project + "|" + platform;
    if (!force && (Object.prototype.hasOwnProperty.call(state.capsCache, key) ||
        state.capsLoading[key])) {
      paintTools();
      return;
    }
    var epoch = state.capsEpoch;
    state.capsLoading[key] = true;
    delete state.capsErrors[key];
    paintTools();
    fetchCapabilities(project, platform).then(function (data) {
      if (epoch !== state.capsEpoch) return;
      delete state.capsLoading[key];
      state.capsCache[key] = data && typeof data === "object" ? data : {};
      delete state.capsErrors[key];
      if (state.open && state.project === project && platformForTab(state.tab) === platform) {
        paintTools();
      }
    }).catch(function (err) {
      if (epoch !== state.capsEpoch) return;
      delete state.capsLoading[key];
      state.capsErrors[key] = (err && err.message) ? err.message : String(err);
      if (state.open && state.project === project && platformForTab(state.tab) === platform) {
        paintTools();
      }
    });
  }

  /* ------------------------------------------------------------------ */
  /* Table / section primitives                                          */
  /* ------------------------------------------------------------------ */

  function buildTable(headers, rows, emptyText) {
    if (!rows || !rows.length) {
      return h("div", { class: "pxd-empty" }, [emptyText || "No data"]);
    }
    var thead = h("thead", null, h("tr", null, headers.map(function (label) {
      return h("th", null, [String(label)]);
    })));
    var tbody = h("tbody");
    rows.forEach(function (cells) {
      var tr = h("tr");
      (cells || []).forEach(function (cell) {
        var td = h("td");
        if (cell === undefined || cell === null) td.textContent = "—";
        else if (cell.nodeType) td.appendChild(cell);
        else if (Array.isArray(cell)) appendChildren(td, cell);
        else td.textContent = String(cell);
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    });
    return h("div", { class: "pxd-table-wrap" }, [
      h("table", { class: "pxd-table" }, [thead, tbody])
    ]);
  }

  function section(title, subtitle, children) {
    return h("section", { class: "pxd-section" }, [
      h("div", { class: "pxd-section-head" }, [
        h("div", { class: "pxd-section-title" }, [String(title)]),
        subtitle ? h("div", { class: "pxd-section-sub" }, [String(subtitle)]) : null
      ]),
      children
    ]);
  }

  function subhead(text) {
    return h("div", { class: "pxd-subhead" }, [String(text)]);
  }

  function loadingBox(message) {
    return h("div", { class: "pxd-loading" }, [
      h("span", { class: "pxd-spinner" }),
      h("span", null, [String(message)])
    ]);
  }

  function errorBox(title, message, retryFn) {
    return h("div", { class: "pxd-errorbox" }, [
      h("div", { class: "pxd-error-title" }, [String(title)]),
      h("div", { class: "pxd-error-msg" }, [String(message || "Unknown error")]),
      typeof retryFn === "function"
        ? h("button", { type: "button", class: "pxd-btn pxd-btn-sm", onclick: retryFn }, ["Retry"])
        : null
    ]);
  }

  function statCard(label, value, tone) {
    return h("div", { class: "pxd-stat" + (tone ? " pxd-stat-" + tone : "") }, [
      h("div", { class: "pxd-stat-value" }, [String(value)]),
      h("div", { class: "pxd-stat-label" }, [String(label)])
    ]);
  }

  function statGrid(items) {
    return h("div", { class: "pxd-stat-grid" }, items.map(function (item) {
      return statCard(item.label, item.value, item.tone);
    }));
  }

  function kv(label, value) {
    return h("div", { class: "pxd-kv" }, [
      h("div", { class: "pxd-kv-label" }, [String(label)]),
      h("div", { class: "pxd-kv-value" }, [String(asText(value))])
    ]);
  }

  /* ------------------------------------------------------------------ */
  /* Coverage + findings                                                 */
  /* ------------------------------------------------------------------ */

  function progressBar(percent, tone) {
    var pct = Math.max(0, Math.min(100, Number(percent) || 0));
    var fill = h("div", { class: "pxd-progress-fill" + (tone ? " pxd-progress-" + tone : "") });
    fill.style.width = pct.toFixed(1) + "%";
    return h("div", { class: "pxd-progress" }, [fill]);
  }

  function buildCoverageSection(summary, tab) {
    var cov = summary.coverage || {};
    var byDomain = cov.by_domain || {};
    var dom = pickKey(byDomain, tab);
    var totalCells = num(cov.total_cells);
    var testedCells = num(cov.tested_cells);
    var overallPct = Number(cov.coverage_percentage);
    if (!isFinite(overallPct)) overallPct = totalCells ? (testedCells / totalCells * 100) : 0;
    overallPct = Math.max(0, Math.min(100, overallPct));

    var body = h("div", { class: "pxd-coverage-body" }, [
      h("div", { class: "pxd-coverage-overall" }, [
        h("div", { class: "pxd-coverage-line" }, [
          h("span", { class: "pxd-strong" }, ["Overall coverage"]),
          h("span", { class: "pxd-mono" }, [
            testedCells + "/" + totalCells + " cells · " + overallPct.toFixed(1) + "%"
          ])
        ]),
        progressBar(overallPct, overallPct >= 75 ? "good" : (overallPct >= 35 ? "warn" : "bad"))
      ])
    ]);

    if (dom) {
      var dTotal = num(dom.total);
      var dTested = num(dom.tested);
      var dPct = dTotal ? (dTested / dTotal * 100) : 0;
      body.appendChild(h("div", { class: "pxd-coverage-domain" }, [
        h("div", { class: "pxd-coverage-line" }, [
          h("span", { class: "pxd-strong" }, [tab + " coverage"]),
          h("span", { class: "pxd-mono" }, [
            dTested + "/" + dTotal + " cells · " + dPct.toFixed(1) + "%"
          ])
        ]),
        progressBar(dPct, dPct >= 75 ? "good" : (dPct >= 35 ? "warn" : "bad")),
        statGrid([
          { label: "Tested", value: dTested + "/" + dTotal, tone: "good" },
          { label: "Vulnerable", value: num(dom.vulnerable), tone: "bad" },
          { label: "Skipped (no tool)", value: num(dom.skipped_no_tool), tone: "warn" },
          { label: "Out of scope", value: num(dom.out_of_scope), tone: "muted" },
          { label: "Untested", value: num(dom.untested), tone: "warn" }
        ])
      ]));
    } else if (tab === "WEB") {
      body.appendChild(h("div", { class: "pxd-muted pxd-note" }, [
        "WEB findings are tracked as findings; no WEB-specific cells exist in the domain coverage matrix."
      ]));
    } else {
      body.appendChild(h("div", { class: "pxd-muted pxd-note" }, [
        "No coverage cells recorded for " + tab + " in this project yet."
      ]));
    }

    var block = pickKey(summary.by_platform, tab);
    var standards = block && block.standards ? " · Standards: " + block.standards : "";
    return section("Coverage", "Project '" + (summary.project || state.project) + "'" + standards, body);
  }

  function getFilter(tab) {
    if (!state.filters[tab]) state.filters[tab] = { q: "", sev: "ALL" };
    return state.filters[tab];
  }

  function filterFindings(findings, filter) {
    var q = String(filter.q || "").trim().toLowerCase();
    var sev = String(filter.sev || "ALL").toUpperCase();
    return findings.filter(function (item) {
      if (sev !== "ALL" && String(item.severity || "").toUpperCase() !== sev) return false;
      if (!q) return true;
      var hay = [
        item.id, item.title, item.category, item.verification_status,
        item.control_ref, item.mitre_attack_id, item.iec62443_ref,
        item.evidence_id, item.oracle_name, item.oracle_verdict
      ].join(" ").toLowerCase();
      return hay.indexOf(q) !== -1;
    });
  }

  function buildFindingsTable(findings) {
    var rows = findings.map(function (f) {
      var oracleBits = [];
      if (f.oracle_name && String(f.oracle_name).toUpperCase() !== "NONE") oracleBits.push(f.oracle_name);
      if (f.oracle_verdict) oracleBits.push(f.oracle_verdict);
      var titleCell = h("div", null, [
        h("div", { class: "pxd-strong" }, [asText(f.title)]),
        h("div", { class: "pxd-mini" }, [
          (f.id !== undefined && f.id !== null ? "#" + f.id : "") +
          (oracleBits.length ? " · oracle: " + oracleBits.join(" / ") : "")
        ])
      ]);
      var refs = [];
      if (f.control_ref) refs.push(f.control_ref);
      if (f.mitre_attack_id) refs.push("MITRE " + f.mitre_attack_id);
      if (f.iec62443_ref) refs.push("IEC " + f.iec62443_ref);
      var evidenceCell = f.evidence_id
        ? h("code", { class: "pxd-code", title: String(f.evidence_id) }, [shortCode(f.evidence_id, 12)])
        : "—";
      return [
        severityBadge(f.severity),
        titleCell,
        asText(f.category),
        verificationBadge(f.verification_status),
        refs.length ? refs.join(" · ") : "—",
        evidenceCell
      ];
    });
    return buildTable(
      ["Severity", "Title", "Category", "Verification", "Control / MITRE / IEC", "Evidence"],
      rows,
      "No findings."
    );
  }

  function buildFindingsSection(summary, tab) {
    var block = pickKey(summary.by_platform, tab) || {};
    var findings = Array.isArray(block.findings) ? block.findings : [];
    var standards = block.standards || "";
    var filter = getFilter(tab);
    var countEl = h("span", { class: "pxd-muted pxd-mono" });
    var tableHost = h("div");

    function paint() {
      var filtered = filterFindings(findings, filter);
      countEl.textContent = "Showing " + filtered.length + " of " + findings.length +
        (standards ? " · " + standards : "");
      clearNode(tableHost);
      if (!findings.length) {
        tableHost.appendChild(h("div", { class: "pxd-empty" }, [
          "No " + tab + " findings recorded for this project."
        ]));
        return;
      }
      if (!filtered.length) {
        tableHost.appendChild(h("div", { class: "pxd-empty" }, [
          "No findings match the current filter."
        ]));
        return;
      }
      tableHost.appendChild(buildFindingsTable(filtered));
    }

    var search = h("input", {
      type: "search",
      class: "pxd-input pxd-filter-search",
      placeholder: "Filter title, category, control, evidence…",
      "aria-label": "Filter findings text"
    });
    search.value = filter.q || "";
    search.addEventListener("input", function () {
      filter.q = search.value;
      paint();
    });

    var sevSelect = h("select", {
      class: "pxd-select",
      "aria-label": "Filter findings by severity"
    }, SEVERITIES.map(function (sev) {
      return h("option", { value: sev }, [sev]);
    }));
    sevSelect.value = filter.sev || "ALL";
    sevSelect.addEventListener("change", function () {
      filter.sev = sevSelect.value;
      paint();
    });

    var resetBtn = h("button", {
      type: "button",
      class: "pxd-btn pxd-btn-sm",
      onclick: function () {
        filter.q = "";
        filter.sev = "ALL";
        search.value = "";
        sevSelect.value = "ALL";
        paint();
      }
    }, ["Reset"]);

    var controls = h("div", { class: "pxd-filter-row" }, [
      search, sevSelect, resetBtn, countEl
    ]);

    var body = h("div", null, [controls, tableHost]);
    paint();
    return section("Findings", null, body);
  }

  /* ------------------------------------------------------------------ */
  /* Platform-specific blocks                                            */
  /* ------------------------------------------------------------------ */

  function buildAdBlock(ad) {
    if (!ad) {
      return section("Active Directory", "MITRE ATT&CK", [
        h("div", { class: "pxd-empty" }, ["No Active Directory graph data recorded yet."])
      ]);
    }
    var templates = Array.isArray(ad.templates) ? ad.templates : [];
    var paths = Array.isArray(ad.attack_paths) ? ad.attack_paths : [];
    var body = h("div", null, [
      statGrid([
        { label: "Objects", value: num(ad.objects), tone: "neutral" },
        { label: "Edges", value: num(ad.edges), tone: "neutral" },
        { label: "Certificate templates", value: templates.length, tone: "warn" },
        { label: "Abuse paths", value: paths.length, tone: "bad" }
      ]),
      h("div", { class: "pxd-mapping-line" }, [
        "Mapping: " + asText(ad.mitre_mapping, "MITRE ATT&CK")
      ]),
      subhead("Certificate templates"),
      buildTable(
        ["Template", "ESC flags"],
        templates.map(function (t) {
          return [asText(t.name), asList(t.esc_flags)];
        }),
        "No certificate templates recorded."
      ),
      subhead("Attack paths (abuse edges)"),
      buildTable(
        ["Source (src)", "Target (dst)", "Relation", "Metadata"],
        paths.map(function (p) {
          return [
            asText(p.src),
            asText(p.dst),
            badge(asText(p.relation), "pxd-badge pxd-bad"),
            summarizeJson(p.metadata, 90)
          ];
        }),
        "No abuse paths recorded."
      )
    ]);
    return section("Active Directory", asText(ad.mitre_mapping, "MITRE ATT&CK"), body);
  }

  function boolBadge(label, value) {
    var on = Boolean(value);
    return badge(label + ": " + (on ? "yes" : "no"), on ? "pxd-badge pxd-bad" : "pxd-badge pxd-good");
  }

  function buildMobileBlock(mobile) {
    if (!mobile) {
      return section("Mobile", "OWASP MASVS / MSTG", [
        h("div", { class: "pxd-empty" }, ["No mobile application data recorded yet."])
      ]);
    }
    var apps = Array.isArray(mobile.apps) ? mobile.apps : [];
    var rows = apps.map(function (app) {
      var labelBits = asText(app.app_label, "");
      var pkgCell = h("div", null, [
        h("div", { class: "pxd-strong pxd-mono" }, [asText(app.package)]),
        labelBits ? h("div", { class: "pxd-mini" }, [labelBits]) : null
      ]);
      var flags = h("div", { class: "pxd-badges" }, [
        boolBadge("debuggable", app.debuggable),
        boolBadge("allow_backup", app.allow_backup),
        boolBadge("uses_cleartext", app.uses_cleartext)
      ]);
      var sha = app.sha256
        ? h("code", { class: "pxd-code", title: String(app.sha256) }, [shortCode(app.sha256, 12)])
        : "—";
      return [
        pkgCell,
        asText(app.version),
        asText(app.platform),
        flags,
        sha
      ];
    });
    var body = h("div", null, [
      statGrid([
        { label: "Apps", value: apps.length, tone: "neutral" },
        { label: "Components", value: num(mobile.components), tone: "warn" }
      ]),
      h("div", { class: "pxd-mapping-line" }, [
        "Mapping: " + asText(mobile.masvs_mapping, "OWASP MASVS/MSTG")
      ]),
      subhead("Applications"),
      buildTable(
        ["Package / App", "Version", "Platform", "Security flags", "SHA-256"],
        rows,
        "No mobile apps recorded."
      )
    ]);
    return section("Mobile", "OWASP MASVS / MSTG", body);
  }

  function buildFirmwareBlock(fw) {
    if (!fw) {
      return section("Firmware", "CWE / CycloneDX SBOM", [
        h("div", { class: "pxd-empty" }, ["No firmware image data recorded yet."])
      ]);
    }
    var images = Array.isArray(fw.images) ? fw.images : [];
    var vulns = Array.isArray(fw.vulnerabilities) ? fw.vulnerabilities : [];
    var cyclonedx = fw.cyclonedx || null;
    var cdxComponents = cyclonedx && Array.isArray(cyclonedx.components) ? cyclonedx.components.length : 0;

    var imageRows = images.map(function (img) {
      var sha = img.sha256
        ? h("code", { class: "pxd-code", title: String(img.sha256) }, [shortCode(img.sha256, 12)])
        : "—";
      var vendorBits = [img.vendor, img.model, img.version].filter(function (x) {
        return x !== undefined && x !== null && String(x) !== "";
      }).join(" / ");
      return [
        asText(img.filename),
        sha,
        asText(img.format),
        extractionBadge(img.extraction_status),
        vendorBits || "—"
      ];
    });

    var vulnRows = vulns.map(function (v) {
      return [
        h("code", { class: "pxd-code" }, [asText(v.cve_id)]),
        asText(v.component_name || v.component),
        severityBadge(v.severity),
        asText(v.source)
      ];
    });

    var cdxText;
    if (cyclonedx) {
      cdxText = "CycloneDX " + asText(cyclonedx.bomFormat, "SBOM") +
        (cyclonedx.specVersion ? " " + cyclonedx.specVersion : "") +
        " · " + cdxComponents + " component" + (cdxComponents === 1 ? "" : "s");
    } else {
      cdxText = "No CycloneDX SBOM generated.";
    }

    var body = h("div", null, [
      statGrid([
        { label: "Images", value: images.length, tone: "neutral" },
        { label: "Components", value: num(fw.components), tone: "neutral" },
        { label: "CVEs", value: vulns.length, tone: "bad" },
        { label: "Secrets", value: num(fw.secrets), tone: "bad" }
      ]),
      subhead("Images"),
      buildTable(
        ["Filename", "SHA-256", "Format", "Extraction status", "Vendor / Model / Version"],
        imageRows,
        "No firmware images recorded."
      ),
      subhead("Vulnerabilities"),
      buildTable(
        ["CVE", "Component", "Severity", "Source"],
        vulnRows,
        "No firmware vulnerabilities recorded."
      ),
      subhead("CycloneDX SBOM"),
      h("div", { class: "pxd-info-line" }, [cdxText])
    ]);
    return section("Firmware", "CWE / CycloneDX SBOM", body);
  }

  function buildOtBlock(ot) {
    if (!ot) {
      return section("OT / ICS", "IEC 62443 / Purdue", [
        h("div", { class: "pxd-empty" }, ["No OT / ICS device data recorded yet."])
      ]);
    }
    var devices = Array.isArray(ot.devices) ? ot.devices : [];
    var flows = Array.isArray(ot.flows) ? ot.flows : [];
    var purdue = ot.purdue || {};
    var purdueKeys = Object.keys(purdue);

    var purdueChips = h("div", { class: "pxd-chip-row" }, purdueKeys.length
      ? purdueKeys.map(function (level) {
          return h("div", { class: "pxd-chip" }, [
            h("span", { class: "pxd-chip-label" }, ["Level " + level]),
            h("span", { class: "pxd-chip-value" }, [String(purdue[level])])
          ]);
        })
      : [h("span", { class: "pxd-muted" }, ["No Purdue levels recorded."])]);

    var deviceRows = devices.map(function (d) {
      var firmware = asText(d.firmware_version);
      return [
        h("code", { class: "pxd-code" }, [asText(d.ip)]),
        asText(d.vendor),
        asText(d.model),
        firmware,
        badge(asText(d.purdue_level), "pxd-badge pxd-neutral"),
        asList(d.protocols)
      ];
    });

    var flowRows = flows.map(function (f) {
      var anomaly = f.anomaly
        ? badge(String(f.anomaly), "pxd-badge pxd-bad")
        : "—";
      return [
        asText(f.src),
        asText(f.dst),
        asText(f.protocol),
        asList(f.function_codes),
        num(f.packet_count),
        anomaly
      ];
    });

    var body = h("div", null, [
      statGrid([
        { label: "Devices", value: devices.length, tone: "neutral" },
        { label: "Flows", value: flows.length, tone: "neutral" },
        { label: "Purdue levels", value: purdueKeys.length, tone: "warn" }
      ]),
      h("div", { class: "pxd-mapping-line" }, [
        "Mapping: " + asText(ot.iec62443_mapping, "IEC 62443 / Purdue")
      ]),
      subhead("Purdue model distribution"),
      purdueChips,
      subhead("Devices"),
      buildTable(
        ["IP", "Vendor", "Model", "Firmware", "Purdue level", "Protocols"],
        deviceRows,
        "No OT devices recorded."
      ),
      subhead("Flows"),
      buildTable(
        ["Source", "Destination", "Protocol", "Function codes", "Frames", "Anomaly"],
        flowRows,
        "No OT flows recorded."
      )
    ]);
    return section("OT / ICS", "IEC 62443 / Purdue", body);
  }

  function buildNetworkBlock(network) {
    if (!network) {
      return section("Network", "CWE", [
        h("div", { class: "pxd-empty" }, ["No network service data recorded yet."])
      ]);
    }
    var services = Array.isArray(network.services) ? network.services : [];
    var rows = services.map(function (s) {
      var banner = s.banner
        ? h("span", { class: "pxd-truncate", title: String(s.banner) }, [shortText(s.banner, 80)])
        : "—";
      var proto = asText(s.protocol || s.transport, "tcp");
      var productBits = [s.product, s.version].filter(function (x) {
        return x !== undefined && x !== null && String(x) !== "";
      }).join(" ");
      var stateRaw = asText(s.state, "unknown");
      var stateLower = stateRaw.toLowerCase();
      var stateCls = "pxd-badge pxd-neutral";
      if (stateLower === "open" || stateLower === "filtered") stateCls = "pxd-badge pxd-good";
      else if (stateLower === "closed") stateCls = "pxd-badge pxd-badge-muted";
      return [
        h("code", { class: "pxd-code" }, [asText(s.port)]),
        proto,
        asText(s.service_name),
        banner,
        badge(stateRaw, stateCls),
        productBits || "—"
      ];
    });
    var body = h("div", null, [
      h("div", { class: "pxd-mapping-line" }, [
        "Mapping: " + asText(network.cwe_mapping, "CWE")
      ]),
      subhead("Services (" + services.length + ")"),
      buildTable(
        ["Port", "Protocol", "Service", "Banner", "State", "Product / Version"],
        rows,
        "No network services recorded."
      )
    ]);
    return section("Network", "CWE", body);
  }

  /* ------------------------------------------------------------------ */
  /* Tools & Worker panel                                                */
  /* ------------------------------------------------------------------ */

  function paintTools() {
    var body = state.toolsBody;
    if (!body) return;
    var content = state.els.content;
    if (content && !content.contains(body)) return;
    clearNode(body);

    var key = currentCapsKey();
    if (state.capsErrors[key]) {
      body.appendChild(h("div", { class: "pxd-error" }, [
        "Tools & worker status unavailable: " + state.capsErrors[key]
      ]));
      return;
    }
    if (!Object.prototype.hasOwnProperty.call(state.capsCache, key)) {
      body.appendChild(h("div", { class: "pxd-muted" }, ["Loading tools & worker status…"]));
      return;
    }

    var caps = state.capsCache[key] || {};
    var worker = caps.worker || {};
    var running = Boolean(worker.container_running);

    var workerCard = h("div", { class: "pxd-worker-card" }, [
      h("div", { class: "pxd-worker-head" }, [
        h("span", { class: "pxd-subhead" }, ["Worker"]),
        badge(running ? "container running" : "container not running",
          running ? "pxd-badge pxd-good" : "pxd-badge pxd-warn")
      ]),
      h("div", { class: "pxd-kv-grid" }, [
        kv("Provider", worker.provider || "unknown"),
        kv("Container", worker.container || "—"),
        kv("Docker CLI", worker.docker_cli ? "available" : "unavailable"),
        kv("Workdir", worker.workdir || "—"),
        kv("Worker evidence root", worker.worker_evidence_root || "—"),
        kv("Host evidence root", worker.host_evidence_root || "—")
      ])
    ]);
    body.appendChild(workerCard);

    var statuses = caps.statuses || {};
    var ids = Object.keys(statuses).sort();
    var ready = 0;
    ids.forEach(function (id) {
      var st = statuses[id] || {};
      if (String(st.status || "").toLowerCase() === "ready") ready++;
    });
    var total = (caps.total !== undefined && caps.total !== null) ? caps.total : ids.length;
    body.appendChild(h("div", { class: "pxd-tools-summary" }, [
      "Platform: " + platformForTab(state.tab) + " · " + ready + "/" + total + " capabilities ready"
    ]));

    var rows = ids.map(function (id) {
      var st = statuses[id] || {};
      return [
        h("code", { class: "pxd-code" }, [id]),
        statusBadge(st.status || "unknown"),
        st.version ? String(st.version) : "—",
        st.source ? String(st.source) : "—",
        st.binary ? String(st.binary) : "—"
      ];
    });
    body.appendChild(buildTable(
      ["Capability", "Status", "Version", "Source", "Binary"],
      rows,
      "No capability records returned for this platform."
    ));
  }

  /* ------------------------------------------------------------------ */
  /* Evidence prune (dry-run only)                                       */
  /* ------------------------------------------------------------------ */

  function renderPruneOutput(output) {
    if (!output) return;
    clearNode(output);
    if (state.pruneError) {
      output.appendChild(h("div", { class: "pxd-error" }, [
        "Prune request failed: " + state.pruneError
      ]));
    }
    if (state.pruneResult) {
      var pretty = "";
      try { pretty = JSON.stringify(state.pruneResult, null, 2); }
      catch (e) { pretty = String(state.pruneResult); }
      output.appendChild(h("div", { class: "pxd-subhead" }, ["Dry-run result"]));
      output.appendChild(h("pre", { class: "pxd-pre" }, [pretty]));
    }
  }

  function runPruneDryRun(btn, output) {
    if (btn) btn.disabled = true;
    state.pruneError = null;
    state.pruneResult = null;
    if (output) {
      clearNode(output);
      output.appendChild(h("div", { class: "pxd-muted" }, ["Running dry-run…"]));
    }
    var url = "/api/evidence/prune?project=" + encodeURIComponent(state.project) + "&dry_run=true";
    psFetch(url, { method: "POST" }).then(function (res) {
      if (res.status === 404 || res.status === 405) {
        state.pruneHidden = true;
        var sec = output && output.parentNode;
        if (sec && sec.parentNode) sec.parentNode.removeChild(sec);
        return null;
      }
      if (!res.ok) return httpError(res, "Evidence prune failed");
      return res.json();
    }).then(function (data) {
      if (data === null) return;
      state.pruneResult = data;
      renderPruneOutput(output);
    }).catch(function (err) {
      state.pruneError = networkErrorMessage(err, "Evidence prune failed");
      renderPruneOutput(output);
    }).then(function () {
      if (btn) btn.disabled = false;
    });
  }

  function buildPruneSection() {
    var output = h("div", { class: "pxd-prune-output" });
    var btn = h("button", {
      type: "button",
      class: "pxd-btn pxd-btn-warn",
      onclick: function () { runPruneDryRun(btn, output); }
    }, ["Prune evidence"]);
    renderPruneOutput(output);
    return h("section", { class: "pxd-section pxd-prune-section" }, [
      h("div", { class: "pxd-section-head" }, [
        h("div", { class: "pxd-section-title" }, ["Evidence Maintenance"]),
        h("div", { class: "pxd-section-sub" }, ["POST /api/evidence/prune?dry_run=true"])
      ]),
      h("div", { class: "pxd-prune-row" }, [
        btn,
        h("span", { class: "pxd-muted" }, ["Dry-run only; nothing is deleted."])
      ]),
      output
    ]);
  }

  /* ------------------------------------------------------------------ */
  /* Content rendering                                                   */
  /* ------------------------------------------------------------------ */

  function renderTabs() {
    var bar = state.els.tabs;
    if (!bar) return;
    clearNode(bar);
    var summary = state.summary;
    TABS.forEach(function (tab) {
      var count = null;
      if (summary) {
        var block = pickKey(summary.by_platform, tab);
        if (block && block.count !== undefined && block.count !== null) count = block.count;
      }
      var isActive = state.tab === tab;
      var btn = h("button", {
        type: "button",
        role: "tab",
        class: "pxd-tab" + (isActive ? " is-active" : ""),
        "aria-selected": isActive ? "true" : "false",
        onclick: function () { switchTab(tab); }
      }, [
        h("span", null, [tab]),
        count !== null ? h("span", { class: "pxd-tab-count" }, [String(count)]) : null
      ]);
      bar.appendChild(btn);
    });
  }

  function appendSummary(container, summary) {
    container.appendChild(buildCoverageSection(summary, state.tab));
    container.appendChild(buildFindingsSection(summary, state.tab));
    if (state.tab === "AD") container.appendChild(buildAdBlock(summary.ad));
    else if (state.tab === "MOBILE") container.appendChild(buildMobileBlock(summary.mobile));
    else if (state.tab === "FIRMWARE") container.appendChild(buildFirmwareBlock(summary.firmware));
    else if (state.tab === "OT") container.appendChild(buildOtBlock(summary.ot));
    else if (state.tab === "NETWORK") container.appendChild(buildNetworkBlock(summary.network));
  }

  function renderContent() {
    var content = state.els.content;
    if (!content) return;
    clearNode(content);

    var summaryLoaded = state.summary && state.summaryKey === state.project && !state.summaryError;
    if (state.summaryError) {
      content.appendChild(errorBox(
        "Failed to load domain summary",
        state.summaryError,
        function () {
          state.summaryError = null;
          state.summaryLoading = true;
          renderContent();
          loadSummary(state.project);
        }
      ));
    } else if (!summaryLoaded || state.summaryLoading) {
      content.appendChild(loadingBox("Loading domain summary for project '" + state.project + "'…"));
    } else {
      appendSummary(content, state.summary);
    }

    var toolsBody = h("div", { class: "pxd-tools-body" });
    content.appendChild(h("section", { class: "pxd-section pxd-tools-section" }, [
      h("div", { class: "pxd-section-head" }, [
        h("div", { class: "pxd-section-title" }, ["Tools & Worker"]),
        h("div", { class: "pxd-section-sub" }, [
          "Capabilities for platform '" + platformForTab(state.tab) + "' · read-only"
        ])
      ]),
      toolsBody
    ]));
    state.toolsBody = toolsBody;
    paintTools();

    if (!state.pruneHidden) content.appendChild(buildPruneSection());
  }

  /* ------------------------------------------------------------------ */
  /* Actions                                                             */
  /* ------------------------------------------------------------------ */

  function refreshAll(explicitProject) {
    var input = state.els.projectInput;
    var raw = explicitProject !== undefined
      ? explicitProject
      : (input ? input.value : currentProject());
    var project = normalizeProject(raw);
    state.project = project;
    if (input) input.value = project;
    state.summary = null;
    state.summaryKey = project;
    state.summaryLoading = true;
    state.summaryError = null;
    state.capsCache = {};
    state.capsLoading = {};
    state.capsErrors = {};
    state.capsEpoch += 1;
    state.pruneError = null;
    state.pruneResult = null;
    state.toolsBody = null;
    renderTabs();
    renderContent();
    loadSummary(project);
    requestCapabilities(project, platformForTab(state.tab), true);
  }

  function switchTab(tab) {
    if (TABS.indexOf(tab) === -1) return;
    state.tab = tab;
    renderTabs();
    renderContent();
    requestCapabilities(state.project, platformForTab(tab), false);
  }

  function mountInlinePanel() {
    var host = document.getElementById("domainsWorkspaceMount");
    if (!host || !state.els.panel) return false;
    if (state.els.panel.parentNode !== host) host.appendChild(state.els.panel);
    state.els.panel.classList.add("is-inline");
    state.els.panel.style.display = "flex";
    state.els.inlineMode = true;
    state.els.explicitModal = false;
    return true;
  }

  var inlineWaitTimer = null;

  function openPanel() {
    // Default path: render inline inside #main-content workspace pane.
    state.open = true;
    if (state.els.projectInput) state.els.projectInput.value = currentProject();
    if (mountInlinePanel()) {
      if (inlineWaitTimer) { inlineWaitTimer = null; }
      refreshAll(currentProject());
      return;
    }
    // The Alpine x-if mount may not exist for a tick after switching tabs; retry
    // briefly instead of falling back to a floating modal overlay.
    if (inlineWaitTimer) return;
    var tries = 0;
    inlineWaitTimer = true;
    (function waitForMount() {
      if (!inlineWaitTimer) return;
      tries += 1;
      if (document.hidden) {
        setTimeout(waitForMount, 120);
        return;
      }
      if (mountInlinePanel()) {
        inlineWaitTimer = null;
        const proj = state.els.projectInput ? state.els.projectInput.value : currentProject();
        refreshAll(proj || currentProject());
      } else if (tries > 40) {
        inlineWaitTimer = null;
      } else {
        setTimeout(waitForMount, 40);
      }
    })();
  }

  // Explicit modal overlay mode (only when triggered via window.proxsynthDomains.openModal()).
  function openModal() {
    state.open = true;
    state.els.explicitModal = true;
    state.els.inlineMode = false;
    if (inlineWaitTimer) { inlineWaitTimer = null; }
    if (state.els.panel) {
      state.els.panel.classList.remove("is-inline");
      state.els.panel.style.display = "flex";
      if (state.els.overlay && state.els.panel.parentNode !== state.els.overlay) state.els.overlay.appendChild(state.els.panel);
    }
    if (state.els.overlay) {
      if (!state.els.overlay.parentNode) document.body.appendChild(state.els.overlay);
      state.els.overlay.classList.add("is-open");
    }
    if (state.els.projectInput) state.els.projectInput.value = currentProject();
    refreshAll(currentProject());
  }

  function closePanel() {
    if (!state.open) return;
    state.open = false;
    if (inlineWaitTimer) { inlineWaitTimer = null; }
    if (state.els.overlay) state.els.overlay.classList.remove("is-open");
    if (state.els.inlineMode) {
      if (state.els.panel) state.els.panel.style.display = "none";
      try {
        var inst = window.proxsynthAppInstance || (window.Alpine && window.Alpine.$data ? window.Alpine.$data(document.querySelector('[x-data="proxsynthApp()"]')) : null);
        if (inst && inst.currentAppTab === "domains") inst.currentAppTab = "attack_surface";
      } catch (e) { /* ignore */ }
    }
  }

  function refresh(explicitProject) {
    if (explicitProject !== undefined && state.els.projectInput) {
      state.els.projectInput.value = normalizeProject(explicitProject);
    } else if (state.els.projectInput) {
      state.els.projectInput.value = currentProject();
    }
    if (!state.open) {
      openPanel();
      return;
    }
    refreshAll(explicitProject !== undefined ? explicitProject : currentProject());
  }

  /* ------------------------------------------------------------------ */
  /* Styles                                                              */
  /* ------------------------------------------------------------------ */

  function ensureStyle() {
    if (document.getElementById(STYLE_ID)) return;
    var css = [
      ".pxd-launcher{position:fixed;right:18px;bottom:18px;z-index:9990;display:inline-flex;align-items:center;gap:8px;border:1px solid #155e75;background:linear-gradient(135deg,#083344,#0e7490);color:#ecfeff;font:600 12px/1 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;letter-spacing:.06em;text-transform:uppercase;padding:11px 16px;border-radius:999px;cursor:pointer;box-shadow:0 10px 28px rgba(6,182,212,.28),0 4px 12px rgba(0,0,0,.45);transition:transform 90ms ease,box-shadow 150ms ease,opacity 150ms ease}",
      ".pxd-launcher:hover{box-shadow:0 12px 34px rgba(6,182,212,.42),0 4px 12px rgba(0,0,0,.5)}",
      ".pxd-launcher:active{transform:scale(.96)}",
      ".pxd-launcher.is-hidden{opacity:0;pointer-events:none}",
      ".pxd-panel.is-inline{width:100%;height:100%;max-height:100%;border:0;border-radius:0;box-shadow:none}",
      ".pxd-overlay.is-inline{display:none}",
      ".pxd-overlay{position:fixed;top:0;right:0;bottom:0;left:0;z-index:9998;display:none;align-items:center;justify-content:center;padding:16px;background:rgba(2,6,23,.74);box-sizing:border-box}",
      ".pxd-overlay.is-open{display:flex}",
      ".pxd-panel{width:min(1100px,96vw);height:85vh;max-height:85vh;display:flex;flex-direction:column;background:var(--ds-void, #0b1220);color:var(--ds-ink, #e2e8f0);border:1px solid var(--ds-line, #1e293b);border-radius:14px;box-shadow:0 24px 70px rgba(0,0,0,.65),0 0 0 1px rgba(34,211,238,.08) inset;font-family:ui-sans-serif,system-ui,-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:12px;overflow:hidden}",
      ".pxd-panel *{box-sizing:border-box}",
      ".pxd-header{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;padding:12px 14px;background:var(--ds-raised, #0f172a);border-bottom:1px solid var(--ds-line, #1e293b);flex:0 0 auto}",
      ".pxd-title-wrap{min-width:180px}",
      ".pxd-title{font-size:15px;font-weight:700;letter-spacing:.01em;color:#f1f5f9;display:flex;align-items:center;gap:8px}",
      ".pxd-title:before{content:'';width:8px;height:8px;border-radius:999px;background:var(--ds-signal, #22d3ee);box-shadow:0 0 10px rgba(34,211,238,.8)}",
      ".pxd-subtitle{font-size:10px;color:var(--ds-ink-dim, #94a3b8);margin-top:3px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;letter-spacing:.04em}",
      ".pxd-header-controls{display:flex;align-items:center;gap:6px;flex-wrap:wrap}",
      ".pxd-project-label{font-size:10px;color:var(--ds-ink-dim, #94a3b8);text-transform:uppercase;letter-spacing:.08em;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}",
      ".pxd-input,.pxd-select{background:var(--ds-sunken, #020617);border:1px solid var(--ds-line-strong, #334155);border-radius:7px;color:var(--ds-ink, #e2e8f0);font:12px/1.2 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;padding:7px 9px;outline:none;min-width:0}",
      ".pxd-input:focus,.pxd-select:focus{border-color:var(--ds-signal, #22d3ee);box-shadow:0 0 0 2px rgba(34,211,238,.15)}",
      "#pxd-project-input{width:150px}",
      ".pxd-btn{background:var(--ds-raised, #111827);border:1px solid var(--ds-line-strong, #334155);border-radius:7px;color:var(--ds-ink, #cbd5e1);font:600 11px/1 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;padding:7px 11px;cursor:pointer;transition:background-color 120ms ease,border-color 120ms ease,transform 75ms ease}",
      ".pxd-btn:hover{background:var(--ds-line, #1e293b);border-color:#475569;color:#f1f5f9}",
      ".pxd-btn:active{transform:scale(.96)}",
      ".pxd-btn:disabled{opacity:.5;cursor:not-allowed;transform:none}",
      ".pxd-btn-accent{background:#083344;border-color:#0e7490;color:#a5f3fc}",
      ".pxd-btn-accent:hover{background:#0e7490;border-color:var(--ds-signal, #22d3ee);color:#ecfeff}",
      ".pxd-btn-warn{background:#451a03;border-color:#92400e;color:#fcd34d}",
      ".pxd-btn-warn:hover{background:#78350f;border-color:#f59e0b;color:#fef3c7}",
      ".pxd-btn-sm{padding:5px 8px;font-size:10px}",
      ".pxd-tabs{display:flex;gap:4px;padding:8px 14px 0;background:var(--ds-void, #0b1220);border-bottom:1px solid var(--ds-line, #1e293b);overflow-x:auto;flex:0 0 auto}",
      ".pxd-tab{appearance:none;background:transparent;border:1px solid transparent;border-bottom:none;border-radius:8px 8px 0 0;color:var(--ds-ink-dim, #94a3b8);font:600 11px/1 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;letter-spacing:.04em;padding:9px 12px;cursor:pointer;display:inline-flex;align-items:center;gap:6px;white-space:nowrap;transition:color 120ms ease,background-color 120ms ease}",
      ".pxd-tab:hover{color:var(--ds-ink, #e2e8f0);background:var(--ds-raised, #111827)}",
      ".pxd-tab.is-active{color:var(--ds-signal, #67e8f9);background:var(--ds-raised, #0f172a);border-color:var(--ds-line, #1e293b);box-shadow:inset 0 2px 0 var(--ds-signal, #22d3ee)}",
      ".pxd-tab-count{background:var(--ds-line, #1e293b);color:var(--ds-ink, #cbd5e1);border-radius:999px;padding:2px 6px;font-size:9px;font-variant-numeric:tabular-nums}",
      ".pxd-tab.is-active .pxd-tab-count{background:#164e63;color:#cffafe}",
      ".pxd-content{flex:1 1 auto;min-height:0;overflow-y:auto;padding:14px;display:flex;flex-direction:column;gap:12px;background:radial-gradient(1200px 300px at 20% -10%,rgba(14,116,144,.12),transparent 60%),var(--ds-void, #0b1220)}",
      ".pxd-content::-webkit-scrollbar{width:8px;height:8px}",
      ".pxd-content::-webkit-scrollbar-thumb{background:var(--ds-line, #1e293b);border-radius:999px}",
      ".pxd-section{border:1px solid var(--ds-line, #1e293b);background:var(--ds-raised, #0f172a);border-radius:11px;padding:12px;min-width:0}",
      ".pxd-section-head{display:flex;align-items:baseline;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:10px}",
      ".pxd-section-title{font-size:13px;font-weight:700;color:#f1f5f9;letter-spacing:.01em}",
      ".pxd-section-sub{font-size:10px;color:var(--ds-ink-dim, #94a3b8);font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}",
      ".pxd-subhead{font-size:11px;font-weight:700;color:var(--ds-ink, #cbd5e1);text-transform:uppercase;letter-spacing:.08em;margin:12px 0 7px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}",
      ".pxd-subhead:first-child{margin-top:0}",
      ".pxd-strong{font-weight:600;color:#f1f5f9}",
      ".pxd-mini{font-size:10px;color:var(--ds-ink-mute, #64748b);margin-top:2px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}",
      ".pxd-muted{color:var(--ds-ink-dim, #94a3b8)}",
      ".pxd-note{margin-top:8px;font-size:11px}",
      ".pxd-mono,.pxd-code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-variant-numeric:tabular-nums}",
      ".pxd-code{font-size:11px;color:#a5f3fc;background:#082f49;border:1px solid #164e63;border-radius:5px;padding:2px 5px;white-space:nowrap}",
      ".pxd-truncate{display:inline-block;max-width:100%;overflow:hidden;text-overflow:ellipsis;vertical-align:bottom}",
      ".pxd-empty{border:1px dashed var(--ds-line-strong, #334155);border-radius:8px;padding:14px;text-align:center;color:var(--ds-ink-mute, #64748b);font-size:11px}",
      ".pxd-loading{display:flex;align-items:center;gap:9px;color:var(--ds-ink-dim, #94a3b8);padding:16px;border:1px solid var(--ds-line, #1e293b);background:var(--ds-raised, #0f172a);border-radius:11px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11px}",
      ".pxd-spinner{width:12px;height:12px;border-radius:999px;border:2px solid #164e63;border-top-color:var(--ds-signal, #22d3ee);animation:pxd-spin 800ms linear infinite;flex:0 0 auto}",
      "@keyframes pxd-spin{to{transform:rotate(360deg)}}",
      ".pxd-errorbox{border:1px solid #7f1d1d;background:#1c0a0a;border-radius:10px;padding:12px;display:flex;flex-direction:column;gap:6px;align-items:flex-start}",
      ".pxd-error-title{font-weight:700;color:#fca5a5}",
      ".pxd-error-msg{color:#fecaca;font-size:11px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;word-break:break-word}",
      ".pxd-error{color:#fca5a5;font-size:11px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;word-break:break-word}",
      ".pxd-stat-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(112px,1fr));gap:7px;margin:8px 0}",
      ".pxd-stat{border:1px solid var(--ds-line, #1e293b);background:var(--ds-void, #0b1220);border-radius:9px;padding:9px 10px;min-width:0}",
      ".pxd-stat-value{font-size:16px;font-weight:700;color:#f1f5f9;font-variant-numeric:tabular-nums;line-height:1.1}",
      ".pxd-stat-label{font-size:9px;color:var(--ds-ink-dim, #94a3b8);text-transform:uppercase;letter-spacing:.07em;margin-top:4px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}",
      ".pxd-stat-good{border-color:#14532d}.pxd-stat-good .pxd-stat-value{color:#86efac}",
      ".pxd-stat-bad{border-color:#7f1d1d}.pxd-stat-bad .pxd-stat-value{color:#fca5a5}",
      ".pxd-stat-warn{border-color:#78350f}.pxd-stat-warn .pxd-stat-value{color:#fcd34d}",
      ".pxd-stat-muted .pxd-stat-value{color:var(--ds-ink-dim, #94a3b8)}",
      ".pxd-coverage-body{display:flex;flex-direction:column;gap:11px}",
      ".pxd-coverage-line{display:flex;align-items:baseline;justify-content:space-between;gap:10px;margin-bottom:5px;font-size:11px}",
      ".pxd-progress{height:7px;border-radius:999px;background:var(--ds-sunken, #020617);border:1px solid var(--ds-line, #1e293b);overflow:hidden}",
      ".pxd-progress-fill{height:100%;border-radius:999px;background:var(--ds-signal, #22d3ee);transition:width 180ms ease}",
      ".pxd-progress-good{background:linear-gradient(90deg,#059669,#34d399)}",
      ".pxd-progress-warn{background:linear-gradient(90deg,#b45309,#fbbf24)}",
      ".pxd-progress-bad{background:linear-gradient(90deg,#b91c1c,#fb7185)}",
      ".pxd-filter-row{display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-bottom:9px}",
      ".pxd-filter-search{flex:1 1 220px;min-width:170px}",
      ".pxd-select{cursor:pointer}",
      ".pxd-table-wrap{overflow-x:auto;border:1px solid var(--ds-line, #1e293b);border-radius:9px;background:var(--ds-void, #0b1220)}",
      ".pxd-table{width:100%;border-collapse:collapse;font-size:11px;min-width:520px}",
      ".pxd-table th{text-align:left;font-size:9px;text-transform:uppercase;letter-spacing:.08em;color:var(--ds-ink-dim, #94a3b8);background:var(--ds-raised, #111827);padding:8px 9px;border-bottom:1px solid var(--ds-line, #1e293b);white-space:nowrap;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}",
      ".pxd-table td{padding:8px 9px;border-bottom:1px solid #162033;vertical-align:top;color:var(--ds-ink, #cbd5e1);word-break:break-word}",
      ".pxd-table tbody tr:last-child td{border-bottom:none}",
      ".pxd-table tbody tr:hover td{background:rgba(30,41,59,.45)}",
      ".pxd-badge{display:inline-flex;align-items:center;border-radius:999px;padding:2px 7px;font-size:9px;font-weight:700;letter-spacing:.04em;text-transform:uppercase;border:1px solid var(--ds-line-strong, #334155);background:var(--ds-line, #1e293b);color:var(--ds-ink, #cbd5e1);white-space:nowrap;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}",
      ".pxd-badges{display:flex;flex-wrap:wrap;gap:4px}",
      ".pxd-good{background:#052e16;border-color:#166534;color:#86efac}",
      ".pxd-warn{background:#451a03;border-color:#92400e;color:#fcd34d}",
      ".pxd-bad{background:#450a0a;border-color:#991b1b;color:#fca5a5}",
      ".pxd-neutral{background:var(--ds-line, #1e293b);border-color:var(--ds-line-strong, #334155);color:var(--ds-ink, #cbd5e1)}",
      ".pxd-badge-muted{background:var(--ds-raised, #0f172a);border-color:var(--ds-line, #1e293b);color:var(--ds-ink-mute, #64748b)}",
      ".pxd-sev-critical{background:#7f1d1d;border-color:#ef4444;color:#fee2e2}",
      ".pxd-sev-high{background:#7c2d12;border-color:#f97316;color:#ffedd5}",
      ".pxd-sev-medium{background:#713f12;border-color:#eab308;color:#fef9c3}",
      ".pxd-sev-low{background:#0c4a6e;border-color:#38bdf8;color:#e0f2fe}",
      ".pxd-sev-info{background:var(--ds-line, #1e293b);border-color:#475569;color:var(--ds-ink, #cbd5e1)}",
      ".pxd-mapping-line{font-size:11px;color:var(--ds-ink-dim, #94a3b8);margin:8px 0;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}",
      ".pxd-info-line{font-size:11px;color:var(--ds-ink, #cbd5e1);border:1px solid #164e63;background:#082f49;border-radius:8px;padding:9px 10px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}",
      ".pxd-chip-row{display:flex;flex-wrap:wrap;gap:6px}",
      ".pxd-chip{display:inline-flex;align-items:center;gap:7px;border:1px solid var(--ds-line-strong, #334155);background:var(--ds-void, #0b1220);border-radius:8px;padding:6px 9px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}",
      ".pxd-chip-label{font-size:10px;color:var(--ds-ink-dim, #94a3b8);text-transform:uppercase;letter-spacing:.05em}",
      ".pxd-chip-value{font-size:12px;font-weight:700;color:var(--ds-signal, #67e8f9);font-variant-numeric:tabular-nums}",
      ".pxd-worker-card{border:1px solid var(--ds-line, #1e293b);background:var(--ds-void, #0b1220);border-radius:9px;padding:10px;margin-bottom:9px}",
      ".pxd-worker-head{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:8px}",
      ".pxd-kv-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:7px 14px}",
      ".pxd-kv{min-width:0}",
      ".pxd-kv-label{font-size:9px;color:var(--ds-ink-mute, #64748b);text-transform:uppercase;letter-spacing:.07em;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}",
      ".pxd-kv-value{font-size:11px;color:var(--ds-ink, #cbd5e1);font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;word-break:break-all;margin-top:2px}",
      ".pxd-tools-summary{font-size:11px;color:#a5f3fc;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;margin-bottom:8px}",
      ".pxd-prune-row{display:flex;align-items:center;gap:9px;flex-wrap:wrap}",
      ".pxd-prune-output{margin-top:8px}",
      ".pxd-pre{margin:0;padding:10px;border:1px solid var(--ds-line, #1e293b);border-radius:8px;background:var(--ds-sunken, #020617);color:var(--ds-ink, #cbd5e1);font:11px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;overflow:auto;max-height:240px;white-space:pre-wrap;word-break:break-word}",
      "@media (max-width:680px){.pxd-panel{width:96vw;height:90vh;max-height:90vh}.pxd-header-controls{width:100%}#pxd-project-input{flex:1 1 120px;width:auto}.pxd-content{padding:10px}.pxd-section{padding:10px}}"
    ].join("\n");
    var style = document.createElement("style");
    style.id = STYLE_ID;
    style.textContent = css;
    document.head.appendChild(style);
  }

  /* ------------------------------------------------------------------ */
  /* Mount                                                               */
  /* ------------------------------------------------------------------ */

  function mount() {
    if (state.els.panel) return;
    // Multi-Domain Console (Domains workspace) mounts inline inside #main-content.
    ensureStyle();

    var projectInput = h("input", {
      id: "pxd-project-input",
      type: "text",
      class: "pxd-input",
      placeholder: "project (default all)",
      "aria-label": "Project scope for domain console",
      title: "Project scope — defaults to app selection / localStorage proxsynth_selected_project / all",
      value: currentProject()
    });
    projectInput.addEventListener("keydown", function (ev) {
      if (ev.key === "Enter") {
        ev.preventDefault();
        refreshAll();
      }
    });

    var refreshBtn = h("button", {
      id: "pxd-refresh-btn",
      type: "button",
      class: "pxd-btn pxd-btn-accent",
      title: "Reload domain summary and tool status",
      onclick: function () { refreshAll(); }
    }, ["Refresh"]);

    var closeBtn = h("button", {
      id: "pxd-close-btn",
      type: "button",
      class: "pxd-btn",
      title: "Close Multi-Domain Console (Esc)",
      onclick: closePanel
    }, ["Close"]);

    var topologyBtn = h("button", {
      type: "button",
      class: "pxd-btn pxd-btn-accent",
      title: "Open unified multi-target topology graph (hosts, services, lateral connections)",
      onclick: function () {
        if (window.proxsynthGraph && typeof window.proxsynthGraph.openModal === "function") {
          window.proxsynthGraph.openModal(state.project || currentProject() || "default");
        }
      }
    }, ["Topology Graph"]);

    var header = h("div", { class: "pxd-header" }, [
      h("div", { class: "pxd-title-wrap" }, [
        h("div", { class: "pxd-title" }, ["Multi-Domain Console"]),
        h("div", { class: "pxd-subtitle" }, ["Web · Network · AD · Mobile · Firmware · OT"])
      ]),
      h("div", { class: "pxd-header-controls" }, [
        h("label", { class: "pxd-project-label", for: "pxd-project-input" }, ["Project"]),
        projectInput,
        topologyBtn,
        refreshBtn,
        closeBtn
      ])
    ]);

    var tabs = h("div", { id: "pxd-tabs", class: "pxd-tabs", role: "tablist", "aria-label": "Domain platforms" });
    var content = h("div", { id: "pxd-content", class: "pxd-content" });

    var panel = h("div", {
      id: "pxd-panel",
      class: "pxd-panel",
      role: "document",
      "aria-label": "Multi-Domain Console"
    }, [header, tabs, content]);

    var overlay = h("div", {
      id: "pxd-overlay",
      class: "pxd-overlay",
      role: "dialog",
      "aria-modal": "true",
      "aria-label": "Multi-Domain Console"
    }, [panel]);
    overlay.addEventListener("mousedown", function (ev) {
      if (ev.target === overlay) closePanel();
    });

    state.els.overlay = overlay;
    state.els.panel = panel;
    state.els.projectInput = projectInput;
    state.els.refreshBtn = refreshBtn;
    state.els.closeBtn = closeBtn;
    state.els.tabs = tabs;
    state.els.content = content;

    // P3.2: native workspace view replaces the floating launcher. The panel is
    // mounted inline inside #domainsWorkspaceMount by default; the overlay is
    // detached and used only when openModal() is explicitly called.
    state.els.inlineMode = true;

    var syncTimer = null;
    function syncProject(force) {
      var p = currentProject();
      if (projectInput) projectInput.value = p;
      if (state.open && (force || state.project !== p)) {
        if (syncTimer) clearTimeout(syncTimer);
        syncTimer = setTimeout(function () { refreshAll(p); }, 180);
      }
    }
    window.addEventListener("proxsynth-project-changed", function () { syncProject(true); });
    window.addEventListener("proxsynth-ws-message", function () {
      if (!state.open) return;
      if (syncTimer) clearTimeout(syncTimer);
      syncTimer = setTimeout(function () { refreshAll(currentProject()); }, 350);
    });

    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape" && state.open && state.els.explicitModal === true) {
        ev.preventDefault();
        closePanel();
      }
    });

    renderTabs();
  }

  window.proxsynthDomains = {
    open: openPanel,
    openModal: openModal,
    close: closePanel,
    toggle: function () {
      if (state.open) closePanel();
      else openPanel();
    },
    refresh: refresh,
    getProject: function () { return state.project || currentProject(); },
    setProject: function (project) {
      var p = normalizeProject(project);
      if (state.els.projectInput) state.els.projectInput.value = p;
      state.project = p;
      if (state.open) refreshAll(p);
      else openPanel();
    }
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", mount);
  } else {
    mount();
  }
})();
