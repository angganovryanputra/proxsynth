/* Proxsynth Bug Bounty UI module (per-project custom headers; Task C extends with program scope).
   Vanilla DOM only - no unsafe HTML sinks. Mounted inside #scopeBountyMount in the Scope tab. */
(function () {
  if (window.proxsynthBountyUi && window.proxsynthBountyUi.__installed) return;

  var state = {
    project: "",
    headers: [],
    statusText: "",
    statusTone: "info",
    loading: false,
    editingHeader: null
  };
  var fetchSeq = 0;
  var lastMount = null;
  var pollTimer = null;
  var programFetchSeq = 0;
  var programState = {
    loading: false,
    busy: false,
    program: null,
    statusText: "",
    statusTone: "info",
    result: null,
    duplicates: null,
    lastLoadedProject: "",
    form: { platform: "auto", programName: "", programUrl: "", data: "", merge: false }
  };

  function clear(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }

  function el(tag, attrs, children) {
    var node = document.createElement(tag);
    var a = attrs || {};
    Object.keys(a).forEach(function (k) {
      var v = a[k];
      if (v === null || v === undefined) return;
      if (k === "class") node.className = String(v);
      else if (k === "text") node.textContent = String(v);
      else if (k === "style" && typeof v === "object") Object.assign(node.style, v);
      else if (k === "dataset" && typeof v === "object") {
        Object.keys(v).forEach(function (d) { node.dataset[d] = String(v[d]); });
      } else if (k.indexOf("on") === 0 && typeof v === "function") {
        node.addEventListener(k.slice(2), v);
      } else if (k === "disabled" || k === "checked" || k === "hidden" || k === "selected") {
        node[k] = Boolean(v);
      } else if (k === "value") {
        node.value = v;
      } else {
        node.setAttribute(k, String(v));
      }
    });
    (children || []).forEach(function (c) {
      if (c === null || c === undefined || c === false) return;
      if (typeof c === "string" || typeof c === "number") node.appendChild(document.createTextNode(String(c)));
      else if (c.nodeType) node.appendChild(c);
    });
    return node;
  }

  function apiFetch(path, opts) {
    if (window.proxsynthApi && typeof window.proxsynthApi.apiFetch === "function") {
      return window.proxsynthApi.apiFetch(path, opts);
    }
    return fetch(path, opts);
  }

  function currentApp() {
    if (window.proxsynthUi && typeof window.proxsynthUi.getApp === "function") {
      return window.proxsynthUi.getApp();
    }
    if (window.proxsynthAppInstance) return window.proxsynthAppInstance;
    try {
      if (window.Alpine && typeof window.Alpine.$data === "function") {
        return window.Alpine.$data(document.querySelector("[x-data]"));
      }
    } catch (e) { }
    return null;
  }

  function projectFromApp() {
    if (window.proxsynthUi && typeof window.proxsynthUi.currentProject === "function") {
      return window.proxsynthUi.currentProject();
    }
    var a = currentApp();
    return (a && a.selectedProject) ? a.selectedProject : "default";
  }

  function resolveProject(explicit) {
    var p = String(explicit || projectFromApp() || "default").trim();
    if (!p || p.toUpperCase() === "ALL") {
      var a = currentApp();
      var projects = (a && Array.isArray(a.projects)) ? a.projects : [];
      var first = "";
      for (var i = 0; i < projects.length; i += 1) {
        var item = projects[i];
        var name = item && typeof item === "object" ? (item.name || item.project || "") : item;
        if (name && String(name).trim()) { first = String(name).trim(); break; }
      }
      p = first || "default";
    }
    return p;
  }

  function getMount() {
    return document.getElementById("scopeBountyMount");
  }

  function ensureSections(mount) {
    if (!mount) return null;
    var headersSection = mount.querySelector("#bountyHeadersSection");
    if (!headersSection) {
      headersSection = el("div", { id: "bountyHeadersSection" });
      mount.appendChild(headersSection);
    }
    var programSection = mount.querySelector("#bountyProgramSection");
    if (!programSection) {
      programSection = el("div", { id: "bountyProgramSection" });
      if (headersSection.nextSibling) mount.insertBefore(programSection, headersSection.nextSibling);
      else mount.appendChild(programSection);
    }
    return { headersSection: headersSection, programSection: programSection };
  }

  function setStatus(text, tone) {
    state.statusText = text || "";
    state.statusTone = tone || "info";
  }

  function patternList(headers) {
    if (!headers || !headers.length) return "All hosts";
    return headers.join(", ");
  }

  function parsePatterns(raw) {
    return String(raw || "")
      .split(/[,\n\r]+/)
      .map(function (s) { return s.trim(); })
      .filter(function (s) { return Boolean(s); });
  }

  function badgeNode(text, tone) {
    if (window.proxsynthUi && typeof window.proxsynthUi.badge === "function") {
      try { return window.proxsynthUi.badge(text, tone); } catch (e) { }
    }
    return el("span", {
      class: "ds-pill",
      style: {
        display: "inline-block", padding: "2px 6px", borderRadius: "4px",
        fontSize: "10px", fontWeight: "700", marginRight: "4px",
        border: "1px solid currentColor"
      },
      text: text
    });
  }

  function statusNode() {
    if (!state.statusText) return null;
    var color = state.statusTone === "danger" ? "var(--ds-confirmed, #f87171)"
      : (state.statusTone === "success" ? "var(--ds-verified, #34d399)" : "var(--ds-ink-dim, #94a3b8)");
    return el("div", {
      class: "bounty-status",
      role: "status",
      "aria-live": "polite",
      style: { fontSize: "11px", color: color, minHeight: "16px" },
      text: state.statusText
    });
  }

  function buildForm(project) {
    var editing = state.editingHeader || null;
    var nameInput = el("input", {
      type: "text", class: "ds-input", placeholder: "X-Bug-Bounty",
      "aria-label": "Header name", style: { minWidth: "150px", flex: "1 1 150px" }
    });
    var valueInput = el("input", {
      type: "text", class: "ds-input",
      placeholder: editing ? "Leave blank to keep existing value" : "Header value",
      "aria-label": "Header value", style: { minWidth: "180px", flex: "2 1 200px" }
    });
    var patternsInput = el("input", {
      type: "text", class: "ds-input",
      placeholder: "api.example.com, *.example.com (empty = all hosts)",
      "aria-label": "Host patterns", style: { minWidth: "220px", flex: "2 1 240px" }
    });
    var priorityInput = el("input", {
      type: "number", class: "ds-input", value: "50", min: "0", step: "1",
      "aria-label": "Priority", style: { width: "72px" }
    });
    var secretInput = el("input", {
      type: "checkbox", "aria-label": "Secret value"
    });
    if (editing) {
      nameInput.value = editing.name || "";
      patternsInput.value = patternList(editing.host_patterns) === "All hosts" ? "" : patternList(editing.host_patterns);
      priorityInput.value = (editing.priority === undefined || editing.priority === null) ? "50" : String(editing.priority);
      secretInput.checked = Boolean(editing.is_secret);
      valueInput.type = secretInput.checked ? "password" : "text";
    }
    secretInput.addEventListener("change", function () {
      valueInput.type = secretInput.checked ? "password" : "text";
    });

    function submit(ev) {
      if (ev && typeof ev.preventDefault === "function") ev.preventDefault();
      var headerName = String(nameInput.value || "").trim();
      var headerValue = String(valueInput.value || "").trim();
      if (!headerName || (!editing && !headerValue)) {
        setStatus(editing ? "Header name is required (leave value blank to keep existing)." : "Header name and value are required.", "danger");
        renderHeaders(project, state.headers);
        return;
      }
      var priority = parseInt(priorityInput.value, 10);
      if (isNaN(priority)) priority = 50;
      var payload = {
        name: headerName,
        host_patterns: parsePatterns(patternsInput.value),
        is_secret: Boolean(secretInput.checked),
        priority: priority
      };
      if (headerValue) payload.value = headerValue;
      if (!editing) payload.enabled = true;
      setStatus(editing ? "Updating header..." : "Saving header...", "info");
      var targetUrl = editing
        ? "/api/projects/" + encodeURIComponent(project) + "/headers/" + encodeURIComponent(editing.id)
        : "/api/projects/" + encodeURIComponent(project) + "/headers";
      apiFetch(targetUrl, {
        method: editing ? "PUT" : "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      }).then(function (res) {
        return res.json().catch(function () { return {}; }).then(function (data) {
          if (!res.ok) throw new Error((data && data.detail) || ("HTTP " + res.status));
          return data;
        });
      }).then(function () {
        state.editingHeader = null;
        setStatus((editing ? "Updated custom header '" : "Saved custom header '") + headerName + "'.", "success");
        return refresh(project);
      }).catch(function (err) {
        setStatus("Failed to save header: " + (err && err.message ? err.message : String(err)), "danger");
        renderHeaders(project, state.headers);
      });
    }

    var buttons = [];
    buttons.push(el("button", {
      type: "submit", class: "ds-btn ds-btn--primary",
      style: { padding: "4px 10px", fontSize: "11px", fontWeight: "700" },
      text: editing ? "Update Header" : "Add Header"
    }));
    if (editing) {
      buttons.push(el("button", {
        type: "button", class: "ds-btn",
        style: { padding: "4px 10px", fontSize: "11px" },
        text: "Cancel Edit",
        onclick: function () {
          state.editingHeader = null;
          renderHeaders(project, state.headers);
        }
      }));
    }

    var form = el("form", { class: "bounty-header-form", onsubmit: submit }, [
      el("div", { style: { display: "flex", flexWrap: "wrap", gap: "6px", alignItems: "center" } }, [
        nameInput, valueInput, patternsInput, priorityInput
      ]),
      el("div", { style: { display: "flex", flexWrap: "wrap", gap: "8px", alignItems: "center", marginTop: "6px" } }, [
        el("label", { style: { display: "inline-flex", alignItems: "center", gap: "4px", fontSize: "11px" } }, [
          secretInput, el("span", { text: "Secret (mask value / password field)" })
        ]),
        buttons[0],
        buttons.length > 1 ? buttons[1] : null
      ])
    ]);
    return form;
  }

  function toggleHeader(project, header) {
    setStatus("Updating header...", "info");
    apiFetch("/api/projects/" + encodeURIComponent(project) + "/headers/" + encodeURIComponent(header.id), {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ enabled: !header.enabled })
    }).then(function (res) {
      return res.json().catch(function () { return {}; }).then(function (data) {
        if (!res.ok) throw new Error((data && data.detail) || ("HTTP " + res.status));
        return data;
      });
    }).then(function () {
      setStatus("Header '" + header.name + "' " + (header.enabled ? "disabled" : "enabled") + ".", "success");
      return refresh(project);
    }).catch(function (err) {
      setStatus("Failed to update header: " + (err && err.message ? err.message : String(err)), "danger");
      renderHeaders(project, state.headers);
    });
  }

  function deleteHeader(project, header) {
    setStatus("Deleting header...", "info");
    apiFetch("/api/projects/" + encodeURIComponent(project) + "/headers/" + encodeURIComponent(header.id), {
      method: "DELETE"
    }).then(function (res) {
      return res.json().catch(function () { return {}; }).then(function (data) {
        if (!res.ok) throw new Error((data && data.detail) || ("HTTP " + res.status));
        return data;
      });
    }).then(function () {
      setStatus("Deleted header '" + header.name + "'.", "success");
      return refresh(project);
    }).catch(function (err) {
      setStatus("Failed to delete header: " + (err && err.message ? err.message : String(err)), "danger");
      renderHeaders(project, state.headers);
    });
  }

  function renderTable(project, headers) {
    if (!headers || !headers.length) {
      return el("div", {
        class: "bounty-empty",
        style: { padding: "8px 0", fontSize: "11px", color: "var(--ds-ink-dim, #94a3b8)" },
        text: "No custom headers configured for this project yet."
      });
    }
    var tbody = el("tbody");
    headers.forEach(function (header) {
      var actionTone = header.enabled ? "Disable" : "Enable";
      var row = el("tr", {}, [
        el("td", { style: { padding: "4px 6px", fontWeight: "700" }, text: header.name || "" }),
        el("td", { style: { padding: "4px 6px" }, text: header.value_preview || "" }),
        el("td", { style: { padding: "4px 6px" }, text: patternList(header.host_patterns) }),
        el("td", { style: { padding: "4px 6px" } }, [
          badgeNode(header.is_secret ? "SECRET" : "PLAIN", header.is_secret ? "high" : "info"),
          badgeNode(header.enabled ? "ENABLED" : "DISABLED", header.enabled ? "verified" : "neutral")
        ]),
        el("td", { style: { padding: "4px 6px" }, text: String(header.priority === undefined ? "" : header.priority) }),
        el("td", { style: { padding: "4px 6px", whiteSpace: "nowrap" } }, [
          el("button", {
            type: "button", class: "ds-btn",
            style: { padding: "2px 8px", fontSize: "10px", marginRight: "4px" },
            text: "Edit",
            onclick: function () {
              state.editingHeader = header;
              renderHeaders(project, state.headers);
            }
          }),
          el("button", {
            type: "button", class: "ds-btn",
            style: { padding: "2px 8px", fontSize: "10px", marginRight: "4px" },
            text: actionTone,
            onclick: function () { toggleHeader(project, header); }
          }),
          el("button", {
            type: "button", class: "ds-btn ds-btn--danger",
            style: { padding: "2px 8px", fontSize: "10px" },
            text: "Delete",
            onclick: function () { deleteHeader(project, header); }
          })
        ])
      ]);
      tbody.appendChild(row);
    });
    return el("div", { style: { overflowX: "auto" } }, [
      el("table", {
        class: "bounty-headers-table",
        style: { width: "100%", borderCollapse: "collapse", fontSize: "11px" }
      }, [
        el("thead", {}, [
          el("tr", {}, [
            el("th", { style: { textAlign: "left", padding: "4px 6px" }, text: "Name" }),
            el("th", { style: { textAlign: "left", padding: "4px 6px" }, text: "Value" }),
            el("th", { style: { textAlign: "left", padding: "4px 6px" }, text: "Host patterns" }),
            el("th", { style: { textAlign: "left", padding: "4px 6px" }, text: "Flags" }),
            el("th", { style: { textAlign: "left", padding: "4px 6px" }, text: "Priority" }),
            el("th", { style: { textAlign: "left", padding: "4px 6px" }, text: "Actions" })
          ])
        ]),
        tbody
      ])
    ]);
  }

  function renderHeaders(project, headers) {
    var mount = getMount();
    if (!mount) return;
    var sections = ensureSections(mount);
    if (!sections || !sections.headersSection) return;
    var section = sections.headersSection;
    clear(section);

    var projectName = resolveProject(project || state.project);
    var wrapper = el("div", {
      class: "ds-card p-4 space-y-3 font-mono text-xs",
      style: { maxWidth: "768px", margin: "16px auto" },
      dataset: { section: "bounty-headers" }
    });
    wrapper.appendChild(el("div", { style: { display: "flex", flexWrap: "wrap", alignItems: "center", gap: "8px" } }, [
      el("h3", { style: { fontSize: "12px", fontWeight: "700", margin: 0 }, text: "Bug Bounty Custom Headers" }),
      badgeNode(projectName, "info")
    ]));
    wrapper.appendChild(el("p", {
      style: { fontSize: "11px", margin: 0, color: "var(--ds-ink-dim, #94a3b8)" },
      text: "Headers auto-inject into proxy, repeater, MCP traffic, scanners, and browser sessions; secret values are encrypted at rest and masked as ***."
    }));
    var status = statusNode();
    if (status) wrapper.appendChild(status);
    wrapper.appendChild(buildForm(projectName));
    if (state.loading && !state.headers.length) {
      wrapper.appendChild(el("div", {
        style: { fontSize: "11px", color: "var(--ds-ink-dim, #94a3b8)" },
        text: "Loading custom headers..."
      }));
    } else {
      wrapper.appendChild(renderTable(projectName, headers || []));
    }
    section.appendChild(wrapper);
    if (window.proxsynthUi && typeof window.proxsynthUi.refreshIcons === "function") {
      try { window.proxsynthUi.refreshIcons(section); } catch (e) { }
    }
  }

  function refresh(project) {
    var mount = getMount();
    if (!mount) return Promise.resolve();
    var p = resolveProject(project);
    state.project = p;
    state.loading = true;
    renderHeaders(p, state.headers);
    var seq = ++fetchSeq;
    return apiFetch("/api/projects/" + encodeURIComponent(p) + "/headers")
      .then(function (res) {
        if (!res.ok) throw new Error("HTTP " + res.status);
        return res.json();
      })
      .then(function (data) {
        if (seq !== fetchSeq) return;
        state.headers = (data && Array.isArray(data.headers)) ? data.headers : [];
        state.loading = false;
        renderHeaders(p, state.headers);
      })
      .catch(function (err) {
        if (seq !== fetchSeq) return;
        state.loading = false;
        setStatus("Failed to load custom headers: " + (err && err.message ? err.message : String(err)), "danger");
        renderHeaders(p, state.headers);
      });
  }

  function errMessage(err) {
    return (err && err.message) ? err.message : String(err);
  }

  function setProgramStatus(text, tone) {
    programState.statusText = text || "";
    programState.statusTone = tone || "info";
  }

  function resetProgramState(project) {
    programFetchSeq += 1;
    programState.loading = false;
    programState.busy = false;
    programState.program = null;
    programState.result = null;
    programState.duplicates = null;
    programState.statusText = "";
    programState.statusTone = "info";
    programState.lastLoadedProject = project || "";
    programState.form = { platform: "auto", programName: "", programUrl: "", data: "", merge: false };
  }

  function programReportUrl(project) {
    var url = "/api/projects/" + encodeURIComponent(project) + "/program/report?format=markdown";
    if (window.proxsynthApi && typeof window.proxsynthApi.appendKey === "function") {
      try { return window.proxsynthApi.appendKey(url); } catch (e) { }
    }
    return url;
  }

  function programSummaryNode(program) {
    var box = el("div", { class: "program-summary", style: { fontSize: "11px", lineHeight: "1.6" } });
    if (!program) {
      box.appendChild(el("div", {
        style: { color: "var(--ds-ink-dim, #94a3b8)" },
        text: "No program imported for this project yet."
      }));
      return box;
    }
    var counts = program.counts || (program.metadata && program.metadata.counts) || {};
    box.appendChild(el("div", {}, [
      badgeNode(String(program.platform || "generic").toUpperCase(), "info"),
      el("span", { text: " " + (program.program_name || "(unnamed program)") + (program.program_url ? " - " + program.program_url : "") })
    ]));
    var parts = [];
    function add(label, key) {
      if (counts[key] !== undefined && counts[key] !== null) parts.push(label + ": " + counts[key]);
    }
    add("domains", "domains"); add("wildcards", "wildcards"); add("cidrs", "cidrs");
    add("ips", "ips"); add("ports", "ports"); add("packages", "packages");
    add("firmware", "firmware_hashes"); add("out-of-scope", "out_of_scope"); add("unsupported", "unsupported");
    if (parts.length) {
      box.appendChild(el("div", { style: { color: "var(--ds-ink-dim, #94a3b8)" }, text: parts.join(" | ") }));
    }
    if (program.updated_at) {
      box.appendChild(el("div", { style: { color: "var(--ds-ink-dim, #94a3b8)" }, text: "Updated: " + program.updated_at }));
    }
    return box;
  }

  function resultNode(result) {
    var counts = (result && result.counts) || {};
    var box = el("div", {
      class: "program-result",
      style: { fontSize: "11px", lineHeight: "1.6", padding: "6px", border: "1px solid var(--ds-border, #334155)", borderRadius: "4px" }
    });
    var bits = [];
    [
      "in_scope", "out_of_scope", "domains", "wildcards", "cidrs", "ips", "ports",
      "packages", "firmware_hashes", "unsupported", "blocked_patterns_added"
    ].forEach(function (k) {
      if (counts[k] !== undefined && counts[k] !== null) bits.push(k.replace(/_/g, " ") + "=" + counts[k]);
    });
    var summary = "Imported " + (result.program_name || result.project || "") + " (" + (result.platform || "generic") + "): ";
    box.appendChild(el("div", { text: summary + (bits.length ? bits.join(", ") : "done") }));
    var unsupported = (result.unsupported || []);
    if (unsupported.length) {
      var skipped = unsupported.slice(0, 8).map(function (u) {
        return String((u && u.value) || "") + " (" + String((u && u.reason) || "unsupported") + ")";
      }).join("; ");
      box.appendChild(el("div", {
        style: { color: "var(--ds-ink-dim, #94a3b8)" },
        text: "Skipped/unsupported: " + skipped + (unsupported.length > 8 ? " ..." : "")
      }));
    }
    return box;
  }

  function duplicatesNode(result) {
    var box = el("div", {
      class: "program-duplicates",
      style: { fontSize: "11px", lineHeight: "1.6", padding: "6px", border: "1px solid var(--ds-border, #334155)", borderRadius: "4px" }
    });
    var groups = (result && Array.isArray(result.groups)) ? result.groups : [];
    box.appendChild(el("div", {
      style: { fontWeight: "700" },
      text: "Duplicate analysis: " + ((result && result.duplicates_found) || 0) + " duplicate(s) across " +
        groups.length + " group(s) / " + ((result && result.total_findings) || 0) + " finding(s)"
    }));
    var withDupes = groups.filter(function (g) { return g && Array.isArray(g.duplicate_ids) && g.duplicate_ids.length; });
    if (!withDupes.length) {
      box.appendChild(el("div", { style: { color: "var(--ds-ink-dim, #94a3b8)" }, text: "No duplicate findings detected." }));
      return box;
    }
    var list = el("ul", { style: { margin: "4px 0 0 16px", padding: 0 } });
    withDupes.forEach(function (g) {
      var ids = g.duplicate_ids || [];
      var scores = g.scores || [];
      var titles = g.duplicate_titles || [];
      var parts = ids.map(function (id, idx) {
        var title = titles[idx] ? (" \"" + titles[idx] + "\"") : "";
        var score = (scores[idx] !== undefined && scores[idx] !== null) ? (" (" + Number(scores[idx]).toFixed(2) + ")") : "";
        return "#" + id + title + score;
      });
      list.appendChild(el("li", {
        text: "#" + g.canonical_id + " \"" + (g.canonical_title || "") + "\" <- " + parts.join(", ")
      }));
    });
    box.appendChild(list);
    return box;
  }

  function renderProgramSection(project) {
    var mount = getMount();
    if (!mount) return;
    var sections = ensureSections(mount);
    if (!sections || !sections.programSection) return;
    var section = sections.programSection;
    clear(section);
    var projectName = resolveProject(project || state.project);
    var formState = programState.form;

    var wrapper = el("div", {
      class: "ds-card p-4 space-y-3 font-mono text-xs",
      style: { maxWidth: "768px", margin: "16px auto" },
      dataset: { section: "bounty-program" }
    });
    wrapper.appendChild(el("div", { style: { display: "flex", flexWrap: "wrap", alignItems: "center", gap: "8px" } }, [
      el("h3", { style: { fontSize: "12px", fontWeight: "700", margin: 0 }, text: "Bug Bounty Program Scope" }),
      badgeNode(projectName, "info")
    ]));
    wrapper.appendChild(el("p", {
      style: { fontSize: "11px", margin: 0, color: "var(--ds-ink-dim, #94a3b8)" },
      text: "Import HackerOne, Bugcrowd, YesWeHack or generic program scope data to configure a strict fail-closed EngagementScope automatically."
    }));
    if (programState.loading && !programState.program) {
      wrapper.appendChild(el("div", {
        class: "program-loading",
        style: { fontSize: "11px", color: "var(--ds-ink-dim, #94a3b8)" },
        text: "Loading…"
      }));
    } else {
      wrapper.appendChild(programSummaryNode(programState.program));
    }
    if (programState.statusText) {
      var toneColor = programState.statusTone === "danger" ? "var(--ds-confirmed, #f87171)"
        : (programState.statusTone === "success" ? "var(--ds-verified, #34d399)" : "var(--ds-ink-dim, #94a3b8)");
      wrapper.appendChild(el("div", {
        class: "program-status", role: "status", "aria-live": "polite",
        style: { fontSize: "11px", color: toneColor, minHeight: "16px" },
        text: programState.statusText
      }));
    }
    if (programState.result) wrapper.appendChild(resultNode(programState.result));

    var platformSelect = el("select", { id: "programPlatformSelect", class: "ds-input", "aria-label": "Bounty platform" });
    ["auto", "hackerone", "bugcrowd", "yeswehack", "generic"].forEach(function (p) {
      platformSelect.appendChild(el("option", { value: p, text: p }));
    });
    platformSelect.value = formState.platform || "auto";
    platformSelect.addEventListener("change", function () { formState.platform = platformSelect.value; });

    var nameInput = el("input", {
      id: "programNameInput", type: "text", class: "ds-input",
      placeholder: "Program name (optional)", style: { minWidth: "160px", flex: "1 1 160px" }
    });
    nameInput.value = formState.programName || "";
    nameInput.addEventListener("input", function () { formState.programName = nameInput.value; });

    var urlInput = el("input", {
      id: "programUrlInput", type: "text", class: "ds-input",
      placeholder: "Program URL (optional)", style: { minWidth: "200px", flex: "2 1 220px" }
    });
    urlInput.value = formState.programUrl || "";
    urlInput.addEventListener("input", function () { formState.programUrl = urlInput.value; });

    var dataArea = el("textarea", {
      id: "programScopeData", class: "ds-input", rows: "6",
      placeholder: "Scope data: JSON, CSV or text. Supports [in_scope]/[out_of_scope], HackerOne CSV, Bugcrowd/YesWeHack JSON",
      style: { width: "100%", boxSizing: "border-box", minHeight: "96px", fontFamily: "inherit" }
    });
    dataArea.value = formState.data || "";
    dataArea.addEventListener("input", function () { formState.data = dataArea.value; });

    var mergeInput = el("input", { id: "programMergeCheckbox", type: "checkbox" });
    mergeInput.checked = Boolean(formState.merge);
    mergeInput.addEventListener("change", function () { formState.merge = Boolean(mergeInput.checked); });

    var importBtn = el("button", {
      type: "submit", id: "importBountyProgramBtn", class: "ds-btn ds-btn--primary",
      disabled: Boolean(programState.busy),
      style: { padding: "4px 10px", fontSize: "11px", fontWeight: "700" },
      text: "Import Program Scope"
    });
    var reportBtn = el("button", {
      type: "button", id: "exportProgramReportBtn", class: "ds-btn",
      style: { padding: "4px 10px", fontSize: "11px" },
      text: "Export Program Report (Markdown)",
      onclick: function () {
        var target = programReportUrl(projectName);
        if (typeof window.open === "function") window.open(target, "_blank", "noopener");
      }
    });
    var dupBtn = el("button", {
      type: "button", id: "analyzeDuplicatesBtn", class: "ds-btn",
      disabled: Boolean(programState.busy),
      style: { padding: "4px 10px", fontSize: "11px" },
      text: "Analyze Duplicates",
      onclick: function () { analyzeProgramDuplicates(projectName); }
    });

    var form = el("form", {
      id: "programImportForm", class: "bounty-program-form",
      onsubmit: function (ev) {
        if (ev && typeof ev.preventDefault === "function") ev.preventDefault();
        importBountyProgram(projectName);
      }
    }, [
      el("div", { style: { display: "flex", flexWrap: "wrap", gap: "6px", alignItems: "center" } }, [
        platformSelect, nameInput, urlInput
      ]),
      el("div", { style: { marginTop: "6px" } }, [dataArea]),
      el("div", {
        style: { fontSize: "10px", color: "var(--ds-ink-dim, #94a3b8)", marginTop: "4px" },
        text: "Formats: JSON (generic/Bugcrowd/YesWeHack/HackerOne), CSV (HackerOne/generic), or text lines with [in_scope]/[out_of_scope] and ! exclusions."
      }),
      el("div", { style: { display: "flex", flexWrap: "wrap", gap: "8px", alignItems: "center", marginTop: "6px" } }, [
        el("label", { style: { display: "inline-flex", alignItems: "center", gap: "4px", fontSize: "11px" } }, [
          mergeInput, el("span", { text: "Merge with existing scope" })
        ]),
        importBtn, reportBtn, dupBtn
      ])
    ]);
    wrapper.appendChild(form);
    if (programState.duplicates) wrapper.appendChild(duplicatesNode(programState.duplicates));
    section.appendChild(wrapper);
    if (window.proxsynthUi && typeof window.proxsynthUi.refreshIcons === "function") {
      try { window.proxsynthUi.refreshIcons(section); } catch (e) { }
    }
  }

  function loadProgram(project) {
    var mount = getMount();
    if (!mount) return Promise.resolve();
    var p = resolveProject(project || state.project);
    programState.loading = true;
    programState.lastLoadedProject = p;
    var seq = ++programFetchSeq;
    renderProgramSection(p);
    return apiFetch("/api/projects/" + encodeURIComponent(p) + "/program")
      .then(function (res) {
        if (!res.ok) throw new Error("HTTP " + res.status);
        return res.json();
      })
      .then(function (data) {
        if (seq !== programFetchSeq) return;
        programState.loading = false;
        programState.program = (data && data.program) ? data.program : null;
        renderProgramSection(p);
      })
      .catch(function (err) {
        if (seq !== programFetchSeq) return;
        programState.loading = false;
        setProgramStatus("Failed to load program scope: " + errMessage(err), "danger");
        renderProgramSection(p);
      });
  }

  function importBountyProgram(project) {
    if (programState.busy) return Promise.resolve();
    var p = resolveProject(project || state.project);
    var form = programState.form;
    var payload = {
      data: form.data,
      platform: form.platform || "auto",
      program_name: form.programName || "",
      program_url: form.programUrl || "",
      merge: Boolean(form.merge),
      strict_mode: true
    };
    if (!String(payload.data || "").trim()) {
      setProgramStatus("Scope data is required (JSON, CSV or text).", "danger");
      renderProgramSection(p);
      return Promise.resolve();
    }
    programState.busy = true;
    programState.result = null;
    setProgramStatus("Importing program scope...", "info");
    renderProgramSection(p);
    return apiFetch("/api/projects/" + encodeURIComponent(p) + "/program/import", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    }).then(function (res) {
      return res.json().catch(function () { return {}; }).then(function (data) {
        if (!res.ok) throw new Error((data && data.detail) || ("HTTP " + res.status));
        return data;
      });
    }).then(function (data) {
      programState.busy = false;
      programState.result = data;
      if (data && data.program) programState.program = data.program;
      programState.form.data = "";
      var counts = (data && data.counts) || {};
      setProgramStatus(
        "Imported " + ((data && data.program_name) || p) + " (" + ((data && data.platform) || "generic") + "): " +
        (counts.in_scope || 0) + " in-scope, " + (counts.out_of_scope || 0) + " out-of-scope, " +
        (counts.unsupported || 0) + " skipped.",
        "success"
      );
      renderProgramSection(p);
      return data;
    }).catch(function (err) {
      programState.busy = false;
      setProgramStatus("Failed to import program: " + errMessage(err), "danger");
      renderProgramSection(p);
    });
  }

  function analyzeProgramDuplicates(project) {
    if (programState.busy) return Promise.resolve();
    var p = resolveProject(project || state.project);
    programState.busy = true;
    programState.duplicates = null;
    setProgramStatus("Analyzing duplicate findings...", "info");
    renderProgramSection(p);
    return apiFetch("/api/projects/" + encodeURIComponent(p) + "/program/duplicates", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ threshold: 0.62 })
    }).then(function (res) {
      return res.json().catch(function () { return {}; }).then(function (data) {
        if (!res.ok) throw new Error((data && data.detail) || ("HTTP " + res.status));
        return data;
      });
    }).then(function (data) {
      programState.busy = false;
      programState.duplicates = data;
      setProgramStatus(
        "Duplicate analysis complete: " + ((data && data.duplicates_found) || 0) + " duplicate(s).",
        "success"
      );
      renderProgramSection(p);
      return data;
    }).catch(function (err) {
      programState.busy = false;
      setProgramStatus("Failed to analyze duplicates: " + errMessage(err), "danger");
      renderProgramSection(p);
    });
  }

  function checkMount() {
    var mount = getMount();
    if (!mount) {
      lastMount = null;
      return;
    }
    if (mount === lastMount) return;
    lastMount = mount;
    var p = resolveProject();
    state.project = p;
    state.headers = [];
    state.editingHeader = null;
    setStatus("", "info");
    state.loading = true;
    renderHeaders(p, []);
    resetProgramState(p);
    renderProgramSection(p);
    loadProgram(p);
    refresh(p);
  }

  function bindEvents() {
    window.addEventListener("proxsynth-project-changed", function () {
      var mount = getMount();
      if (!mount) return;
      lastMount = mount;
      var p = resolveProject();
      state.project = p;
      state.headers = [];
      state.editingHeader = null;
      state.loading = true;
      setStatus("", "info");
      renderHeaders(p, []);
      resetProgramState(p);
      renderProgramSection(p);
      loadProgram(p);
      refresh(p);
    });
    document.addEventListener("DOMContentLoaded", function () {
      checkMount();
      setTimeout(checkMount, 250);
      setTimeout(checkMount, 1000);
    });
  }

  bindEvents();
  try {
    if (typeof MutationObserver === "function" && document.documentElement) {
      var observer = new MutationObserver(function () { checkMount(); });
      observer.observe(document.documentElement, { childList: true, subtree: true });
    }
  } catch (e) { }
  if (typeof setInterval === "function") {
    pollTimer = setInterval(function () {
      if (document.hidden) return;
      checkMount();
    }, 1200);
  }
  if (document.readyState !== "loading") setTimeout(checkMount, 0);

  window.proxsynthBountyUi = {
    __installed: true,
    refresh: refresh,
    renderHeaders: renderHeaders,
    resolveProject: resolveProject,
    getMount: getMount,
    ensureSections: ensureSections,
    state: state,
    programState: programState,
    renderProgramSection: renderProgramSection,
    loadProgram: loadProgram,
    refreshProgram: loadProgram,
    importBountyProgram: importBountyProgram,
    analyzeProgramDuplicates: analyzeProgramDuplicates,
    programReportUrl: programReportUrl,
    stopPolling: function () { if (pollTimer !== null) { clearInterval(pollTimer); pollTimer = null; } }
  };
})();
