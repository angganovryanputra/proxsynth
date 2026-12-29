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

  function badgeNode(text, tone) { return window.proxsynthUi.badge(text, tone); }

  function statusLine(cls, text, tone) {
    if (!text) return null;
    return el("p", {
      class: cls + " " + ({ danger: "ds-text-confirmed", success: "ds-text-verified" }[tone] || "ds-text-dim"),
      role: "status", "aria-live": "polite", text: text
    });
  }
  function field(label, control, hint) { return window.proxsynthUi.field(label, control, hint); }

  function buildForm(project) {
    var editing = state.editingHeader || null;
    var draft = state.draft;
    if (!draft) {
      draft = state.draft = editing ? {
        name: editing.name || "", value: "", secret: Boolean(editing.is_secret),
        patterns: patternList(editing.host_patterns) === "All hosts" ? "" : patternList(editing.host_patterns),
        priority: (editing.priority === undefined || editing.priority === null) ? "50" : String(editing.priority)
      } : { name: "", value: "", patterns: "", priority: "50", secret: false };
    }
    function input(key, attrs) {
      var node = el("input", Object.assign({ type: "text", class: "ds-input ds-mono" }, attrs || {}));
      node.value = draft[key];
      node.addEventListener("input", function () { draft[key] = node.value; });
      return node;
    }
    var nameInput = input("name", { placeholder: "X-Bug-Bounty" });
    var valueInput = input("value", { type: draft.secret ? "password" : "text", autocomplete: "off", placeholder: editing ? "Leave blank to keep existing value" : "" });
    var patternsInput = input("patterns", { placeholder: "api.example.com, *.example.com" });
    var priorityInput = input("priority", { type: "number", min: "0", step: "1" });
    var secretInput = el("input", { type: "checkbox", checked: draft.secret });
    secretInput.addEventListener("change", function () {
      draft.secret = secretInput.checked;
      valueInput.type = secretInput.checked ? "password" : "text";
    });

    function submit(ev) {
      if (ev && typeof ev.preventDefault === "function") ev.preventDefault();
      var headerName = String(nameInput.value || "").trim();
      var headerValue = String(valueInput.value || "").trim();
      if (!headerName || (!editing && !headerValue)) {
        setStatus(editing ? "Enter a header name." : "Enter a header name and a value.", "danger");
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
      setStatus("Saving…", "info");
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
        state.draft = null;
        setStatus("Saved " + headerName + ".", "success");
        return refresh(project);
      }).catch(function (err) {
        setStatus("The header was not saved: " + (err && err.message ? err.message : String(err)), "danger");
        renderHeaders(project, state.headers);
      });
    }

    return el("form", { class: "bounty-header-form ds-fieldset", onsubmit: submit }, [
      el("div", { class: "ds-form-pair" }, [
        field("Header name", nameInput), field("Value", valueInput),
        field("Only for these hosts", patternsInput, "Separate with commas. Empty sends it to every host."),
        field("Order", priorityInput, "Higher numbers are added first.")
      ]),
      el("label", { class: "ds-check" }, [secretInput, "The value is secret, hide it on screen"]),
      el("div", { class: "ds-toolbar" }, [
        el("button", { type: "submit", class: "ds-btn", text: editing ? "Update header" : "Add header" }),
        editing ? el("button", {
          type: "button", class: "ds-btn ds-btn--quiet", text: "Cancel edit",
          onclick: function () { state.editingHeader = null; state.draft = null; renderHeaders(project, state.headers); }
        }) : null
      ])
    ]);
  }

  function toggleHeader(project, header) {
    setStatus("Saving…", "info");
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
      setStatus(header.name + (header.enabled ? " is no longer sent." : " is sent again."), "success");
      return refresh(project);
    }).catch(function (err) {
      setStatus("The header was not changed: " + (err && err.message ? err.message : String(err)), "danger");
      renderHeaders(project, state.headers);
    });
  }

  function deleteHeader(project, header) {
    return window.proxsynthUi.confirmDialog({ title: "Delete " + header.name + "?", message: "It is no longer added to requests of " + project + ".", confirmText: "Delete", danger: true })
      .then(function (ok) { if (ok) return removeHeader(project, header); });
  }

  function removeHeader(project, header) {
    setStatus("Deleting…", "info");
    apiFetch("/api/projects/" + encodeURIComponent(project) + "/headers/" + encodeURIComponent(header.id), {
      method: "DELETE"
    }).then(function (res) {
      return res.json().catch(function () { return {}; }).then(function (data) {
        if (!res.ok) throw new Error((data && data.detail) || ("HTTP " + res.status));
        return data;
      });
    }).then(function () {
      setStatus("Deleted " + header.name + ".", "success");
      return refresh(project);
    }).catch(function (err) {
      setStatus("The header was not deleted: " + (err && err.message ? err.message : String(err)), "danger");
      renderHeaders(project, state.headers);
    });
  }

  function renderTable(project, headers) {
    if (!headers || !headers.length) return el("p", { class: "bounty-empty ds-text-dim", text: "No headers yet." });
    return el("div", { class: "ds-pane--list" }, [el("table", { class: "bounty-headers-table ds-table ds-table--stack" }, [
      el("thead", {}, [el("tr", {}, ["On", "Header", "Hosts", "Order", ""].map(function (h) { return el("th", { text: h }); }))]),
      el("tbody", {}, headers.map(function (header) {
        var on = el("input", { type: "checkbox", checked: header.enabled, "aria-label": "Send " + header.name });
        on.addEventListener("change", function () { toggleHeader(project, header); });
        return el("tr", {}, [
          el("td", { class: "ds-cell-check", "data-label": "On" }, [el("label", { class: "ds-check" }, [on])]),
          el("td", { "data-label": "Header" }, [el("div", { class: "ds-mono ds-cell-wrap" }, [el("strong", { text: header.name || "" }), " " + (header.value_preview || "")])]),
          el("td", { "data-label": "Hosts", class: "ds-cell-wrap", text: patternList(header.host_patterns) }),
          el("td", { "data-label": "Order", text: String(header.priority === undefined ? "" : header.priority) }),
          el("td", {}, [el("div", { class: "ds-toolbar" }, [
            el("button", { type: "button", class: "ds-btn ds-btn--sm", text: "Edit", onclick: function () { state.editingHeader = header; state.draft = null; renderHeaders(project, state.headers); } }),
            el("button", { type: "button", class: "ds-btn ds-btn--sm ds-btn--quiet", text: "Delete", onclick: function () { deleteHeader(project, header); } })
          ])])
        ]);
      }))
    ])]);
  }

  function renderHeaders(project, headers) {
    var mount = getMount();
    if (!mount) return;
    var sections = ensureSections(mount);
    if (!sections || !sections.headersSection) return;
    var section = sections.headersSection;
    clear(section);

    var projectName = resolveProject(project || state.project);
    var wrapper = el("section", { class: "ds-block", dataset: { section: "bounty-headers" } }, [
      el("h2", { class: "ds-block__title", text: "Custom headers" }),
      el("p", { class: "ds-block__note", text: "Many bug bounty programs ask for a header that identifies you. These are added to every request of " + projectName + ". Secret values are stored encrypted." }),
      el("div", { class: "ds-block__body" }, [
        state.loading && !state.headers.length ? el("p", { class: "ds-text-dim", text: "Loading…" }) : renderTable(projectName, headers || []),
        buildForm(projectName),
        statusLine("bounty-status", state.statusText, state.statusTone)
      ])
    ]);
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
        setStatus("The headers did not load: " + (err && err.message ? err.message : String(err)), "danger");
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
    if (!program) return el("p", { class: "program-summary ds-text-dim", text: "No program imported yet." });
    var counts = program.counts || (program.metadata && program.metadata.counts) || {};
    var names = { domains: "domains", wildcards: "wildcards", cidrs: "networks", ips: "IP addresses", ports: "ports", packages: "apps", firmware_hashes: "firmware files", out_of_scope: "out of scope", unsupported: "not supported" };
    var parts = Object.keys(names).filter(function (k) { return counts[k]; }).map(function (k) { return counts[k] + " " + names[k]; });
    return el("div", { class: "program-summary ds-result" }, [
      el("strong", { text: program.program_name || "Unnamed program" }),
      el("p", { class: "ds-cell-wrap", text: [window.proxsynthUi.humanStatus(program.platform || "generic"), program.program_url].filter(Boolean).join(", ") }),
      parts.length ? el("p", { text: parts.join(", ") }) : null,
      program.updated_at ? el("small", { class: "ds-text-mute", text: "Updated " + String(program.updated_at).replace("T", " ").slice(0, 16) }) : null
    ]);
  }

  function resultNode(result) {
    var counts = (result && result.counts) || {};
    var box = el("div", { class: "program-result ds-result" }, [
      el("strong", { text: "Imported " + (result.program_name || result.project || "the program") }),
      el("p", { text: (counts.in_scope || 0) + " in scope, " + (counts.out_of_scope || 0) + " out of scope" + (counts.blocked_patterns_added ? ", " + counts.blocked_patterns_added + " blocked addresses added" : "") })
    ]);
    var unsupported = (result.unsupported || []);
    if (unsupported.length) {
      var skipped = unsupported.slice(0, 8).map(function (u) {
        return String((u && u.value) || "") + " (" + String((u && u.reason) || "unsupported") + ")";
      }).join("; ");
      box.appendChild(el("p", { class: "ds-text-potential ds-cell-wrap", text: "Not imported: " + skipped + (unsupported.length > 8 ? " and " + (unsupported.length - 8) + " more" : "") }));
    }
    return box;
  }

  function duplicatesNode(result) {
    var groups = (result && Array.isArray(result.groups)) ? result.groups : [];
    var box = el("div", { class: "program-duplicates ds-result" }, [
      el("strong", { text: ((result && result.duplicates_found) || 0) + " possible duplicates in " + ((result && result.total_findings) || 0) + " findings" })
    ]);
    var withDupes = groups.filter(function (g) { return g && Array.isArray(g.duplicate_ids) && g.duplicate_ids.length; });
    if (!withDupes.length) return box;
    var list = el("ul", { class: "ds-steps", style: { listStyle: "disc" } });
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
        text: "#" + g.canonical_id + " \"" + (g.canonical_title || "") + "\" is similar to " + parts.join(", ")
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

    function bind(node, key) {
      node.value = formState[key] || "";
      node.addEventListener("input", function () { formState[key] = node.value; });
      return node;
    }
    var platformSelect = el("select", { id: "programPlatformSelect", class: "ds-select" }, [["auto", "Detect it"], ["hackerone", "HackerOne"], ["bugcrowd", "Bugcrowd"], ["yeswehack", "YesWeHack"], ["generic", "Other"]].map(function (p) {
      return el("option", { value: p[0], text: p[1] });
    }));
    platformSelect.value = formState.platform || "auto";
    platformSelect.addEventListener("change", function () { formState.platform = platformSelect.value; });
    var mergeInput = el("input", { id: "programMergeCheckbox", type: "checkbox", checked: Boolean(formState.merge) });
    mergeInput.addEventListener("change", function () { formState.merge = Boolean(mergeInput.checked); });

    var form = el("form", {
      id: "programImportForm", class: "bounty-program-form ds-fieldset",
      onsubmit: function (ev) { ev.preventDefault(); importBountyProgram(projectName); }
    }, [
      field("Program scope", bind(el("textarea", { id: "programScopeData", class: "ds-textarea", rows: "5", spellcheck: "false", placeholder: "[in_scope]\n*.shop.example.com\n[out_of_scope]\nblog.example.com" }), "data"), "Paste the scope as JSON, CSV or text. The exports of HackerOne, Bugcrowd and YesWeHack work as they are."),
      el("div", { class: "ds-form-pair" }, [
        field("Platform", platformSelect),
        field("Program name", bind(el("input", { id: "programNameInput", type: "text", class: "ds-input" }), "programName"), "Optional"),
        field("Program address", bind(el("input", { id: "programUrlInput", type: "text", class: "ds-input ds-mono" }), "programUrl"), "Optional")
      ]),
      el("label", { class: "ds-check" }, [mergeInput, "Add to the current scope instead of replacing it"]),
      el("div", { class: "ds-toolbar" }, [
        el("button", { type: "submit", id: "importBountyProgramBtn", class: "ds-btn", disabled: Boolean(programState.busy), text: "Import scope" }),
        el("button", {
          type: "button", id: "exportProgramReportBtn", class: "ds-btn ds-btn--quiet", text: "Download program report",
          onclick: function () { window.open(programReportUrl(projectName), "_blank", "noopener"); }
        }),
        el("button", {
          type: "button", id: "analyzeDuplicatesBtn", class: "ds-btn ds-btn--quiet", disabled: Boolean(programState.busy), text: "Find duplicate findings",
          onclick: function () { analyzeProgramDuplicates(projectName); }
        })
      ])
    ]);
    var wrapper = el("section", { class: "ds-block", dataset: { section: "bounty-program" } }, [
      el("h2", { class: "ds-block__title", text: "Bug bounty program" }),
      el("p", { class: "ds-block__note", text: "Import the scope of a program to fill in the strict scope of " + projectName + " for you." }),
      el("div", { class: "ds-block__body" }, [
        programState.loading && !programState.program ? el("p", { class: "program-loading ds-text-dim", text: "Loading…" }) : programSummaryNode(programState.program),
        form,
        statusLine("program-status", programState.statusText, programState.statusTone),
        programState.result ? resultNode(programState.result) : null,
        programState.duplicates ? duplicatesNode(programState.duplicates) : null
      ])
    ]);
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
        setProgramStatus("The program did not load: " + errMessage(err), "danger");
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
      setProgramStatus("Paste the program scope first.", "danger");
      renderProgramSection(p);
      return Promise.resolve();
    }
    programState.busy = true;
    programState.result = null;
    setProgramStatus("Importing…", "info");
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
      setProgramStatus("", "success");
      renderProgramSection(p);
      return data;
    }).catch(function (err) {
      programState.busy = false;
      setProgramStatus("The scope was not imported: " + errMessage(err), "danger");
      renderProgramSection(p);
    });
  }

  function analyzeProgramDuplicates(project) {
    if (programState.busy) return Promise.resolve();
    var p = resolveProject(project || state.project);
    programState.busy = true;
    programState.duplicates = null;
    setProgramStatus("Comparing findings…", "info");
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
      setProgramStatus("", "success");
      renderProgramSection(p);
      return data;
    }).catch(function (err) {
      programState.busy = false;
      setProgramStatus("The findings were not compared: " + errMessage(err), "danger");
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
