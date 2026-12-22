/* Proxsynth multi-domain console panel: Network / AD / Mobile / Firmware / OT */
(function () {
  if (window.__proxsynthDomainsLoaded) return;
  window.__proxsynthDomainsLoaded = true;

  const PLATFORMS = ["network", "ad", "mobile", "firmware", "ot"];

  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    Object.entries(attrs || {}).forEach(([k, v]) => {
      if (k === "style") Object.assign(node.style, v);
      else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
      else node.setAttribute(k, v);
    });
    (children || []).forEach((c) => node.appendChild(typeof c === "string" ? document.createTextNode(c) : c));
    return node;
  }

  function currentProject() {
    try {
      return localStorage.getItem("proxsynth_selected_project")
        || (window.proxsynthApp && window.proxsynthApp.selectedProject)
        || "all";
    } catch (_) { return "all"; }
  }

  async function api(path) {
    const res = await fetch(path);
    if (!res.ok) throw new Error("HTTP " + res.status);
    return res.json();
  }

  function renderPanel(panel, project, platform) {
    panel.innerHTML = "";
    panel.appendChild(el("div", { style: { fontWeight: 600, marginBottom: "6px", color: "#22d3ee" } },
      ["Multi-Domain: " + platform.toUpperCase() + " (" + project + ")"]));
    const body = el("div", { style: { fontSize: "12px", lineHeight: "1.45" } }, ["Loading..."]);
    panel.appendChild(body);

    const summaryPath = platform === "network"
      ? `/api/engagements/latest/domain-summary?project=${encodeURIComponent(project)}`
      : `/api/engagements/latest/domain-summary?project=${encodeURIComponent(project)}`;

    Promise.all([
      api(`/api/engagements/latest/domain-summary?project=${encodeURIComponent(project)}`).catch(() => null),
      api(`/api/tools/capabilities?project=${encodeURIComponent(project)}&platform=${platform}`).catch(() => null),
    ]).then(([summary, caps]) => {
      body.innerHTML = "";
      if (caps) {
        const ready = Object.values(caps.statuses || {}).filter((s) => s.status === "ready").length;
        body.appendChild(el("div", { style: { marginBottom: "6px" } },
          [`Tools: ${ready}/${caps.total} ready`]));
      }
      if (!summary || !summary.coverage) {
        body.appendChild(el("div", { style: { color: "#94a3b8" } }, ["No domain coverage yet."]));
        return;
      }
      const dom = (summary.coverage.by_domain || {})[platform.toUpperCase()];
      if (dom) {
        body.appendChild(el("div", { style: { marginBottom: "6px" } },
          [`Coverage: ${dom.tested}/${dom.total} cells, ${dom.vulnerable} vulnerable, ${dom.skipped_no_tool} no-tool`]));
      }
      const block = (summary.by_platform || {})[platform.toUpperCase()];
      if (block && block.findings && block.findings.length) {
        const list = el("div", { style: { maxHeight: "220px", overflowY: "auto" } });
        block.findings.slice(0, 25).forEach((f) => {
          list.appendChild(el("div", { style: { borderBottom: "1px solid #1e293b", padding: "3px 0" } },
            [`[${f.severity}] ${f.title} — ${f.category} (${f.verification_status})`]));
        });
        body.appendChild(list);
      } else {
        body.appendChild(el("div", { style: { color: "#94a3b8" } }, ["No findings for this platform."]));
      }
    }).catch((err) => { body.textContent = "Failed: " + err.message; });
  }

  function mount() {
    if (document.getElementById("proxsynth-domain-panel")) return;
    const panel = el("div", {
      id: "proxsynth-domain-panel",
      style: {
        position: "fixed", right: "14px", bottom: "14px", width: "340px", maxWidth: "90vw",
        background: "rgba(2,6,23,0.94)", border: "1px solid #334155", borderRadius: "10px",
        padding: "10px 12px", color: "#e2e8f0", zIndex: "9999", fontFamily: "ui-monospace,monospace",
        boxShadow: "0 8px 24px rgba(0,0,0,0.45)",
      },
    });
    const bar = el("div", { style: { display: "flex", gap: "4px", flexWrap: "wrap", marginBottom: "8px" } });
    let active = "network";
    const project = currentProject();
    PLATFORMS.forEach((p) => {
      const btn = el("button", {
        style: {
          background: "#0f172a", color: "#22d3ee", border: "1px solid #334155",
          borderRadius: "6px", padding: "3px 8px", fontSize: "11px", cursor: "pointer",
        },
        onclick: () => { active = p; renderPanel(panel, project, active); },
      }, [p]);
      bar.appendChild(btn);
    });
    panel.appendChild(bar);
    document.body.appendChild(panel);
    renderPanel(panel, project, active);
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", mount);
  else mount();
})();
