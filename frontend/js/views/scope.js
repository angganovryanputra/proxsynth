/* Proxsynth Scope view helper module (P3 modularization).
   Synchronizes strict-mode / fail-closed state with EngagementScope and project. */
(function () {
  if (window.proxsynthScope) return;

  // Shared UI core (core/ui.js) — consume proxsynthUi instead of duplicating boilerplate.
  function api(path, opts) { return window.proxsynthUi.api(path, opts); }
  function getApp() { return window.proxsynthUi.getApp(); }
  function project() {
    var a = getApp();
    var p = a ? String(a.selectedProject || "").trim() : "default";
    return (!p || p.toUpperCase() === "ALL") ? "default" : p;
  }
  function loadEngagementScope(projectName) {
    return api("/api/projects/" + encodeURIComponent(projectName || project()) + "/engagement-scope")
      .then(function (r) { return r.ok ? r.json() : null; });
  }
  function saveEngagementScope(fields, projectName) {
    return api("/api/projects/" + encodeURIComponent(projectName || project()) + "/engagement-scope", {
      method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(fields || {}),
    }).then(function (r) {
      if (!r.ok) {
        return r.json().catch(function () { return {}; }).then(function (d) {
          throw new Error((d && (d.detail || d.message)) || ("HTTP " + r.status));
        });
      }
      return r.json();
    });
  }
  function open() { var a = getApp(); if (a) { a.currentAppTab = "scope"; if (typeof a.fetchScopeConfig === "function") a.fetchScopeConfig(); } }
  function renderScopeBanner() {
    var mount = document.getElementById("scopeAllProjectBanner");
    if (!mount) return;
    clearNode(mount);
    if (window.proxsynthUi && window.proxsynthUi.isGlobalProject()) {
      window.proxsynthUi.renderAllProjectBanner(mount);
    }
  }
  function clearNode(n) { while (n && n.firstChild) n.removeChild(n.firstChild); }

  window.proxsynthScope = {
    open: open, project: project,
    loadEngagementScope: loadEngagementScope,
    saveEngagementScope: saveEngagementScope,
    renderBanner: renderScopeBanner,
  };
  window.addEventListener("proxsynth-project-changed", function () {
    renderScopeBanner();
    var a = getApp();
    if (a && a.currentAppTab === "scope" && typeof a.fetchScopeConfig === "function") a.fetchScopeConfig();
  });
  document.addEventListener("DOMContentLoaded", function () { setTimeout(renderScopeBanner, 500); });
  window.proxsynthUi.startVisibleInterval(function () {
    if (document.hidden) return;
    var a = getApp();
    if (a && a.currentAppTab === "scope") renderScopeBanner();
  }, 1500);
})();
