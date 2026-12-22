/* Proxsynth Scope view helper module (P3 modularization).
   Synchronizes strict-mode / fail-closed state with EngagementScope and project. */
(function () {
  if (window.proxsynthScope) return;
  function api(path, opts) {
    if (window.proxsynthApi && window.proxsynthApi.apiFetch) return window.proxsynthApi.apiFetch(path, opts);
    return fetch(path, opts);
  }
  function getApp() {
    try { if (window.Alpine && Alpine.$data) return Alpine.$data(document.querySelector("[x-data]")); } catch (e) { }
    return null;
  }
  function project() {
    var a = getApp();
    var p = a ? a.selectedProject : "default";
    return (!p || p === "ALL") ? "default" : p;
  }
  function loadEngagementScope(projectName) {
    return api("/api/projects/" + encodeURIComponent(projectName || project()) + "/engagement-scope")
      .then(function (r) { return r.ok ? r.json() : null; });
  }
  function saveEngagementScope(fields, projectName) {
    return api("/api/projects/" + encodeURIComponent(projectName || project()) + "/engagement-scope", {
      method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(fields || {}),
    }).then(function (r) { return r.json(); });
  }
  function open() { var a = getApp(); if (a) { a.currentAppTab = "scope"; if (typeof a.fetchScopeConfig === "function") a.fetchScopeConfig(); } }
  window.proxsynthScope = {
    open: open, project: project,
    loadEngagementScope: loadEngagementScope,
    saveEngagementScope: saveEngagementScope,
  };
  window.addEventListener("proxsynth-project-changed", function () {
    var a = getApp();
    if (a && a.currentAppTab === "scope" && typeof a.fetchScopeConfig === "function") a.fetchScopeConfig();
  });
})();
