/* Proxsynth Autonomous Ops / Campaigns helper module (P3 modularization).
   Tracks the active campaign id for Live Agent Terminal controls and keeps the
   campaign view in sync with WebSocket telemetry. */
(function () {
  if (window.proxsynthCampaigns) return;
  var lastList = [];
  function api(path, opts) {
    if (window.proxsynthApi && window.proxsynthApi.apiFetch) return window.proxsynthApi.apiFetch(path, opts);
    return fetch(path, opts);
  }
  function getApp() {
    try { if (window.Alpine && Alpine.$data) return Alpine.$data(document.querySelector("[x-data]")); } catch (e) { }
    return null;
  }
  function refresh() {
    return api("/api/campaigns").then(function (r) { return r.ok ? r.json() : null; }).then(function (d) {
      if (!d) return;
      lastList = d.campaigns || [];
      var active = null;
      for (var i = 0; i < lastList.length; i++) {
        var st = String(lastList[i].status || "").toUpperCase();
        if (st === "RUNNING" || st === "PAUSED") { active = lastList[i]; break; }
      }
      if (!active && lastList.length) active = lastList[0];
      if (active) {
        var cid = active.campaign_id || active.id || "";
        if (cid) {
          try { localStorage.setItem("proxsynth_active_campaign_id", cid); } catch (e) { }
          var a = getApp();
          if (a) a.activeCampaignId = cid;
        }
      }
    }).catch(function () { });
  }
  function open() { var a = getApp(); if (a) { a.currentAppTab = "campaign"; if (typeof a.fetchCampaignData === "function") a.fetchCampaignData(); } }
  window.proxsynthCampaigns = { refresh: refresh, open: open, list: function () { return lastList; } };
  window.addEventListener("proxsynth-project-changed", function () { setTimeout(refresh, 200); });
  document.addEventListener("DOMContentLoaded", function () { setTimeout(refresh, 1200); });
})();
