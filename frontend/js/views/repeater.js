/* Proxsynth Repeater view helper module (P3 modularization).
   Provides shared API for opening tabs, sending requests and keyboard shortcuts. */
(function () {
  if (window.proxsynthRepeater) return;
  function getApp() {
    try { if (window.Alpine && Alpine.$data) return Alpine.$data(document.querySelector("[x-data]")); } catch (e) { }
    return null;
  }
  function open() { var a = getApp(); if (a) a.currentAppTab = "repeater"; }
  function addTab(tab, name) {
    var a = getApp();
    if (!a || typeof a.addRepeaterTab !== "function") return;
    a.addRepeaterTab(tab || { method: "GET", url: "", headersRaw: "{}", body: "" }, name || "Repeater");
    a.currentAppTab = "repeater";
  }
  function sendActive() {
    var a = getApp();
    if (a && typeof a.sendRepeaterRequest === "function") return a.sendRepeaterRequest();
  }
  window.proxsynthRepeater = { open: open, addTab: addTab, sendActive: sendActive };
  window.addEventListener("keydown", function (e) {
    var a = getApp();
    if (!a || a.currentAppTab !== "repeater") return;
    if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
      e.preventDefault();
      sendActive();
    }
  });
})();
