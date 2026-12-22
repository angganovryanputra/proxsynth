/**
 * ProxSynth AI Pentesting Harness - Token Economy & Semantic Context Component
 * WAI-ARIA Accessible Tablist, Keyboard Navigation, and Live Metric Engine.
 * Safe DOM construction only (window.proxsynthUi.el / createElement + textContent).
 */

(function () {
  'use strict';

  function h(tag, attrs, children) {
    if (window.proxsynthUi && typeof window.proxsynthUi.el === 'function') {
      return window.proxsynthUi.el(tag, attrs, children);
    }
    var node = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) {
      var v = attrs[k];
      if (k === 'class') node.className = v;
      else if (k === 'text') node.textContent = v;
      else if (k === 'style' && typeof v === 'object') Object.assign(node.style, v);
      else if (k.indexOf('on') === 0 && typeof v === 'function') node.addEventListener(k.slice(2), v);
      else if (k === 'hidden' || k === 'disabled') node[k] = Boolean(v);
      else if (v !== null && v !== undefined) node.setAttribute(k, String(v));
    });
    (children || []).forEach(function (c) {
      if (c === null || c === undefined) return;
      if (typeof c === 'string' || typeof c === 'number') node.appendChild(document.createTextNode(String(c)));
      else if (c.nodeType) node.appendChild(c);
    });
    return node;
  }

  function clearNode(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }

  class HarnessTokenMonitor {
    constructor(container) {
      this.container = typeof container === 'string' ? document.getElementById(container) : container;
      if (!this.container) return;

      this.state = {
        totalTokensSaved: 0,
        compressionPct: 0,
        totalRawTokens: 0,
        activeTier: 'Cognitive Hexagon (8 Super-Tools)',
        liveStats: null,
        preview: true,
        rawSample: 'GET /api/v1/profile HTTP/1.1\nHost: target.local\nAuthorization: Bearer <redacted>\n\nHTTP/1.1 200 OK\nContent-Type: text/html\nContent-Length: 48210\n\n<html><head><title>User Profile</title></head><body><form action="/api/v1/update" method="POST"><input name="username" value="admin"/><input name="role" value="ADMIN"/><input name="csrf_token" value="abc123xyz"/></form></body></html>',
        distilledSample: '### [Example Distillation Preview: HTML DOM]\n**Page Title**: User Profile\n\n**Interactive Forms (1)**:\n- Form #1: `POST /api/v1/update` | Inputs: [username (text), role (text), csrf_token (hidden)]\n\n**Discovered API Endpoints & Links (1)**:\n- `/api/v1/update`'
      };

      this.render();
      this.bindEvents();
      this.fetchLiveStats();
    }

    fetchLiveStats() {
      var api = (window.proxsynthUi && typeof window.proxsynthUi.api === 'function')
        ? window.proxsynthUi.api
        : (window.proxsynthApi && typeof window.proxsynthApi.apiFetch === 'function' ? window.proxsynthApi.apiFetch : null);
      if (!api) return;
      var self = this;
      Promise.resolve(api('/api/stats')).then(function (res) {
        if (!res || !res.ok) return null;
        return res.json();
      }).then(function (data) {
        if (!data || !self.container || !self.container.isConnected) return;
        self.state.liveStats = data;
        self.state.preview = false;
        self.render();
        self.bindEvents();
      }).catch(function () { });
    }

    render() {
      if (!this.container) return;
      clearNode(this.container);
      var st = this.state;
      var live = st.liveStats || {};
      var requests = Number(live.total_requests || 0);
      var confirmed = Number(live.confirmed_findings || 0);
      var potential = Number(live.potential_findings || 0);

      var bar = h('section', { class: 'harness-token-bar', role: 'region', 'aria-label': 'AI Harness Token Economy Monitor' }, [
        h('div', { class: 'harness-metrics-group' }, [
          h('div', { class: 'harness-metric-item' }, [
            h('span', { class: 'harness-metric-label', text: 'HTTP Requests Logged' }),
            h('span', { class: 'harness-savings-badge', id: 'harness-live-requests' }, [
              h('i', { 'data-lucide': 'activity', class: 'w-3.5 h-3.5' }),
              h('span', { class: 'tabular-nums', text: requests.toLocaleString() }),
            ]),
          ]),
          h('div', { class: 'harness-metric-item' }, [
            h('span', { class: 'harness-metric-label', text: 'Findings (Confirmed / Potential)' }),
            h('span', { class: 'harness-savings-badge', id: 'harness-live-findings' }, [
              h('i', { 'data-lucide': 'shield-alert', class: 'w-3.5 h-3.5' }),
              h('span', { class: 'tabular-nums', text: confirmed.toLocaleString() + ' / ' + potential.toLocaleString() }),
            ]),
          ]),
          h('div', { class: 'harness-metric-item' }, [
            h('span', { class: 'harness-metric-label', text: 'Session Tokens Saved (est.)' }),
            h('span', { class: 'harness-metric-value text-success', id: 'harness-tokens-saved-val' }, [
              h('i', { 'data-lucide': 'zap', class: 'w-4 h-4 text-emerald-400' }),
              h('span', { class: 'tabular-nums', text: st.totalTokensSaved.toLocaleString() }),
            ]),
          ]),
          h('div', { class: 'harness-metric-item' }, [
            h('span', { class: 'harness-metric-label', text: 'Compression Ratio' }),
            h('span', { class: 'harness-savings-badge', id: 'harness-compression-badge' }, [
              h('i', { 'data-lucide': 'arrow-down-right', class: 'w-3.5 h-3.5' }),
              h('span', { class: 'tabular-nums', text: String(st.compressionPct) + '%' }),
              ' Token Reduction',
            ]),
          ]),
          h('div', { class: 'harness-metric-item' }, [
            h('span', { class: 'harness-metric-label', text: 'Harness Schema Tier' }),
            h('span', { class: 'harness-tier-pill' }, [
              h('i', { 'data-lucide': 'shield-check', class: 'w-3.5 h-3.5 text-cyan-400' }),
              st.activeTier,
            ]),
          ]),
        ]),
        h('div', {}, [
          h('button', {
            type: 'button',
            class: 'harness-btn-interactive',
            id: 'harness-inspect-toggle-btn',
            'aria-expanded': 'false',
            'aria-controls': 'harness-context-drawer',
            onclick: null,
          }, [
            h('i', { 'data-lucide': 'sparkles', class: 'w-4 h-4 text-cyan-400' }),
            h('span', { text: 'Inspect Context Distillation Preview' }),
          ]),
        ]),
      ]);

      var drawer = h('div', {
        id: 'harness-context-drawer',
        class: 'harness-context-box',
        hidden: true,
        'aria-hidden': 'true',
      }, [
        h('div', {
          style: { padding: '6px 10px', fontSize: '10px', color: 'var(--ds-ink-dim)', borderBottom: '1px solid var(--ds-line)', fontFamily: 'var(--ds-mono)' },
          text: 'Example Distillation Preview (illustrative sample; live request/finding counts above come from /api/stats when available)',
        }),
        h('div', { class: 'harness-tabs', role: 'tablist', 'aria-label': 'Payload Context Views' }, [
          h('button', {
            type: 'button', class: 'harness-tab-btn', role: 'tab', id: 'tab-distilled',
            'aria-selected': 'true', 'aria-controls': 'panel-distilled', tabindex: '0',
          }, [
            h('i', { 'data-lucide': 'sparkles', class: 'w-3.5 h-3.5 inline mr-1 text-cyan-400' }),
            ' Example Distillation Preview (LLM Context)',
          ]),
          h('button', {
            type: 'button', class: 'harness-tab-btn', role: 'tab', id: 'tab-raw',
            'aria-selected': 'false', 'aria-controls': 'panel-raw', tabindex: '-1',
          }, [
            h('i', { 'data-lucide': 'file-text', class: 'w-3.5 h-3.5 inline mr-1 text-slate-400' }),
            ' Example Raw Intercepted Payload',
          ]),
        ]),
        h('div', { id: 'panel-distilled', class: 'harness-tab-panel', role: 'tabpanel', 'aria-labelledby': 'tab-distilled' }, [
          h('code', { text: st.distilledSample }),
        ]),
        h('div', { id: 'panel-raw', class: 'harness-tab-panel', role: 'tabpanel', 'aria-labelledby': 'tab-raw', hidden: true }, [
          h('code', { text: st.rawSample }),
        ]),
      ]);

      this.container.appendChild(bar);
      this.container.appendChild(drawer);

      try {
        if (typeof window.safeCreateIcons === 'function') window.safeCreateIcons();
        else if (window.lucide && typeof window.lucide.createIcons === 'function') window.lucide.createIcons();
      } catch (e) { }
    }

    bindEvents() {
      const toggleBtn = this.container.querySelector('#harness-inspect-toggle-btn');
      const drawer = this.container.querySelector('#harness-context-drawer');
      const tabs = Array.from(this.container.querySelectorAll('[role="tab"]'));
      const panels = Array.from(this.container.querySelectorAll('[role="tabpanel"]'));

      if (toggleBtn && drawer) {
        toggleBtn.addEventListener('click', () => {
          const isExpanded = toggleBtn.getAttribute('aria-expanded') === 'true';
          toggleBtn.setAttribute('aria-expanded', String(!isExpanded));
          drawer.hidden = isExpanded;
          drawer.setAttribute('aria-hidden', String(isExpanded));
        });
      }

      tabs.forEach((tab, index) => {
        tab.addEventListener('click', () => this.switchTab(tab, tabs, panels));

        tab.addEventListener('keydown', (e) => {
          let targetIndex = null;
          if (e.key === 'ArrowRight' || e.key === 'ArrowDown') {
            targetIndex = (index + 1) % tabs.length;
          } else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') {
            targetIndex = (index - 1 + tabs.length) % tabs.length;
          } else if (e.key === 'Home') {
            targetIndex = 0;
          } else if (e.key === 'End') {
            targetIndex = tabs.length - 1;
          }

          if (targetIndex !== null) {
            e.preventDefault();
            tabs[targetIndex].focus();
            this.switchTab(tabs[targetIndex], tabs, panels);
          }
        });
      });
    }

    switchTab(selectedTab, tabs, panels) {
      tabs.forEach((tab) => {
        const isSelected = tab === selectedTab;
        tab.setAttribute('aria-selected', String(isSelected));
        tab.setAttribute('tabindex', isSelected ? '0' : '-1');
      });

      const targetPanelId = selectedTab.getAttribute('aria-controls');
      panels.forEach((panel) => {
        panel.hidden = panel.id !== targetPanelId;
      });
    }

    recordSavings(rawBytes, distilledBytes) {
      const rawTokens = Math.max(1, Math.round(rawBytes / 4));
      const distTokens = Math.max(1, Math.round(distilledBytes / 4));
      const saved = Math.max(0, rawTokens - distTokens);

      const startVal = this.state.totalTokensSaved;
      this.state.totalTokensSaved += saved;
      this.state.totalRawTokens += rawTokens;
      this.state.compressionPct = Number(
        (((this.state.totalRawTokens - (this.state.totalRawTokens - this.state.totalTokensSaved)) /
          Math.max(1, this.state.totalRawTokens)) *
          100).toFixed(1)
      );

      const valEl = this.container.querySelector('#harness-tokens-saved-val span');
      const badgeEl = this.container.querySelector('#harness-compression-badge span');

      if (valEl && saved > 0) {
        const targetVal = this.state.totalTokensSaved;
        const startTime = performance.now();
        const duration = 400;
        const step = (now) => {
          const progress = Math.min(1, (now - startTime) / duration);
          const current = Math.floor(startVal + (targetVal - startVal) * progress);
          valEl.textContent = current.toLocaleString();
          if (progress < 1) requestAnimationFrame(step);
          else valEl.textContent = targetVal.toLocaleString();
        };
        requestAnimationFrame(step);
      } else if (valEl) {
        valEl.textContent = this.state.totalTokensSaved.toLocaleString();
      }
      if (badgeEl) badgeEl.textContent = `${this.state.compressionPct}%`;
    }
  }

  window.HarnessTokenMonitor = HarnessTokenMonitor;

  document.addEventListener('DOMContentLoaded', () => {
    const mountPoint = document.getElementById('harness-token-monitor-mount');
    if (mountPoint) {
      window.proxsynthHarnessMonitor = new HarnessTokenMonitor(mountPoint);
    }
  });
})();
