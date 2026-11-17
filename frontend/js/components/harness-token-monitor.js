/**
 * ProxSynth AI Pentesting Harness - Token Economy & Semantic Context Component
 * WAI-ARIA Accessible Tablist, Keyboard Navigation, and Live Metric Engine
 */

(function () {
  'use strict';

  class HarnessTokenMonitor {
    constructor(container) {
      this.container = typeof container === 'string' ? document.getElementById(container) : container;
      if (!this.container) return;

      this.state = {
        totalTokensSaved: 148250,
        compressionPct: 93.4,
        totalRawTokens: 158720,
        activeTier: 'Cognitive Hexagon (7 Tools)',
        rawSample: `GET /api/v1/profile HTTP/1.1\nHost: target.local\nAuthorization: Bearer eyJhbGciOi...\n\nHTTP/1.1 200 OK\nContent-Type: text/html\nContent-Length: 48210\n\n<html><head><title>User Profile</title><style>...</style></head><body><form action="/api/v1/update" method="POST"><input name="username" value="admin"/><input name="role" value="ADMIN"/><input name="csrf_token" value="abc123xyz"/></form><div>[48,000 bytes of boilerplate SVG/CSS/HTML]</div></body></html>`,
        distilledSample: `### [Distilled Security View: HTML DOM]\n**Page Title**: User Profile\n\n**Interactive Forms (1)**:\n- Form #1: \`POST /api/v1/update\` | Inputs: [username (text), role (text), csrf_token (hidden)]\n\n**Discovered API Endpoints & Links (1)**:\n- \`/api/v1/update\`\n\n**Stats**: 48,210 bytes -> 340 bytes | 99.3% Tokens Saved (approx 85 tokens)`
      };

      this.render();
      this.bindEvents();
    }

    render() {
      this.container.innerHTML = `
        <section class="harness-token-bar" role="region" aria-label="AI Harness Token Economy Monitor">
          <div class="harness-metrics-group">
            <div class="harness-metric-item">
              <span class="harness-metric-label">AI Tokens Saved</span>
              <span class="harness-metric-value text-success" id="harness-tokens-saved-val">
                <i data-lucide="zap" class="w-4 h-4 text-emerald-400"></i>
                <span class="tabular-nums">${this.state.totalTokensSaved.toLocaleString()}</span>
              </span>
            </div>

            <div class="harness-metric-item">
              <span class="harness-metric-label">Compression Ratio</span>
              <span class="harness-savings-badge" id="harness-compression-badge">
                <i data-lucide="arrow-down-right" class="w-3.5 h-3.5"></i>
                <span class="tabular-nums">${this.state.compressionPct}%</span> Token Reduction
              </span>
            </div>

            <div class="harness-metric-item">
              <span class="harness-metric-label">Harness Schema Tier</span>
              <span class="harness-tier-pill">
                <i data-lucide="shield-check" class="w-3.5 h-3.5 text-cyan-400"></i>
                ${this.state.activeTier}
              </span>
            </div>
          </div>

          <div>
            <button type="button" class="harness-btn-interactive" id="harness-inspect-toggle-btn" aria-expanded="false" aria-controls="harness-context-drawer">
              <i data-lucide="sparkles" class="w-4 h-4 text-cyan-400"></i>
              <span>Inspect AI Context Distillation</span>
            </button>
          </div>
        </section>

        <div id="harness-context-drawer" class="harness-context-box" hidden aria-hidden="true">
          <div class="harness-tabs" role="tablist" aria-label="Payload Context Views">
            <button type="button" class="harness-tab-btn" role="tab" id="tab-distilled" aria-selected="true" aria-controls="panel-distilled" tabindex="0">
              <i data-lucide="sparkles" class="w-3.5 h-3.5 inline mr-1 text-cyan-400"></i> Distilled LLM Context (85 tokens)
            </button>
            <button type="button" class="harness-tab-btn" role="tab" id="tab-raw" aria-selected="false" aria-controls="panel-raw" tabindex="-1">
              <i data-lucide="file-text" class="w-3.5 h-3.5 inline mr-1 text-slate-400"></i> Raw Intercepted Payload (12,050 tokens)
            </button>
          </div>

          <div id="panel-distilled" class="harness-tab-panel" role="tabpanel" aria-labelledby="tab-distilled">
            <code>${this.escapeHtml(this.state.distilledSample)}</code>
          </div>

          <div id="panel-raw" class="harness-tab-panel" role="tabpanel" aria-labelledby="tab-raw" hidden>
            <code>${this.escapeHtml(this.state.rawSample)}</code>
          </div>
        </div>
      `;

      if (window.lucide && typeof window.lucide.createIcons === 'function') {
        window.lucide.createIcons();
      }
    }

    bindEvents() {
      const toggleBtn = this.container.querySelector('#harness-inspect-toggle-btn');
      const drawer = this.container.querySelector('#harness-context-drawer');
      const tabs = Array.from(this.container.querySelectorAll('[role="tab"]'));
      const panels = Array.from(this.container.querySelectorAll('[role="tabpanel"]'));

      // 1. Toggle Drawer
      if (toggleBtn && drawer) {
        toggleBtn.addEventListener('click', () => {
          const isExpanded = toggleBtn.getAttribute('aria-expanded') === 'true';
          toggleBtn.setAttribute('aria-expanded', String(!isExpanded));
          drawer.hidden = isExpanded;
          drawer.setAttribute('aria-hidden', String(isExpanded));
        });
      }

      // 2. Tab Navigation with full WAI-ARIA keyboard support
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
          this.state.totalRawTokens) *
          100).toFixed(1)
      );

      const valEl = this.container.querySelector('#harness-tokens-saved-val span');
      const badgeEl = this.container.querySelector('#harness-compression-badge span');
      
      // Smooth optical count-up animation
      if (valEl && saved > 0) {
        const targetVal = this.state.totalTokensSaved;
        const startTime = performance.now();
        const duration = 400; // ms

        const step = (now) => {
          const progress = Math.min(1, (now - startTime) / duration);
          const current = Math.floor(startVal + (targetVal - startVal) * progress);
          valEl.textContent = current.toLocaleString();
          if (progress < 1) {
            requestAnimationFrame(step);
          } else {
            valEl.textContent = targetVal.toLocaleString();
          }
        };
        requestAnimationFrame(step);
      } else if (valEl) {
        valEl.textContent = this.state.totalTokensSaved.toLocaleString();
      }

      if (badgeEl) badgeEl.textContent = `${this.state.compressionPct}%`;
    }

    escapeHtml(str) {
      return str
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#039;');
    }
  }

  // Expose to window for global access and modular instantiation
  window.HarnessTokenMonitor = HarnessTokenMonitor;

  document.addEventListener('DOMContentLoaded', () => {
    const mountPoint = document.getElementById('harness-token-monitor-mount');
    if (mountPoint) {
      window.proxsynthHarnessMonitor = new HarnessTokenMonitor(mountPoint);
    }
  });
})();
