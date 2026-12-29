/**
 * Proxsynth - OAST (Out-of-Band Application Security Testing) Component
 * Features: Multi-protocol listeners (HTTP, DNS, LDAP/JNDI), Token Generator,
 * and Autonomous Multi-Protocol Canary Sprayer (P2).
 */

window.OastModule = {
  data() {
    return {
      oastEvents: [],
      latestOastTokenData: null,
      oastVulnTypeInput: 'BLIND_SSRF',
      oastDescriptionInput: 'AI Agent Blind Vulnerability Probe',
      isGeneratingOast: false,
      oastSearchQuery: '',
      oastProtocols: { http_callback_url: '', dns: { running: false }, ldap: { running: false } },
      oastCurrentPage: 1,
      oastPageSize: 25,

      // P2: Autonomous Canary Sprayer UI State
      showOastSprayModal: false,
      isSprayingCanaries: false,
      oastSprayForm: {
        target_url: '',
        method: 'GET',
        headers_raw: '',
        body: '',
        target_params: '',
        vuln_types: ['ssrf', 'dns', 'log4j']
      },
      oastSprayResult: null
    };
  },

  methods: {
    async fetchProtocolsStatus() {
      try {
        const resp = await fetch('/api/oast/protocols/status');
        if (resp.ok) {
          this.oastProtocols = await resp.json();
        }
      } catch (err) {
        console.error('Failed to fetch protocol status:', err);
      }
    },

    async fetchOastEvents() {
      await this.fetchProtocolsStatus();
      const proj = this.selectedProject === 'ALL' ? 'all' : (this.selectedProject || 'all');
      try {
        const resp = await fetch(`/api/oast/events?project=${encodeURIComponent(proj)}&limit=100`);
        if (resp.ok) {
          const data = await resp.json();
          this.oastEvents = data.events || [];
          this.$nextTick(() => {
            if (window.lucide) lucide.createIcons();
          });
        }
      } catch (err) {
        console.error('Failed to fetch OAST events:', err);
      }
    },

    async generateNewOastToken() {
      let proj = this.selectedProject;
      if (!proj || proj === 'ALL') {
        proj = await this.resolveConcreteProject('Which project is this callback address for?');
        if (!proj) return;
      }
      this.isGeneratingOast = true;
      try {
        const resp = await fetch('/api/oast/generate', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            project: proj,
            vuln_type: this.oastVulnTypeInput,
            description: this.oastDescriptionInput
          })
        });
        if (resp.ok) {
          this.latestOastTokenData = await resp.json();
          this.showToast({
            title: 'Callback address created',
            message: `For the project ${proj}.`
          });
        }
      } catch (err) {
        window.proxsynthUi.toast('No callback address was created', String(err), 'error');
      } finally {
        this.isGeneratingOast = false;
      }
    },

    async triggerOastCanarySprayUI() {
      if (!this.oastSprayForm.target_url.trim()) {
        window.proxsynthUi.toast('Enter a target URL first', '', 'error');
        return;
      }

      let proj = this.selectedProject;
      if (!proj || proj === 'ALL') {
        proj = await this.resolveConcreteProject('Which project should this test belong to?');
        if (!proj) return;
      }

      this.isSprayingCanaries = true;
      this.oastSprayResult = null;

      let parsedHeaders = null;
      if (this.oastSprayForm.headers_raw.trim()) {
        const parsed = window.proxsynthUi.parseHeaders(this.oastSprayForm.headers_raw);
        if (parsed.bad.length) {
          window.proxsynthUi.toast('Check the headers', `"${parsed.bad[0]}" is not written as Name: value.`, 'error');
          this.isSprayingCanaries = false;
          return;
        }
        parsedHeaders = parsed.headers;
      }

      let parsedParams = null;
      if (this.oastSprayForm.target_params.trim()) {
        parsedParams = this.oastSprayForm.target_params.split(',').map(s => s.trim()).filter(Boolean);
      }

      try {
        const resp = await fetch('/api/oast/spray', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            target_url: this.oastSprayForm.target_url.trim(),
            method: this.oastSprayForm.method,
            headers: parsedHeaders,
            body: this.oastSprayForm.body,
            target_params: parsedParams,
            vuln_types: this.oastSprayForm.vuln_types,
            project: proj
          })
        });

        if (resp.ok) {
          this.oastSprayResult = await resp.json();
          this.showOastSprayModal = false;
          const count = this.oastSprayResult.total_canaries_sprayed || 0;
          const hits = this.oastSprayResult.confirmed_vulnerabilities_count || 0;
          this.showToast({
            title: hits ? 'The target called back' : 'Test sent',
            message: `${count} callback addresses in ${this.oastSprayResult.parameters_tested.length} parameters. ${hits ? hits + ' callbacks so far.' : 'A callback can still arrive later.'}`
          });
          await this.fetchOastEvents();
        } else {
          const err = await resp.text();
          window.proxsynthUi.toast('The test did not run', err, 'error');
        }
      } catch (err) {
        window.proxsynthUi.toast('The test did not run', String(err), 'error');
      } finally {
        this.isSprayingCanaries = false;
      }
    },

    async clearAllOastEvents() {
      if (!await window.proxsynthUi.confirmDialog({ title: 'Delete all recorded callbacks?', message: 'Tokens keep working. Only the received callbacks are deleted.', confirmText: 'Delete', danger: true })) return;
      const proj = this.selectedProject;
      try {
        const resp = await fetch(`/api/oast/events?project=${encodeURIComponent(proj)}`, {
          method: 'DELETE'
        });
        if (resp.ok) {
          this.oastEvents = [];
          this.showToast({
            title: 'Callbacks deleted'
          });
        }
      } catch (err) {
        console.error('Failed to clear OAST events:', err);
      }
    },

    filteredOastEvents() {
      if (!this.oastEvents) return [];
      const q = (this.oastSearchQuery || '').toLowerCase().trim();
      if (!q) return this.oastEvents;

      return this.oastEvents.filter(ev => {
        return (ev.token && ev.token.toLowerCase().includes(q)) ||
          (ev.client_ip && ev.client_ip.includes(q)) ||
          (ev.method && ev.method.toLowerCase().includes(q)) ||
          (ev.path && ev.path.toLowerCase().includes(q)) ||
          (ev.request_body && ev.request_body.toLowerCase().includes(q));
      });
    },

    oastTotalPages() {
      if (this.oastPageSize >= 999999) return 1;
      const list = this.filteredOastEvents() || [];
      return Math.max(1, Math.ceil(list.length / this.oastPageSize));
    },

    paginatedOastEvents() {
      const list = this.filteredOastEvents() || [];
      if (!list.length) return [];
      if (this.oastPageSize >= 999999) return list;
      const start = (this.oastCurrentPage - 1) * this.oastPageSize;
      return list.slice(start, start + this.oastPageSize);
    },

    setOastPage(p) {
      const total = this.oastTotalPages();
      this.oastCurrentPage = Math.max(1, Math.min(total, p));
      this.$nextTick(() => {
        if (window.lucide) window.lucide.createIcons();
      });
    },

    setOastPageSize(sz) {
      this.oastPageSize = sz === 'ALL' ? 999999 : parseInt(sz, 10);
      this.oastCurrentPage = 1;
      this.$nextTick(() => {
        if (window.lucide) window.lucide.createIcons();
      });
    },

    oastPageStartItem() {
      const list = this.filteredOastEvents() || [];
      if (!list.length) return 0;
      return (this.oastCurrentPage - 1) * (this.oastPageSize >= 999999 ? list.length : this.oastPageSize) + 1;
    },

    oastPageEndItem() {
      const list = this.filteredOastEvents() || [];
      if (!list.length) return 0;
      if (this.oastPageSize >= 999999) return list.length;
      return Math.min(this.oastCurrentPage * this.oastPageSize, list.length);
    }
  }
};
