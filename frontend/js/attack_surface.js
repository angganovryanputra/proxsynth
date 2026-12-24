/**
 * Proxsynth - Attack Surface Knowledge Graph & Interactive Kill Chain Component
 */

window.AttackSurfaceModule = {
  data() {
    return {
      attackSurfaceData: { summary: {}, assets: [] },
      attackSurfaceSearch: '',
      attackSurfaceStatusFilter: 'ALL',
      assetCurrentPage: 1,
      assetPageSize: 10,
      selectedAssetId: null,
      showAddAssetModal: false,
      newAssetForm: {
        host: '',
        ip: '',
        os_info: '',
        tags: '',
        notes: ''
      },
      showAddServiceModal: false,
      newServiceForm: {
        host: '',
        port: 80,
        protocol: 'tcp',
        service_name: 'http',
        banner: '',
        state: 'open'
      },
      attackPathsData: null,
      showAttackPathsModal: false,
      isGeneratingAttackPaths: false,
      featureMapData: null,
      showFeatureMapModal: false,
      isLoadingFeatureMap: false,
      attackGraphViewMode: 'visual', // 'visual' | 'chains' | 'mermaid'
      interactiveGraphData: null,
      interactiveGraphFilter: 'ALL',
      interactiveGraphCluster: 'asset',
      selectedGraphNode: null,
      isExecutingChain: false,
      chainExecutionResult: null,
      showPocModal: false,
      pocModalData: null,
      pocActiveTab: 'python', // 'python' | 'curl' | 'dossier'
      isGeneratingPoc: false,
      isInferringRoutes: false
    };
  },

  methods: {
    async fetchAttackSurface() {
      const proj = this.selectedProject || 'default';
      try {
        const resp = await fetch(`/api/targets/graph?project=${encodeURIComponent(proj)}`);
        if (resp.ok) {
          this.attackSurfaceData = await resp.json();
          this.$nextTick(() => {
            if (window.lucide) lucide.createIcons();
          });
        }
      } catch (err) {
        console.error('Failed to fetch attack surface graph:', err);
      }
    },

    filteredAssets() {
      if (!this.attackSurfaceData || !this.attackSurfaceData.assets) return [];
      const q = (this.attackSurfaceSearch || '').toLowerCase().trim();
      const statusF = this.attackSurfaceStatusFilter || 'ALL';

      return this.attackSurfaceData.assets.filter(a => {
        const hostMatch = !q || (a.host && a.host.toLowerCase().includes(q)) || (a.ip && a.ip.includes(q)) || (a.os_info && a.os_info.toLowerCase().includes(q));
        if (!hostMatch) return false;

        if (statusF !== 'ALL') {
          const hasMatchingStatus = (a.endpoints || []).some(ep => ep.tested_status === statusF);
          if (!hasMatchingStatus) return false;
        }
        return true;
      });
    },

    assetTotalPages() {
      if (this.assetPageSize >= 999999) return 1;
      const list = this.filteredAssets() || [];
      return Math.max(1, Math.ceil(list.length / this.assetPageSize));
    },

    paginatedAssets() {
      const list = this.filteredAssets() || [];
      if (!list.length) return [];
      if (this.assetPageSize >= 999999) return list;
      const start = (this.assetCurrentPage - 1) * this.assetPageSize;
      return list.slice(start, start + this.assetPageSize);
    },

    setAssetPage(p) {
      const total = this.assetTotalPages();
      this.assetCurrentPage = Math.max(1, Math.min(total, p));
      this.$nextTick(() => { if (window.lucide) window.lucide.createIcons(); });
    },

    setAssetPageSize(sz) {
      this.assetPageSize = sz === 'ALL' ? 999999 : parseInt(sz, 10);
      this.assetCurrentPage = 1;
      this.$nextTick(() => { if (window.lucide) window.lucide.createIcons(); });
    },

    assetPageStartItem() {
      const list = this.filteredAssets() || [];
      if (!list.length) return 0;
      return (this.assetCurrentPage - 1) * (this.assetPageSize >= 999999 ? list.length : this.assetPageSize) + 1;
    },

    assetPageEndItem() {
      const list = this.filteredAssets() || [];
      if (!list.length) return 0;
      if (this.assetPageSize >= 999999) return list.length;
      return Math.min(this.assetCurrentPage * this.assetPageSize, list.length);
    },

    async saveNewAsset() {
      if (!this.newAssetForm.host) {
        alert('Hostname/Domain is required.');
        return;
      }
      let proj = this.selectedProject;
      if (!proj || proj === 'ALL') {
        proj = typeof this.resolveConcreteProject === 'function'
          ? this.resolveConcreteProject('Select target project to register this asset:')
          : prompt('Please enter target project for this asset:', 'default');
        if (!proj) return;
      }
      try {
        const payload = {
          project: proj,
          host: this.newAssetForm.host,
          ip: this.newAssetForm.ip,
          os_info: this.newAssetForm.os_info,
          tags: this.newAssetForm.tags ? this.newAssetForm.tags.split(',').map(t => t.trim()) : [],
          notes: this.newAssetForm.notes
        };
        const resp = await fetch('/api/targets/assets', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });
        if (resp.ok) {
          this.showAddAssetModal = false;
          this.newAssetForm = { host: '', ip: '', os_info: '', tags: '', notes: '' };
          await this.fetchAttackSurface();
        }
      } catch (err) {
        alert('Failed to save asset: ' + err);
      }
    },

    async saveNewService() {
      if (!this.newServiceForm.host || !this.newServiceForm.port) {
        alert('Host and Port are required.');
        return;
      }
      let proj = this.selectedProject;
      if (!proj || proj === 'ALL') {
        proj = typeof this.resolveConcreteProject === 'function'
          ? this.resolveConcreteProject('Select target project to register this service:')
          : prompt('Please enter target project for this service:', 'default');
        if (!proj) return;
      }
      try {
        const payload = {
          project: proj,
          host: this.newServiceForm.host,
          port: parseInt(this.newServiceForm.port),
          protocol: this.newServiceForm.protocol || 'tcp',
          service_name: this.newServiceForm.service_name || 'unknown',
          banner: this.newServiceForm.banner || '',
          state: this.newServiceForm.state || 'open'
        };
        const resp = await fetch('/api/targets/services', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });
        if (resp.ok) {
          this.showAddServiceModal = false;
          await this.fetchAttackSurface();
        }
      } catch (err) {
        alert('Failed to save service: ' + err);
      }
    },

    async updateEndpointStatus(endpointId, newStatus) {
      try {
        const resp = await fetch(`/api/targets/endpoints/${endpointId}`, {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ tested_status: newStatus })
        });
        if (resp.ok) {
          await this.fetchAttackSurface();
        }
      } catch (err) {
        console.error('Failed to update endpoint status:', err);
      }
    },

    async deleteAsset(assetId) {
      if (!confirm(`Are you sure you want to delete asset #${assetId} and all associated services/endpoints?`)) return;
      try {
        const resp = await fetch(`/api/targets/assets/${assetId}`, { method: 'DELETE' });
        if (resp.ok) {
          if (this.showToast) {
            this.showToast({ title: 'Asset Deleted', message: `Target asset #${assetId} removed.` });
          }
          await this.fetchAttackSurface();
        }
      } catch (err) {
        console.error('Failed to delete asset:', err);
      }
    },

    async deleteEndpoint(endpointId) {
      if (!confirm(`Are you sure you want to delete endpoint #${endpointId}?`)) return;
      try {
        const resp = await fetch(`/api/targets/endpoints/${endpointId}`, { method: 'DELETE' });
        if (resp.ok) {
          if (this.showToast) {
            this.showToast({ title: 'Endpoint Deleted', message: `Endpoint #${endpointId} removed from attack surface.` });
          }
          await this.fetchAttackSurface();
        }
      } catch (err) {
        console.error('Failed to delete endpoint:', err);
      }
    },

    async deleteService(serviceId) {
      if (!confirm(`Are you sure you want to remove service #${serviceId}?`)) return;
      try {
        const resp = await fetch(`/api/targets/services/${serviceId}`, { method: 'DELETE' });
        if (resp.ok) {
          if (this.showToast) {
            this.showToast({ title: 'Service Removed', message: `Port/Service #${serviceId} removed.` });
          }
          await this.fetchAttackSurface();
        }
      } catch (err) {
        console.error('Failed to delete service:', err);
      }
    },

    async clearAttackSurface() {
      const proj = this.selectedProject || 'default';
      const promptText = proj === 'ALL'
        ? 'Are you sure you want to CLEAR ALL attack surface assets across ALL projects?'
        : `Are you sure you want to CLEAR ALL attack surface assets for project '${proj}'?`;
      if (!confirm(promptText)) return;

      try {
        const resp = await fetch(`/api/targets/graph?project=${encodeURIComponent(proj)}`, { method: 'DELETE' });
        if (resp.ok) {
          const res = await resp.json();
          if (this.showToast) {
            this.showToast({
              title: 'Attack Surface Cleared',
              message: `Cleared ${res.deleted_assets || 0} assets from attack surface.`
            });
          }
          await this.fetchAttackSurface();
        }
      } catch (err) {
        alert('Failed to clear attack surface: ' + err);
      }
    },

    sendEndpointToRepeater(ep) {
      if (!ep || !ep.url) return;
      this.currentAppTab = 'repeater';
      const activeTab = this.activeRepeaterTab;
      if (activeTab) {
        activeTab.url = ep.url;
        activeTab.method = ep.method || 'GET';
      }
      this.$nextTick(() => {
        if (window.lucide) lucide.createIcons();
      });
    },

    async inferHiddenEndpoints() {
      let proj = this.selectedProject;
      if (!proj || proj === 'ALL') {
        proj = typeof this.resolveConcreteProject === 'function'
          ? this.resolveConcreteProject('Select target project to infer hidden endpoints:')
          : prompt('Please enter target project to infer routes:', 'default');
        if (!proj) return;
      }
      this.isInferringRoutes = true;
      try {
        const resp = await fetch(`/api/attack-surface/infer?project=${encodeURIComponent(proj)}`, { method: 'POST' });
        if (resp.ok) {
          const data = await resp.json();
          if (this.showToast) {
            this.showToast({
              title: 'Endpoints Inferred',
              message: `Successfully synthesized and mapped ${data.inferred_count || 0} speculative API routes for '${proj}'!`
            });
          }
          await this.fetchAttackSurface();
        } else {
          alert('Failed to infer endpoints');
        }
      } catch (err) {
        alert('Failed to infer endpoints: ' + err);
      } finally {
        this.isInferringRoutes = false;
      }
    },

    async viewFeatureMap() {
      this.isLoadingFeatureMap = true;
      const proj = this.selectedProject === 'ALL' ? 'all' : (this.selectedProject || 'default');
      try {
        const resp = await fetch(`/api/feature-graph?project=${encodeURIComponent(proj)}&rebuild=true`);
        if (resp.ok) {
          this.featureMapData = await resp.json();
          this.showFeatureMapModal = true;
          this.$nextTick(() => {
            if (window.lucide) lucide.createIcons();
            setTimeout(() => { try { this.renderFeatureMapSvg(); } catch (e) { } }, 60);
          });
        } else {
          alert('Failed to map application features');
        }
      } catch (err) {
        alert('Failed to map application features: ' + err);
      } finally {
        this.isLoadingFeatureMap = false;
      }
    },

    async viewAttackPaths() {
      this.isGeneratingAttackPaths = true;
      const proj = this.selectedProject === 'ALL' ? 'all' : (this.selectedProject || 'default');
      try {
        const [pathsResp, graphResp] = await Promise.all([
          fetch(`/api/attack-path?project=${encodeURIComponent(proj)}`),
          fetch(`/api/attack-graph/interactive?project=${encodeURIComponent(proj)}`)
        ]);

        if (pathsResp.ok) {
          this.attackPathsData = await pathsResp.json();
        }
        if (graphResp.ok) {
          this.interactiveGraphData = await graphResp.json();
        }

        this.showAttackPathsModal = true;
        this.$nextTick(() => {
          if (window.lucide) lucide.createIcons();
          setTimeout(() => { try { this.renderAttackGraphSvg(); } catch (e) { } }, 60);
        });
      } catch (err) {
        alert('Failed to generate attack paths: ' + err);
      } finally {
        this.isGeneratingAttackPaths = false;
      }
    },

    openTopology() {
      let proj = this.selectedProject || 'default';
      if (proj === 'ALL') proj = 'all';
      if (window.proxsynthGraph && typeof window.proxsynthGraph.openModal === 'function') {
        window.proxsynthGraph.openModal(proj);
      }
    },

    openWorkflowMap() {
      let proj = this.selectedProject || 'default';
      if (proj === 'ALL') proj = 'all';
      if (window.proxsynthGraph && typeof window.proxsynthGraph.openModal === 'function') {
        window.proxsynthGraph.openModal(proj, { mode: 'workflow' });
      }
    },

    clearNode(node) {
      if (!node) return;
      while (node.firstChild) node.removeChild(node.firstChild);
    },

    updateFeatureMapInspector(node) {
      const el = document.getElementById('featureMapNodeInspector');
      if (!el) return;
      this.clearNode(el);
      if (!node) {
        const hint = document.createElement('div');
        hint.textContent = 'Select a feature node in the graph to inspect its attributes.';
        el.appendChild(hint);
        return;
      }
      const addLine = (text, bold) => {
        const row = document.createElement('div');
        if (bold) row.style.fontWeight = '700';
        row.style.wordBreak = 'break-word';
        row.textContent = text;
        el.appendChild(row);
      };
      addLine(node.label || node.id, true);
      addLine('id: ' + node.id);
      addLine('type: ' + (node.type || 'unknown'));
      const attrs = (node.attrs && typeof node.attrs === 'object') ? node.attrs : {};
      Object.keys(attrs).forEach(function (k) {
        let v = attrs[k];
        if (v === '' || v === null || v === undefined) return;
        if (typeof v === 'object') { try { v = JSON.stringify(v); } catch (e) { v = String(v); } }
        addLine(k + ': ' + String(v));
      });
    },

    renderFeatureMapSvg() {
      const mount = document.getElementById('featureMapSvgMount');
      if (!mount || !window.proxsynthGraph) return;
      const self = this;
      const data = this.featureMapData;
      if (!data || !Array.isArray(data.features) || !data.features.length) {
        this.clearNode(mount);
        this.updateFeatureMapInspector(null);
        return;
      }
      const graph = {
        project: data.project,
        nodes: data.features.map(f => ({
          id: 'feature:' + f.feature_key,
          type: 'feature',
          label: f.name || f.feature_key,
          attrs: f
        })),
        edges: (data.edges || []).map(e => ({
          source: 'feature:' + e.src_key,
          target: 'feature:' + e.dst_key,
          relation: e.relation
        }))
      };
      this.updateFeatureMapInspector(null);
      window.proxsynthGraph.render(mount, graph, {
        maxNodes: 120,
        showEdgeLabels: true,
        onSelect: function (node) {
          if (self) {
            self.selectedGraphNode = node;
            self.updateFeatureMapInspector(node);
          }
        }
      });
    },

    renderAttackGraphSvg() {
      const mount = document.getElementById('attackGraphSvgMount');
      if (!mount || !window.proxsynthGraph) return;
      const data = this.interactiveGraphData;
      if (!data || !Array.isArray(data.nodes) || !data.nodes.length) return;
      const self = this;
      window.proxsynthGraph.render(mount, data, {
        maxNodes: 120,
        showEdgeLabels: true,
        onSelect: function (node) {
          self.selectedGraphNode = Object.assign({}, node, {
            detail: node.detail || node.details || (node.attrs ? JSON.stringify(node.attrs) : ''),
          });
        }
      });
    },

    async fetchInteractiveAttackGraph() {
      const proj = this.selectedProject === 'ALL' ? 'all' : (this.selectedProject || 'default');
      const sevParam = this.interactiveGraphFilter !== 'ALL' ? `&min_severity=${this.interactiveGraphFilter}` : '';
      const clusterParam = `&cluster_by=${this.interactiveGraphCluster || 'asset'}`;
      try {
        const resp = await fetch(`/api/attack-graph/interactive?project=${encodeURIComponent(proj)}${sevParam}${clusterParam}`);
        if (resp.ok) {
          this.interactiveGraphData = await resp.json();
          this.$nextTick(() => {
            if (window.lucide) lucide.createIcons();
            setTimeout(() => { try { this.renderAttackGraphSvg(); } catch (e) { } }, 30);
          });
        }
      } catch (err) {
        console.error('Failed to fetch interactive attack graph:', err);
      }
    },

    selectGraphNode(node) {
      this.selectedGraphNode = node;
      this.$nextTick(() => {
        if (window.lucide) lucide.createIcons();
      });
    },

    async synthesizeExploitChainsNow() {
      const proj = this.selectedProject === 'ALL' ? 'default' : (this.selectedProject || 'default');
      try {
        const resp = await fetch('/api/exploit-chains/synthesize', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ project: proj, min_confidence: 0.5 })
        });
        if (resp.ok) {
          const res = await resp.json();
          if (this.showToast) {
            this.showToast({
              title: 'Exploit Chains Synthesized',
              message: `Synthesized ${res.synthesized_chains || 0} multi-hop attack chains.`
            });
          }
          await this.viewAttackPaths();
        }
      } catch (err) {
        alert('Failed to synthesize exploit chains: ' + err);
      }
    },

    async executeExploitChain(chainId, live = false) {
      const proj = this.selectedProject === 'ALL' ? 'default' : (this.selectedProject || 'default');
      this.isExecutingChain = true;
      this.chainExecutionResult = null;
      try {
        const resp = await fetch('/api/exploit-chains/execute', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ chain_id: chainId, live_execution: live, project: proj })
        });
        if (resp.ok) {
          this.chainExecutionResult = await resp.json();
        } else {
          alert('Failed to execute exploit chain');
        }
      } catch (err) {
        alert('Execution failed: ' + err);
      } finally {
        this.isExecutingChain = false;
      }
    },

    async generateFindingDossier(findingId) {
      this.isGeneratingPoc = true;
      try {
        const resp = await fetch(`/api/findings/${findingId}/dossier`);
        if (resp.ok) {
          this.pocModalData = await resp.json();
          this.pocActiveTab = 'python';
          this.showPocModal = true;
          this.$nextTick(() => {
            if (window.lucide) lucide.createIcons();
          });
        } else {
          alert('Finding not found or failed to generate dossier.');
        }
      } catch (err) {
        alert('Failed to generate finding dossier: ' + err);
      } finally {
        this.isGeneratingPoc = false;
      }
    }
  }
};
