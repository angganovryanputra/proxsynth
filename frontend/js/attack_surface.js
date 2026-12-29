/**
 * Proxsynth Targets view: websites, API operations and the map in one screen.
 *
 * The list and the map share one selection (`targetSel`), one search and one set of
 * filters. Everything is mixed into the Alpine app, so `this` is the app.
 */

(function () {
  // Raw graph data stays outside Alpine: it can be large and only the map reads it.
  const graphs = { topology: null, features: null, attack: null };
  let map = null;
  let mapWatch = null;
  let mapWasList = null;
  let opening = null;
  let lensSeq = 0;

  const STATUSES = [
    ['UNTESTED', 'Untested'], ['IN_PROGRESS', 'In progress'], ['TESTED', 'Tested'], ['VULNERABLE', 'Vulnerable']
  ];
  const GROUP_LIMIT = 200;
  const HTTP_METHODS = ['get', 'post', 'put', 'delete', 'patch', 'options', 'head'];

  const ui = () => window.proxsynthUi;
  const lib = () => window.proxsynthGraph;
  const enc = encodeURIComponent;

  function parseUrl(url) {
    try { return new URL(url); } catch (e) { return null; }
  }
  function decodePath(path) {
    try { return decodeURI(path); } catch (e) { return path; }
  }
  function barePath(path) { return String(path || '/').split(/[?#]/)[0] || '/'; }
  function pathKey(method, host, path) {
    return `${String(method || 'GET').toUpperCase()} ${String(host || '').toLowerCase()}${barePath(path)}`;
  }

  /* An API operation or something a person opens in a browser? */
  function endpointKind(method, path) {
    const p = barePath(path).toLowerCase();
    if (/(^|\/)(api|graphql|rest|rpc|oauth2?|v\d+)(\/|$)/.test(p) || /\.json$/.test(p)) return 'api';
    if (/^(PUT|PATCH|DELETE)$/i.test(method || '')) return 'api';
    return 'website';
  }
  function endpointNote(method, path) {
    const p = barePath(path).toLowerCase();
    if (endpointKind(method, path) === 'api') return '';
    if (/\.(js|css|map|png|jpe?g|gif|svg|ico|woff2?|ttf|webp)$/.test(p)) return 'file';
    return String(method).toUpperCase() === 'POST' ? 'form' : '';
  }

  function paramExample(p) {
    const v = p.example !== undefined ? p.example : (p.schema && (p.schema.example !== undefined ? p.schema.example : p.schema.default));
    return v === undefined || v === null ? '' : String(v);
  }
  function bodyExample(op) {
    const content = op && op.requestBody && op.requestBody.content;
    if (!content) return '';
    const type = content['application/json'] ? 'application/json' : Object.keys(content)[0];
    const media = content[type] || {};
    const value = media.example !== undefined ? media.example : (media.schema && media.schema.example);
    if (value === undefined) return type === 'application/json' ? '{}' : '';
    return typeof value === 'string' ? value : JSON.stringify(value, null, 2);
  }

  window.AttackSurfaceModule = {
    STATUSES,
    endpointKind,

    data() {
      return {
        attackSurfaceData: { summary: {}, assets: [] },
        surfaceLoading: false,
        surfaceError: '',
        surfaceFindings: [],

        targetView: 'list', // 'list' | 'map'
        targetSearch: '',
        targetStatus: 'ALL',
        targetKind: 'ALL', // 'ALL' | 'website' | 'api'
        targetOpen: {},
        targetFull: {},
        targetSel: null, // {type: 'endpoint' | 'host' | 'node' | 'chains', ...}
        targetTab: 'try',

        mapLens: 'structure', // 'structure' | 'features' | 'workflow' | 'attack'
        mapRelation: '',
        mapRelations: [],
        mapSeverity: 'ALL',
        mapAll: false,
        mapChain: null, // draw only the steps of this chain
        mapLoading: false,
        mapError: '',
        mapInfo: { nodes: 0, links: 0, total: 0, isList: false },
        mapStamp: 0,

        openApiSpec: null,
        tryParams: [],
        tryBody: '',
        tryHeaders: '',
        tryRunning: false,
        tryResponse: null,

        showAddAssetModal: false,
        newAssetForm: { host: '', ip: '', os_info: '', tags: '', notes: '' },
        showAddServiceModal: false,
        newServiceForm: { host: '', project: '', port: 80, protocol: 'tcp', service_name: 'http', banner: '', state: 'open' },

        attackPathsData: null,
        isGeneratingAttackPaths: false,
        isExecutingChain: '',
        chainExecutionResult: null,

        showPocModal: false,
        pocModalData: null,
        pocActiveTab: 'python', // 'python' | 'curl' | 'dossier'
        isGeneratingPoc: false,
        isInferringRoutes: false
      };
    },

    methods: {
      /* ---------- loading ---------- */

      targetProject() {
        const p = this.selectedProject || 'default';
        return p === 'ALL' ? 'all' : p;
      },

      // Start-up and tab switches both ask for the targets. Share one request between them.
      openTargets() {
        const proj = this.targetProject();
        if (!opening || opening.proj !== proj) {
          const mine = { proj, done: this.fetchAttackSurface() };
          opening = mine;
          mine.done.finally(() => { if (opening === mine) opening = null; });
        }
        return opening.done;
      },

      async fetchAttackSurface() {
        const proj = this.targetProject();
        this.surfaceLoading = true;
        try {
          const [graph, spec, findings] = await Promise.all([
            fetch(`/api/targets/graph?project=${enc(proj)}`),
            fetch(`/api/projects/${enc(proj)}/openapi`).catch(() => null),
            fetch(`/api/findings?project=${enc(proj)}`).catch(() => null)
          ]);
          if (!graph.ok) throw new Error(`the server answered ${graph.status}`);
          const data = await graph.json();
          if (proj !== this.targetProject()) return;
          graphs.topology = { nodes: data.nodes || [], edges: data.edges || [] };
          graphs.features = null;
          graphs.attack = null;
          this.attackSurfaceData = { project: data.project, summary: data.summary || {}, assets: data.assets || [] };
          if (spec && spec.ok) this.openApiSpec = (await spec.json()).spec || null;
          if (findings && findings.ok) this.surfaceFindings = (await findings.json()).findings || [];
          this.surfaceError = '';
          this.keepSelectionValid();
        } catch (err) {
          this.surfaceError = `Targets could not be loaded: ${err.message || err}`;
        } finally {
          this.surfaceLoading = false;
        }
        if (this.targetView === 'map' && this.currentAppTab === 'attack_surface') await this.loadLens();
      },

      keepSelectionValid() {
        const sel = this.targetSel;
        if (!sel) return;
        if (sel.type === 'endpoint' && sel.id && !this.findEndpoint(sel.id)) this.closeTarget();
        if (sel.type === 'host' && !this.findAsset(sel.id)) this.closeTarget();
      },

      /* ---------- looking things up ---------- */

      findAsset(id) { return (this.attackSurfaceData.assets || []).find(a => a.id === id) || null; },
      findEndpoint(id) {
        for (const asset of this.attackSurfaceData.assets || []) {
          const ep = (asset.endpoints || []).find(e => e.id === id);
          if (ep) return Object.assign({}, ep, { host: asset.host, project: asset.project });
        }
        return null;
      },
      endpointUrl(ep) {
        if (/^https?:\/\//i.test(ep.url || "")) return ep.url;
        const server = this.openApiSpec && this.openApiSpec.servers && this.openApiSpec.servers[0];
        const base = ep.host ? `https://${ep.host}` : ((server && server.url) || '');
        return base.replace(/\/$/, '') + (String(ep.path || '/').startsWith('/') ? '' : '/') + (ep.path || '/');
      },
      statusLabel(status) {
        const hit = STATUSES.find(s => s[0] === String(status || 'UNTESTED').toUpperCase());
        return hit ? hit[1] : status;
      },
      testStatuses() { return STATUSES; },

      // API operations seen in traffic or a spec that are not stored as endpoints of a host.
      specOnlyOperations() {
        const paths = (this.openApiSpec && this.openApiSpec.paths) || {};
        const known = new Set();
        (this.attackSurfaceData.assets || []).forEach(a => (a.endpoints || []).forEach(ep => {
          known.add(pathKey(ep.method, '', ep.path));
          const url = parseUrl(ep.url);
          if (url) known.add(pathKey(ep.method, '', decodePath(url.pathname)));
        }));
        const out = [];
        Object.keys(paths).forEach(path => Object.keys(paths[path] || {}).forEach(method => {
          if (!HTTP_METHODS.includes(method.toLowerCase()) || known.has(pathKey(method, '', path))) return;
          out.push({ key: `spec:${method}:${path}`, id: null, method: method.toUpperCase(), path, url: '', parameters: [], tested_status: null, host: '', project: null });
        }));
        return out;
      },

      findingsFor(ep) {
        const url = parseUrl(this.endpointUrl(ep));
        if (!url) return [];
        const key = pathKey(ep.method, url.host, url.pathname);
        return this.surfaceFindings.filter(f => {
          const at = f.log && parseUrl(f.log.url);
          return at && pathKey(f.log.method, at.host, at.pathname) === key;
        });
      },
      findingsForHost(host) {
        const name = String(host || '').toLowerCase();
        return this.surfaceFindings.filter(f => {
          const at = f.log && parseUrl(f.log.url);
          return at && at.hostname.toLowerCase() === name;
        });
      },

      /* ---------- the list ---------- */

      endpointMatches(ep, asset) {
        if (this.targetStatus !== 'ALL' && ep.tested_status !== this.targetStatus) return false;
        if (this.targetKind !== 'ALL' && endpointKind(ep.method, ep.path) !== this.targetKind) return false;
        const q = this.targetSearch.trim().toLowerCase();
        if (!q) return true;
        const text = [ep.method, ep.path, ep.url, asset && asset.host, asset && asset.ip, asset && asset.os_info, ((asset && asset.tags) || []).join(' ')].join(' ').toLowerCase();
        return q.split(/\s+/).every(word => text.includes(word));
      },
      hostIsOpen(asset) {
        if (this.targetsFiltered()) return true;
        const chosen = this.targetOpen[asset.id];
        return chosen === undefined ? (this.attackSurfaceData.assets || []).length <= 5 : chosen;
      },
      toggleHost(asset) { this.targetOpen = Object.assign({}, this.targetOpen, { [asset.id]: !this.hostIsOpen(asset) }); },
      targetsFiltered() { return Boolean(this.targetSearch.trim() || this.targetStatus !== 'ALL' || this.targetKind !== 'ALL'); },
      clearTargetFilters() { this.targetSearch = ''; this.targetStatus = 'ALL'; this.targetKind = 'ALL'; this.markMap(); },

      /* One flat list of rows, so the bands and the arrow keys run straight through it. */
      targetRows() {
        const rows = [];
        const q = this.targetSearch.trim().toLowerCase();
        const addGroups = (id, endpoints) => {
          [['website', 'Website'], ['api', 'API']].forEach(([kind, label]) => {
            const all = endpoints.filter(ep => endpointKind(ep.method, ep.path) === kind);
            if (!all.length) return;
            const key = `${id}:${kind}`;
            rows.push({ key, type: 'group', label, count: all.length });
            const shown = this.targetFull[key] ? all : all.slice(0, GROUP_LIMIT);
            shown.forEach(ep => rows.push({
              key: ep.key || `ep:${ep.id}`, type: 'endpoint', ep, method: ep.method, path: ep.path,
              note: endpointNote(ep.method, ep.path), status: ep.tested_status, findings: this.findingsFor(ep).length
            }));
            if (shown.length < all.length) rows.push({ key: `${key}:more`, type: 'more', group: key, count: all.length });
          });
        };
        (this.attackSurfaceData.assets || []).forEach(asset => {
          const endpoints = (asset.endpoints || []).filter(ep => this.endpointMatches(ep, asset))
            .map(ep => Object.assign({}, ep, { host: asset.host, project: asset.project }))
            .sort((a, b) => a.path.localeCompare(b.path) || a.method.localeCompare(b.method));
          const hostText = [asset.host, asset.ip, asset.os_info, (asset.tags || []).join(' ')].join(' ').toLowerCase();
          const hostHit = this.targetStatus === 'ALL' && this.targetKind === 'ALL' && (!q || hostText.includes(q));
          if (!endpoints.length && !hostHit) return;
          const open = this.hostIsOpen(asset);
          const all = asset.endpoints || [];
          rows.push({
            key: `host:${asset.id}`, type: 'host', asset, open,
            total: all.length, tested: all.filter(ep => ep.tested_status === 'TESTED' || ep.tested_status === 'VULNERABLE').length,
            findings: this.findingsForHost(asset.host).length
          });
          if (open) addGroups(asset.id, endpoints);
        });
        if (this.targetStatus === 'ALL') {
          const extra = this.specOnlyOperations().filter(ep => this.endpointMatches(ep, null));
          if (extra.length) {
            rows.push({ key: 'spec', type: 'note', label: 'Seen in traffic, not saved as a target' });
            addGroups('spec', extra);
          }
        }
        return rows;
      },
      showWholeGroup(key) { this.targetFull = Object.assign({}, this.targetFull, { [key]: true }); },

      targetCount(status) {
        const s = this.attackSurfaceData.summary || {};
        if (status === 'ALL') return s.total_endpoints || 0;
        if (status === 'UNTESTED') return s.untested_endpoints || 0;
        if (status === 'TESTED') return s.tested_endpoints || 0;
        if (status === 'VULNERABLE') return s.vulnerable_endpoints || 0;
        return (this.attackSurfaceData.assets || []).reduce((n, a) => n + (a.endpoints || []).filter(e => e.tested_status === status).length, 0);
      },

      rowIsSelected(row) {
        const sel = this.targetSel;
        if (!sel) return false;
        if (row.type === 'host') return sel.type === 'host' && sel.id === row.asset.id;
        return row.type === 'endpoint' && sel.type === 'endpoint' && sel.key === row.key;
      },
      targetListKey(event) {
        if (event.target.closest('select, button, input') || event.ctrlKey || event.metaKey || event.altKey) return;
        const rows = this.targetRows().filter(r => r.type === 'host' || r.type === 'endpoint');
        const at = rows.findIndex(r => this.rowIsSelected(r));
        const key = event.key;
        if (key === 'Escape' && this.targetSel) this.closeTarget();
        else if (key === 'ArrowDown' || key === 'j') this.openRow(rows[Math.min(rows.length - 1, at + 1)]);
        else if (key === 'ArrowUp' || key === 'k') this.openRow(rows[Math.max(0, at - 1)]);
        else if ((key === 'ArrowLeft' || key === 'ArrowRight') && at >= 0 && rows[at].type === 'host') {
          if (rows[at].open !== (key === 'ArrowRight')) this.toggleHost(rows[at].asset);
        } else return;
        event.preventDefault();
        this.$nextTick(() => {
          const row = document.querySelector('#targetList .is-selected');
          if (row) row.scrollIntoView({ block: 'nearest' });
        });
      },
      openRow(row) {
        if (!row) return;
        if (row.type === 'host') this.selectHost(row.asset.id);
        else if (row.type === 'endpoint') this.selectEndpoint(row.ep);
      },

      /* ---------- selection, shared by list and map ---------- */

      selectHost(id) {
        this.targetSel = { type: 'host', id };
        this.markMap();
      },
      selectEndpoint(ep) {
        const key = ep.key || `ep:${ep.id}`;
        const changed = !this.targetSel || this.targetSel.key !== key;
        this.targetSel = { type: 'endpoint', id: ep.id, key, specOnly: ep.id ? null : ep };
        if (changed) this.prepareTry(this.selectedEndpoint());
        this.markMap();
      },
      openTargetEndpoint(id) {
        const ep = this.findEndpoint(id);
        if (ep) this.selectEndpoint(ep);
      },
      selectedEndpoint() {
        const sel = this.targetSel;
        if (!sel || sel.type !== 'endpoint') return null;
        return sel.id ? this.findEndpoint(sel.id) : sel.specOnly;
      },
      selectedAsset() { return this.targetSel && this.targetSel.type === 'host' ? this.findAsset(this.targetSel.id) : null; },
      closeTarget() {
        this.targetSel = null;
        this.markMap();
      },

      // A map node that is an endpoint or a host opens the same detail as in the list.
      selectMapNode(node) {
        const type = lib().typeOf(node);
        const num = /^(?:endpoint:|ep_|asset_)(\d+)$/.exec(node.id);
        if (type === 'endpoint' && num && this.findEndpoint(Number(num[1]))) return this.openTargetEndpoint(Number(num[1]));
        if (type === 'host') {
          const name = String(node.id).replace(/^host:/, '');
          const asset = (this.attackSurfaceData.assets || []).find(a => (num && a.id === Number(num[1])) || a.host === name);
          if (asset) return this.selectHost(asset.id);
        }
        this.targetSel = { type: 'node', nodeId: node.id, node: JSON.parse(JSON.stringify(node)) };
        this.markMap();
      },
      nodeIdFor(sel) {
        if (!sel || sel.type === 'chains') return null;
        if (sel.type === 'node') return sel.nodeId;
        const attack = this.mapLens === 'attack' && this.targetView === 'map';
        if (sel.type === 'host') {
          const asset = this.findAsset(sel.id);
          return attack ? `asset_${sel.id}` : asset ? `host:${asset.host}` : null;
        }
        const ep = this.selectedEndpoint();
        if (!ep) return null;
        if (attack) return `ep_${ep.id}`;
        if (this.targetView === 'map' && this.mapLens !== 'structure') {
          const feature = this.featureFor(ep);
          return feature ? feature.id : null;
        }
        return `endpoint:${ep.id}`;
      },
      featureFor(ep) {
        const url = this.endpointUrl(ep);
        const route = barePath(ep.path).split('/').map(part => (/^\d+$|^[0-9a-f-]{16,}$/i.test(part) ? '{id}' : part)).join('/');
        return ((this.lensGraph() || {}).nodes || []).find(n => {
          if (lib().typeOf(n) !== 'feature') return false;
          const a = n.attrs || {};
          const urls = (a.metadata && a.metadata.urls) || [];
          return urls.includes(url) || (a.method === ep.method && (a.route || a.path) === route);
        }) || null;
      },
      endpointsForNode() {
        const sel = this.targetSel;
        if (!sel || sel.type !== 'node' || lib().typeOf(sel.node) !== 'feature') return [];
        const out = [];
        (this.attackSurfaceData.assets || []).forEach(a => (a.endpoints || []).forEach(ep => {
          const full = Object.assign({}, ep, { host: a.host, project: a.project });
          const feature = this.featureFor(full);
          if (feature && feature.id === sel.nodeId) out.push(full);
        }));
        return out;
      },
      findingForNode() {
        const sel = this.targetSel;
        const num = sel && sel.type === 'node' && /^(?:finding:|vuln_)(\d+)$/.exec(sel.nodeId);
        return num ? this.surfaceFindings.find(f => f.id === Number(num[1])) || { id: Number(num[1]) } : null;
      },
      nodeTitle(node) { return lib().labelOf(node); },
      nodeSub(node) { return lib().subOf(node); },
      nodeFacts() {
        const node = this.targetSel && this.targetSel.node;
        if (!node) return [];
        const raw = Object.assign({}, node.data, node.attrs);
        return Object.keys(raw)
          .filter(k => !['label', 'type', 'weight', 'metadata'].includes(k) && raw[k] !== '' && raw[k] !== null && raw[k] !== undefined && !(Array.isArray(raw[k]) && !raw[k].length))
          .map(k => ({
            key: k.replace(/_/g, ' '),
            value: Array.isArray(raw[k]) && raw[k].every(v => typeof v !== 'object') ? raw[k].join(', ')
              : typeof raw[k] === 'object' ? JSON.stringify(raw[k], null, 1) : String(raw[k])
          }));
      },
      targetConnections() {
        void this.mapStamp;
        const id = this.nodeIdFor(this.targetSel);
        const graph = this.targetView === 'map' ? this.lensGraph() : graphs.topology;
        return id && graph ? lib().connections(graph, id) : [];
      },

      /* ---------- the map ---------- */

      setTargetView(view) {
        if (this.targetView === view) return;
        this.targetView = view;
        if (view === 'map') this.$nextTick(() => this.loadLens());
        else map = null;
      },
      setLens(lens) {
        this.mapLens = lens;
        this.mapRelation = '';
        this.mapAll = false;
        this.mapChain = null;
        if (this.targetSel && (this.targetSel.type === 'node' || this.targetSel.type === 'chains')) this.targetSel = null;
        return this.loadLens();
      },
      async openTargetMap(lens) {
        this.targetView = 'map';
        if (this.currentAppTab !== 'attack_surface') {
          this.mapLens = lens || 'structure';
          if (window.proxsynthStore && window.proxsynthStore.setTab) window.proxsynthStore.setTab('attack_surface');
          else { this.currentAppTab = 'attack_surface'; await this.fetchAttackSurface(); }
          return;
        }
        await this.setLens(lens || 'structure');
      },

      async loadLens() {
        const lens = this.mapLens;
        const proj = this.targetProject();
        // Only the newest request may draw: the project, lens or severity can change while it runs.
        const seq = ++lensSeq;
        const isOld = () => seq !== lensSeq || proj !== this.targetProject();
        this.mapLoading = true;
        this.mapError = '';
        try {
          if (lens === 'features' && !graphs.features) {
            const res = await fetch(`/api/feature-graph?project=${enc(proj)}&rebuild=true`);
            if (!res.ok) throw new Error(`the server answered ${res.status}`);
            const data = await res.json();
            if (isOld()) return;
            graphs.features = {
              nodes: (data.features || []).map(f => ({ id: `feature:${f.feature_key}`, type: 'feature', label: f.name || f.feature_key, attrs: f })),
              edges: (data.edges || []).map(e => ({ source: `feature:${e.src_key}`, target: `feature:${e.dst_key}`, relation: e.relation, evidence: e.evidence }))
            };
          }
          if (lens === 'attack' && !graphs.attack) {
            const min = this.mapSeverity !== 'ALL' ? `&min_severity=${enc(this.mapSeverity)}` : '';
            const [paths, graph] = await Promise.all([
              fetch(`/api/attack-path?project=${enc(proj)}`),
              fetch(`/api/attack-graph/interactive?project=${enc(proj)}&cluster_by=asset${min}`)
            ]);
            if (!paths.ok || !graph.ok) throw new Error(`the server answered ${paths.ok ? graph.status : paths.status}`);
            const found = [await paths.json(), await graph.json()];
            if (isOld()) return;
            [this.attackPathsData, graphs.attack] = found;
          }
        } catch (err) {
          if (!isOld()) this.mapError = `The map could not be loaded: ${err.message || err}`;
        } finally {
          if (seq === lensSeq) this.mapLoading = false;
        }
        if (isOld()) return;
        this.mapStamp++;
        this.$nextTick(() => this.drawMap());
      },
      lensGraph() {
        if (this.mapLens === 'features') return graphs.features;
        if (this.mapLens === 'attack') return graphs.attack;
        if (!graphs.topology) return null;
        return this.mapLens === 'workflow' ? lib().workflowFilter(graphs.topology) : lib().structureFilter(graphs.topology);
      },
      drawMap() {
        const mount = document.getElementById('targetMapCanvas');
        if (!mount) { map = null; return; }
        const whole = this.lensGraph();
        this.mapRelations = lib().relationsIn(whole).map(r => ({ value: r, label: lib().relationLabel(r) }));
        const graph = lib().relationFilter(lib().nodesFilter(whole, this.mapChain && this.mapChain.path_nodes), this.mapRelation);
        const asList = mount.clientWidth < 620;
        mapWasList = asList;
        map = lib()[asList ? 'renderList' : 'render'](mount, graph, {
          maxNodes: this.mapAll ? 0 : 140,
          onSelect: node => this.selectMapNode(node)
        });
        this.mapInfo = { nodes: map ? map.shown : 0, links: map ? map.links : 0, total: map ? map.total : 0, isList: Boolean(map && map.isList) };
        this.markMap();
        if (mapWatch) mapWatch.disconnect();
        if (window.ResizeObserver) {
          mapWatch = new ResizeObserver(() => {
            if (mount.isConnected && mount.clientWidth && (mount.clientWidth < 620) !== mapWasList) this.drawMap();
          });
          mapWatch.observe(mount);
        }
      },
      // Selection and filters on the map: marks only, no redraw.
      markMap() {
        if (!map || this.targetView !== 'map') return;
        const words = this.targetSearch.trim().toLowerCase().split(/\s+/).filter(Boolean);
        const filtered = this.targetsFiltered();
        map.setMatch(!filtered ? null : node => {
          const a = node.attrs || {};
          const isEndpoint = lib().typeOf(node) === 'endpoint';
          const num = /^(?:endpoint:|ep_)(\d+)$/.exec(node.id);
          const ep = isEndpoint && num ? this.findEndpoint(Number(num[1])) : null;
          if (this.targetStatus !== 'ALL' && (!ep || ep.tested_status !== this.targetStatus)) return false;
          if (this.targetKind !== 'ALL' && (!ep || endpointKind(ep.method, ep.path) !== this.targetKind)) return false;
          const text = [node.id, node.label, a.ip, a.url, a.route].join(' ').toLowerCase();
          return words.every(w => text.includes(w));
        });
        map.select(this.nodeIdFor(this.targetSel));
      },
      mapZoom(step) { if (map) map[step](); },
      showWholeMap() { this.mapAll = true; this.drawMap(); },
      changeMapSeverity() { graphs.attack = null; this.mapChain = null; return this.loadLens(); },
      exportTargetMap(format) { return lib().exportGraph(this.targetProject(), format); },
      mapEmptyText() {
        return {
          structure: ['Nothing to map yet', 'Send traffic through the proxy, or add a host, and it appears here.'],
          features: ['No features found yet', 'Features are worked out from the endpoints of this project. Browse the target through the proxy first.'],
          workflow: ['No workflows found yet', 'Workflows are worked out from requests that follow each other. Browse a multi-step flow, such as a checkout, through the proxy.'],
          attack: ['No attack paths yet', 'Paths need at least one host and one finding. Lower the severity filter or test more endpoints.']
        }[this.mapLens];
      },

      /* ---------- try a request ---------- */

      specOperation(ep) {
        const paths = (this.openApiSpec && this.openApiSpec.paths) || {};
        const item = paths[barePath(ep.path)] || paths[ep.path];
        return (item && item[String(ep.method).toLowerCase()]) || null;
      },
      prepareTry(ep) {
        this.tryResponse = null;
        this.targetTab = 'try';
        if (!ep) return;
        const op = this.specOperation(ep);
        const params = [];
        const add = (name, place, value, required) => {
          if (name && !params.some(p => p.name === name && p.in === place)) params.push({ name, in: place, value: value || '', required: Boolean(required) });
        };
        ((op && op.parameters) || []).forEach(p => {
          if (p.in === 'path' || p.in === 'query') add(p.name, p.in, paramExample(p), p.required);
        });
        const url = parseUrl(this.endpointUrl(ep));
        if (url) url.searchParams.forEach((value, name) => {
          const known = params.find(p => p.name === name && p.in === 'query');
          if (known) known.value = known.value || value; else add(name, 'query', value);
        });
        (barePath(ep.path).match(/\{([^}]+)\}/g) || []).forEach(m => add(m.slice(1, -1), 'path', '', true));
        const hasBody = !/^(GET|HEAD)$/i.test(ep.method);
        (ep.parameters || []).forEach(p => {
          const name = typeof p === 'string' ? p : p && p.name;
          const place = (p && p.in) || 'query';
          if (place === 'path' || (place === 'query' && !(hasBody && op && op.requestBody))) add(name, place, (p && p.example) || '');
        });
        this.tryParams = params;
        this.tryBody = hasBody ? bodyExample(op) : '';
        this.tryHeaders = '';
      },
      buildTryUrl(ep, wrap) {
        const mark = wrap || (v => enc(v));
        const url = this.endpointUrl(ep);
        const at = url.search(/[?#]/);
        let path = at < 0 ? url : url.slice(0, at);
        const query = [];
        this.tryParams.forEach(p => {
          if (p.in === 'path') path = path.split(`{${p.name}}`).join(mark(p.value, p));
          else if (p.value !== '' || wrap) query.push(`${enc(p.name)}=${mark(p.value, p)}`);
        });
        return path + (query.length ? `?${query.join('&')}` : '');
      },
      tryHeaderMap() {
        const out = {};
        this.tryHeaders.split('\n').forEach(line => {
          const i = line.indexOf(':');
          if (i > 0) out[line.slice(0, i).trim()] = line.slice(i + 1).trim();
        });
        const body = this.tryBody.trim();
        if (body && !Object.keys(out).some(k => k.toLowerCase() === 'content-type')) {
          out['Content-Type'] = /^[[{]/.test(body) ? 'application/json' : 'application/x-www-form-urlencoded';
        }
        return out;
      },
      tryMissing() { return this.tryParams.filter(p => p.in === 'path' && !p.value).map(p => p.name); },
      formatTryBody() {
        try { this.tryBody = JSON.stringify(JSON.parse(this.tryBody), null, 2); }
        catch (e) { ui().toast('The body is not valid JSON', e.message, 'error'); }
      },
      async sendTryRequest() {
        const ep = this.selectedEndpoint();
        if (!ep || this.tryRunning) return;
        const key = this.targetSel.key;
        this.tryRunning = true;
        this.tryResponse = null;
        let answer;
        try {
          const res = await fetch('/api/openapi/sandbox-execute', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ method: ep.method, url: this.buildTryUrl(ep), headers: this.tryHeaderMap(), body: this.tryBody, project: ep.project || this.targetProject() })
          });
          const text = await res.text();
          let data = null;
          try { data = JSON.parse(text); } catch (e) { }
          if (res.ok && data) answer = data;
          else {
            const why = String((data && data.detail) || text || res.status);
            answer = { error: why.replace(/^OUT_OF_SCOPE:\s*/, ''), outOfScope: /^OUT_OF_SCOPE/.test(why) };
          }
        } catch (err) {
          answer = { error: err.message || String(err) };
        }
        this.tryRunning = false;
        if (this.targetSel && this.targetSel.key === key) this.tryResponse = answer;
      },
      tryResponseBody() {
        const body = this.tryResponse && this.tryResponse.body;
        try { return JSON.stringify(JSON.parse(body), null, 2); } catch (e) { return body || ''; }
      },

      sendEndpointToRepeater(ep) {
        if (!ep) return;
        const open = this.targetSel && this.targetSel.type === 'endpoint' && this.targetSel.key === (ep.key || `ep:${ep.id}`);
        this.addRepeaterTab({
          url: open ? this.buildTryUrl(ep) : this.endpointUrl(ep),
          method: ep.method || 'GET',
          body: open ? this.tryBody : '',
          headersRaw: open && Object.keys(this.tryHeaderMap()).length ? JSON.stringify(this.tryHeaderMap(), null, 2) : undefined,
          project: ep.project || null
        }, `${ep.method || 'GET'} ${barePath(ep.path || ep.url)}`);
        this.currentAppTab = 'repeater';
      },
      sendEndpointToFuzzer(ep) {
        if (!ep) return;
        let url = this.buildTryUrl(ep, value => `§${value}§`);
        if (!url.includes('§')) url += `${url.includes('?') ? '&' : '?'}id=§FUZZ§`;
        this.fuzzerForm.method = ep.method;
        this.fuzzerForm.url = url;
        this.fuzzerForm.body = this.tryBody;
        this.currentAppTab = 'fuzzer';
      },
      copyEndpointAsCurl(ep) {
        const quote = v => `'${String(v).replace(/'/g, "'\\''")}'`;
        const parts = [`curl -X ${ep.method} ${quote(this.buildTryUrl(ep))}`];
        Object.entries(this.tryHeaderMap()).forEach(([k, v]) => parts.push(`-H ${quote(`${k}: ${v}`)}`));
        if (this.tryBody) parts.push(`-d ${quote(this.tryBody)}`);
        this.copyText(parts.join(' \\\n  '));
      },

      /* ---------- changing targets ---------- */

      async targetCall(url, options, failure) {
        try {
          const res = await fetch(url, options);
          if (!res.ok) {
            const err = await res.json().catch(() => ({}));
            throw new Error(typeof err.detail === 'string' ? err.detail : `the server answered ${res.status}`);
          }
          return await res.json().catch(() => ({}));
        } catch (err) {
          ui().toast(failure, err.message || String(err), 'error');
          return null;
        }
      },
      postJson(body, method) {
        return { method: method || 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) };
      },

      async saveNewAsset() {
        const form = this.newAssetForm;
        if (!form.host.trim()) { ui().toast('Enter a host name', 'For example api.example.com', 'error'); return; }
        const project = await this.resolveConcreteProject('Which project gets this host?');
        if (!project) return;
        const saved = await this.targetCall('/api/targets/assets', this.postJson({
          project, host: form.host.trim(), ip: form.ip, os_info: form.os_info, notes: form.notes,
          tags: form.tags ? form.tags.split(',').map(t => t.trim()).filter(Boolean) : []
        }), 'The host was not saved');
        if (!saved) return;
        this.showAddAssetModal = false;
        this.newAssetForm = { host: '', ip: '', os_info: '', tags: '', notes: '' };
        await this.fetchAttackSurface();
        ui().toast('Host added', saved.host || form.host, 'success');
      },
      openAddService(asset) {
        this.newServiceForm = { host: asset.host, project: asset.project, port: '', protocol: 'tcp', service_name: '', banner: '', state: 'open' };
        this.showAddServiceModal = true;
      },
      async saveNewService() {
        const form = this.newServiceForm;
        const port = parseInt(form.port, 10);
        if (!form.host || !(port > 0 && port < 65536)) { ui().toast('Enter a port', 'A number from 1 to 65535', 'error'); return; }
        const project = form.project || await this.resolveConcreteProject('Which project gets this service?');
        if (!project) return;
        const saved = await this.targetCall('/api/targets/services', this.postJson({
          project, host: form.host, port, protocol: form.protocol || 'tcp', service_name: form.service_name || 'unknown',
          banner: form.banner || '', state: form.state || 'open'
        }), 'The service was not saved');
        if (!saved) return;
        this.showAddServiceModal = false;
        await this.fetchAttackSurface();
      },
      async updateEndpointStatus(endpointId, newStatus) {
        const saved = await this.targetCall(`/api/targets/endpoints/${endpointId}`, this.postJson({ tested_status: newStatus }, 'PATCH'), 'The status was not saved');
        await this.fetchAttackSurface();
        return Boolean(saved);
      },

      async deleteTarget(kind, id, name, message) {
        const ok = await ui().confirmDialog({ title: `Delete ${name}?`, message, confirmText: 'Delete', danger: true });
        if (!ok) return;
        const done = await this.targetCall(`/api/targets/${kind}/${id}`, { method: 'DELETE' }, `${name} was not deleted`);
        if (!done) return;
        await this.fetchAttackSurface();
        ui().toast('Deleted', name, 'success');
      },
      deleteAsset(asset) {
        return this.deleteTarget('assets', asset.id, asset.host, `Its ${(asset.endpoints || []).length} endpoints and ${(asset.services || []).length} services are deleted too. Captured traffic and findings stay.`);
      },
      deleteEndpoint(ep) {
        return this.deleteTarget('endpoints', ep.id, `${ep.method} ${barePath(ep.path)}`, 'It comes back if the proxy sees this request again.');
      },
      deleteService(service) {
        return this.deleteTarget('services', service.id, `${service.port}/${service.protocol}`, 'Only this service is removed from the host.');
      },
      async clearAttackSurface() {
        const all = this.targetProject() === 'all';
        const count = (this.attackSurfaceData.assets || []).length;
        const ok = await ui().confirmDialog({
          title: all ? 'Delete the targets of every project?' : `Delete all targets of ${this.selectedProject}?`,
          message: `${count} ${count === 1 ? 'host' : 'hosts'} with all endpoints and services. Captured traffic and findings stay.`,
          confirmText: 'Delete all targets', danger: true
        });
        if (!ok) return;
        const done = await this.targetCall(`/api/targets/graph?project=${enc(this.targetProject())}`, { method: 'DELETE' }, 'The targets were not deleted');
        if (!done) return;
        this.closeTarget();
        await this.fetchAttackSurface();
        ui().toast('Targets deleted', `${done.deleted_assets || 0} hosts removed`, 'success');
      },

      /* Guess routes that usually exist next to the ones already seen. */
      async inferHiddenEndpoints(asset) {
        const hosts = asset ? [asset] : (this.attackSurfaceData.assets || []);
        if (!hosts.length || this.isInferringRoutes) return;
        this.isInferringRoutes = true;
        let added = 0, failed = 0;
        for (const h of hosts) {
          const res = await this.targetCall('/api/attack-surface/infer', this.postJson({ host: h.host, project: h.project || this.targetProject(), auto_register: true }), `No routes suggested for ${h.host}`);
          if (res) added += res.auto_registered_count || 0; else failed += 1;
        }
        this.isInferringRoutes = false;
        await this.fetchAttackSurface();
        if (failed < hosts.length) {
          ui().toast(added ? `${added} likely routes added` : 'No new routes to suggest',
            added ? 'They are guesses. Check that they exist before you test them.' : 'Everything it would guess is already in the list.', 'info');
        }
      },

      importSummary(data) {
        const n = [data.endpoints_count, data.imported_count, data.endpoints_imported, data.total_endpoints].find(v => typeof v === 'number');
        return n === undefined ? 'Its operations are in the list under API.' : `${n} operations are in the list under API.`;
      },
      openFinding(id) {
        if (!id) return;
        if (window.proxsynthFindings) window.proxsynthFindings.state.selectedId = id;
        if (window.proxsynthStore) window.proxsynthStore.setTab('findings'); else this.currentAppTab = 'findings';
      },

      /* ---------- attack chains ---------- */

      attackChains() { return (this.attackPathsData && (this.attackPathsData.chains || this.attackPathsData.critical_chains)) || []; },
      showChains() { this.targetSel = { type: 'chains' }; this.markMap(); },
      showChainOnMap(chain) {
        const ids = chain.path_nodes || [];
        if (!((this.lensGraph() || {}).nodes || []).some(n => ids.includes(n.id))) {
          ui().toast('This chain is not on the map', 'Its steps are hidden by the severity filter.', 'info');
          return;
        }
        this.mapChain = chain;
        this.mapRelation = '';
        if (window.innerWidth < 1100) this.targetSel = null;
        this.drawMap();
      },
      showEveryChain() { this.mapChain = null; this.drawMap(); },
      chainText(text) { return String(text || '').replace(/^(Stage|Hop) \d+:\s*/, '').replace(/Crown Jewel: /g, ''); },
      async synthesizeExploitChainsNow() {
        const project = await this.resolveConcreteProject('Which project should be searched for attack chains?');
        if (!project) return;
        this.isGeneratingAttackPaths = true;
        const res = await this.targetCall('/api/exploit-chains/synthesize', this.postJson({ project, min_confidence: 0.5 }), 'The search for attack chains failed');
        this.isGeneratingAttackPaths = false;
        if (!res) return;
        graphs.attack = null;
        await this.loadLens();
        const n = this.attackChains().length;
        ui().toast(n ? `${n} attack ${n === 1 ? 'chain' : 'chains'} found` : 'No attack chains found', n ? '' : 'Chains need findings that can follow each other.', 'info');
        if (n) this.showChains();
      },
      async executeExploitChain(chainId, live = false) {
        if (live) {
          const ok = await ui().confirmDialog({
            title: 'Run this chain against the live target?',
            message: 'Proxsynth will send real exploit requests to the target. Simulate runs the same steps without sending anything.',
            confirmText: 'Run live',
            danger: true
          });
          if (!ok) return;
        }
        const project = await this.resolveConcreteProject('Which project does this chain belong to?');
        if (!project) return;
        this.isExecutingChain = chainId;
        this.chainExecutionResult = null;
        const result = await this.targetCall('/api/exploit-chains/execute', this.postJson({
          chain_id: chainId, live_execution: live, project
        }), 'The chain did not run');
        this.isExecutingChain = '';
        if (result) this.chainExecutionResult = Object.assign({ chain_id: chainId, live }, result);
      },

      async generateFindingDossier(findingId) {
        this.isGeneratingPoc = true;
        const data = await this.targetCall(`/api/findings/${findingId}/dossier`, undefined, 'The proof of concept was not created');
        this.isGeneratingPoc = false;
        if (!data) return;
        this.pocModalData = data;
        this.pocActiveTab = 'python';
        this.showPocModal = true;
      }
    }
  };
})();
