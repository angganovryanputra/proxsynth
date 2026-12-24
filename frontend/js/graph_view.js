/*
 * Proxsynth unified topology graph renderer (offline SVG, no external libs).
 * Used by:
 *   - Attack Surface toolbar "Topology Graph" (window.proxsynthGraph.openModal)
 *   - Attack Graph modal visual mode (window.proxsynthGraph.render)
 *   - Multi-Domain Console "Topology" button
 */
(function () {
  if (window.proxsynthGraph) return;

  var TYPE_COLORS = {
    host: '#22d3ee', service: '#60a5fa', endpoint: '#34d399', finding: '#f87171',
    identity: '#a78bfa', domain: '#fbbf24', feature: '#f472b6', share: '#facc15',
    workflow: '#f59e0b', candidate: '#fb7185', role: '#a78bfa', entity: '#facc15',
    evidence: '#94a3b8',
    ENTRY_POINT: '#38bdf8', ASSET: '#818cf8', SERVICE: '#60a5fa', ENDPOINT: '#34d399',
    VULNERABILITY: '#f87171', SESSION_CREDENTIAL: '#fbbf24', HYPOTHESIS: '#a78bfa',
    EXPLOIT_CHAIN: '#f87171', CROWN_JEWEL: '#c084fc', FEATURE: '#22d3ee'
  };

  var TYPE_ORDER = [
    'ENTRY_POINT', 'workflow', 'host', 'domain', 'role', 'entity', 'identity', 'share',
    'service', 'endpoint', 'feature', 'feature_audit', 'ASSET', 'SERVICE', 'ENDPOINT',
    'ENDPOINT_T', 'HYPOTHESIS', 'VULNERABILITY', 'finding', 'candidate',
    'SESSION_CREDENTIAL', 'EXPLOIT_CHAIN', 'CROWN_JEWEL'
  ];

  var WORKFLOW_NODE_TYPES = { workflow: true, candidate: true, feature: true, role: true, entity: true, finding: true };
  var WORKFLOW_EDGE_RELATIONS = {
    CONTAINS: true, TRANSITIONS_TO: true, HAS_CANDIDATE: true, TARGETS: true,
    REQUIRES_ROLE: true, OPERATES_ON: true, CONFIRMED_BY: true, OBSERVED_TRANSITION: true
  };

  function workflowFilter(graph) {
    graph = graph || {};
    var outNodes = [];
    (graph.nodes || []).forEach(function (n) {
      var t = String(normNodeType(n && n.type) || '').toLowerCase();
      var rawType = String((n && n.type) || '').trim().toLowerCase();
      if (WORKFLOW_NODE_TYPES[t] || WORKFLOW_NODE_TYPES[rawType]) outNodes.push(n);
    });
    var kept = {};
    outNodes.forEach(function (n) { kept[n.id] = true; });
    var outEdges = [];
    (graph.edges || []).forEach(function (e) {
      if (!e) return;
      var s = e.source || e.from;
      var t = e.target || e.to;
      var rel = String(e.relation || e.relationship || '').trim().toUpperCase();
      if (s && t && kept[s] && kept[t] && WORKFLOW_EDGE_RELATIONS[rel]) outEdges.push(e);
    });
    var out = {};
    Object.keys(graph).forEach(function (k) { out[k] = graph[k]; });
    out.nodes = outNodes;
    out.edges = outEdges;
    out.summary = graph.summary;
    return out;
  }

  function el(tag, attrs, text) {
    var node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        if (k === 'style' && attrs[k] && typeof attrs[k] === 'object') {
          Object.keys(attrs[k]).forEach(function (sk) { node.style[sk] = attrs[k][sk]; });
        } else if (k === 'class') {
          node.className = attrs[k];
        } else if (k === 'onclick' || k === 'onchange' || k === 'oninput' || k === 'onkeydown') {
          node[k] = attrs[k];
        } else if (attrs[k] !== null && attrs[k] !== undefined) {
          node.setAttribute(k, String(attrs[k]));
        }
      });
    }
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function svgEl(tag, attrs) {
    var node = document.createElementNS('http://www.w3.org/2000/svg', tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        if (attrs[k] !== null && attrs[k] !== undefined) node.setAttribute(k, String(attrs[k]));
      });
    }
    return node;
  }

  function clear(node) {
    if (!node) return;
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function truncate(s, max) {
    s = String(s === undefined || s === null ? '' : s);
    return s.length > max ? s.slice(0, Math.max(1, max - 1)) + '…' : s;
  }

  function normNodeType(t) {
    t = String(t || '').trim();
    if (!t) return 'host';
    if (t === 'SERVICE') return 'service';
    if (t === 'ENDPOINT') return 'endpoint';
    if (t === 'ASSET') return 'host';
    if (t === 'VULNERABILITY') return 'finding';
    if (t === 'FEATURE') return 'feature';
    return t;
  }

  function layout(nodes, edges) {
    // Deterministic column layout grouped by node type.
    var orderIdx = {};
    TYPE_ORDER.forEach(function (t, i) { orderIdx[t] = i; });
    var groups = {};
    nodes.forEach(function (n) {
      var t = normNodeType(n.type);
      var key = (orderIdx[t] !== undefined) ? String(orderIdx[t]).padStart(2, '0') + ':' + t : '99:' + t;
      if (!groups[key]) groups[key] = [];
      groups[key].push(n);
    });
    var colKeys = Object.keys(groups).sort();
    var colW = 230, rowH = 64, padX = 36, padY = 48, nodeW = 172, nodeH = 40;
    var maxRows = 1;
    colKeys.forEach(function (k) { maxRows = Math.max(maxRows, groups[k].length); });
    var width = Math.max(760, padX * 2 + colKeys.length * colW);
    var height = Math.max(340, padY * 2 + maxRows * rowH);
    var pos = {};
    colKeys.forEach(function (ck, ci) {
      var arr = groups[ck].slice().sort(function (a, b) {
        return String(a.label || a.id).localeCompare(String(b.label || b.id));
      });
      var totalH = arr.length * rowH;
      var startY = Math.max(padY, (height - totalH) / 2);
      arr.forEach(function (n, ri) {
        pos[n.id] = {
          x: padX + ci * colW,
          y: startY + ri * rowH,
          col: ci,
          w: nodeW,
          h: nodeH
        };
      });
    });
    return { pos: pos, width: width, height: height, nodeW: nodeW, nodeH: nodeH };
  }

  function render(container, graph, opts) {
    opts = opts || {};
    if (!container) return;
    clear(container);
    var nodes = (graph && graph.nodes) ? graph.nodes.slice() : [];
    var rawEdges = (graph && graph.edges) ? graph.edges.slice() : [];
    if (!nodes.length) {
      container.appendChild(el('div', {
        style: { padding: '28px', textAlign: 'center', color: 'var(--ds-ink-dim, #94a3b8)', fontFamily: 'var(--ds-mono, monospace)', fontSize: '12px' }
      }, opts.emptyText || 'No graph nodes recorded yet. Run recon/engagement to populate the topology.'));
      return;
    }
    var maxNodes = opts.maxNodes || 140;
    if (nodes.length > maxNodes) {
      nodes.sort(function (a, b) { return (b.degree || 0) - (a.degree || 0); });
      nodes = nodes.slice(0, maxNodes);
    }
    var nodeIds = {};
    nodes.forEach(function (n) { nodeIds[n.id] = true; });
    var edges = [];
    rawEdges.forEach(function (e) {
      var s = e.source || e.from;
      var t = e.target || e.to;
      if (s && t && nodeIds[s] && nodeIds[t]) {
        edges.push({ source: s, target: t, relation: e.relation || e.relationship || 'RELATED', confidence: e.confidence, meta: e.metadata || e });
      }
    });

    var lay = layout(nodes, edges);
    var svg = svgEl('svg', {
      width: lay.width,
      height: lay.height,
      viewBox: '0 0 ' + lay.width + ' ' + lay.height,
      role: 'img',
      'aria-label': 'Topology graph',
      style: 'display:block;font-family:var(--ds-mono,ui-monospace,monospace);'
    });
    var defs = svgEl('defs');
    function marker(id, color) {
      var m = svgEl('marker', {
        id: id, viewBox: '0 0 10 10', refX: '9', refY: '5',
        markerWidth: '7', markerHeight: '7', orient: 'auto-start-reverse'
      });
      m.appendChild(svgEl('path', { d: 'M 0 0 L 10 5 L 0 10 z', fill: color }));
      defs.appendChild(m);
    }
    marker('pg-arrow', '#64748b');
    marker('pg-arrow-active', '#22d3ee');
    svg.appendChild(defs);

    // Edge layer
    var edgeLayer = svgEl('g', { class: 'pg-edges' });
    edges.forEach(function (e, idx) {
      var a = lay.pos[e.source], b = lay.pos[e.target];
      if (!a || !b) return;
      var x1, y1, x2, y2, d;
      if (a.col === b.col) {
        // Same column: route arc to the right.
        x1 = a.x + a.w; y1 = a.y + a.h / 2;
        x2 = b.x + b.w; y2 = b.y + b.h / 2;
        var bulge = 46 + Math.min(90, Math.abs(y2 - y1) * 0.16);
        d = 'M ' + x1 + ' ' + y1 + ' C ' + (x1 + bulge) + ' ' + y1 + ', ' + (x2 + bulge) + ' ' + y2 + ', ' + x2 + ' ' + y2;
      } else {
        x1 = a.x + a.w; y1 = a.y + a.h / 2;
        x2 = b.x; y2 = b.y + b.h / 2;
        var dx = Math.max(40, Math.abs(x2 - x1) * 0.45);
        d = 'M ' + x1 + ' ' + y1 + ' C ' + (x1 + dx) + ' ' + y1 + ', ' + (x2 - dx) + ' ' + y2 + ', ' + x2 + ' ' + y2;
      }
      var color = (opts.highlight && opts.highlight(e)) ? '#22d3ee' : '#475569';
      var path = svgEl('path', {
        d: d, fill: 'none', stroke: color,
        'stroke-width': (opts.highlight && opts.highlight(e)) ? '1.8' : '1.2',
        'stroke-opacity': '0.85',
        'marker-end': 'url(#' + ((opts.highlight && opts.highlight(e)) ? 'pg-arrow-active' : 'pg-arrow') + ')',
        'data-edge-idx': idx
      });
      var title = svgEl('title');
      title.textContent = e.relation + ' (' + e.source + ' -> ' + e.target + ')';
      path.appendChild(title);
      edgeLayer.appendChild(path);
      if (opts.showEdgeLabels !== false) {
        var lx = (x1 + x2) / 2 + (a.col === b.col ? 28 : 0);
        var ly = (y1 + y2) / 2 - 5 + (a.col === b.col ? 0 : 0);
        var lbl = svgEl('text', {
          x: lx, y: ly, 'font-size': '8', fill: '#94a3b8', 'text-anchor': 'middle'
        });
        lbl.textContent = truncate(e.relation, 16);
        edgeLayer.appendChild(lbl);
      }
    });
    svg.appendChild(edgeLayer);

    // Node layer
    var nodeLayer = svgEl('g', { class: 'pg-nodes' });
    nodes.forEach(function (n) {
      var p = lay.pos[n.id];
      if (!p) return;
      var t = normNodeType(n.type);
      var color = TYPE_COLORS[t] || TYPE_COLORS[String(n.type || '').toLowerCase()] || TYPE_COLORS.host;
      var g = svgEl('g', {
        transform: 'translate(' + p.x + ',' + p.y + ')',
        style: 'cursor:pointer',
        'data-node-id': n.id
      });
      var rect = svgEl('rect', {
        width: lay.nodeW, height: lay.nodeH, rx: '7', ry: '7',
        fill: '#0f172a', stroke: color, 'stroke-width': '1.2', 'stroke-opacity': '0.9'
      });
      g.appendChild(rect);
      var dot = svgEl('circle', { cx: '12', cy: lay.nodeH / 2, r: '4', fill: color });
      g.appendChild(dot);
      var label = svgEl('text', {
        x: '22', y: lay.nodeH / 2 - 3, 'font-size': '10', fill: '#e2e8f0', 'font-weight': '700'
      });
      label.textContent = truncate(n.label || n.id, 24);
      g.appendChild(label);
      var sub = svgEl('text', { x: '22', y: lay.nodeH / 2 + 9, 'font-size': '8', fill: '#94a3b8' });
      var attrs = (n.attrs && typeof n.attrs === 'object') ? n.attrs : {};
      var sev = attrs.severity || n.severity || '';
      var extra = attrs.status || n.status || attrs.verdict || n.verdict || '';
      var subText = (n.type || t) + (sev ? ' · ' + sev : '') + (extra ? ' · ' + extra : '');
      sub.textContent = truncate(subText, 32);
      g.appendChild(sub);
      var title = svgEl('title');
      title.textContent = String(n.label || n.id) + '\n' + String(n.id);
      g.appendChild(title);
      g.addEventListener('click', function () {
        if (opts.onSelect) opts.onSelect(n, edges.filter(function (e) { return e.source === n.id || e.target === n.id; }));
      });
      nodeLayer.appendChild(g);
    });
    svg.appendChild(nodeLayer);

    var scroller = el('div', {
      style: { overflow: 'auto', width: '100%', height: '100%', background: 'var(--ds-void, #0b1220)' }
    });
    scroller.appendChild(svg);
    container.appendChild(scroller);
    if (graph && nodes.length < ((graph.nodes || []).length)) {
      container.appendChild(el('div', {
        style: { padding: '4px 10px', fontSize: '10px', color: 'var(--ds-ink-dim, #94a3b8)' }
      }, 'Showing top ' + nodes.length + ' nodes by degree (of ' + (graph.nodes || []).length + ')'));
    }
  }

  function getApi() {
    return window.proxsynthApi && typeof window.proxsynthApi.apiFetch === 'function'
      ? window.proxsynthApi.apiFetch : fetch;
  }

  function openModal(project, opts) {
    opts = opts || {};
    var proj = String(project || 'default').trim() || 'default';
    var overlay = el('div', {
      id: 'proxsynthTopologyOverlay',
      role: 'dialog',
      'aria-modal': 'true',
      'aria-label': 'Multi-Target Topology Graph',
      style: {
        position: 'fixed', inset: '0', zIndex: '10055', background: 'rgba(2,6,15,0.86)',
        display: 'flex', alignItems: 'center', justifyContent: 'center', padding: '16px'
      }
    });
    var panel = el('div', {
      style: {
        width: 'min(1240px, 97vw)', height: '90vh', display: 'flex', flexDirection: 'column',
        background: 'var(--ds-void, #0b1220)', color: 'var(--ds-ink, #e2e8f0)',
        border: '1px solid var(--ds-line-strong, #334155)', borderRadius: '14px',
        boxShadow: '0 24px 70px rgba(0,0,0,.6)', fontFamily: 'var(--ds-mono, ui-monospace, monospace)',
        fontSize: '11px', overflow: 'hidden'
      }
    });
    var header = el('div', {
      style: {
        display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px',
        flexWrap: 'wrap', padding: '10px 12px', background: 'var(--ds-raised, #0f172a)',
        borderBottom: '1px solid var(--ds-line, #1e293b)'
      }
    });
    var titleWrap = el('div');
    titleWrap.appendChild(el('div', { style: { fontWeight: '700', fontSize: '13px' } }, 'Multi-Target Topology Graph'));
    var sub = el('div', { style: { fontSize: '10px', color: 'var(--ds-ink-dim, #94a3b8)' } }, 'Project: ' + proj);
    titleWrap.appendChild(sub);
    header.appendChild(titleWrap);

    var controls = el('div', { style: { display: 'flex', alignItems: 'center', gap: '6px', flexWrap: 'wrap' } });
    var status = el('span', { style: { fontSize: '10px', color: 'var(--ds-ink-dim, #94a3b8)' } }, '');
    var currentMode = (opts && opts.mode === 'workflow') ? 'workflow' : 'all';
    var modeSel = el('select', {
      style: {
        background: 'var(--ds-sunken, #020617)', color: 'var(--ds-ink, #e2e8f0)',
        border: '1px solid var(--ds-line-strong, #334155)', borderRadius: '6px', padding: '4px 6px',
        fontSize: '10px', fontFamily: 'var(--ds-mono, monospace)'
      },
      'aria-label': 'Graph mode'
    });
    [['all', 'All Graph'], ['workflow', 'Workflow Map']].forEach(function (pair) {
      modeSel.appendChild(el('option', { value: pair[0] }, pair[1]));
    });
    modeSel.value = currentMode;
    controls.appendChild(modeSel);
    var relSel = el('select', {
      style: {
        background: 'var(--ds-sunken, #020617)', color: 'var(--ds-ink, #e2e8f0)',
        border: '1px solid var(--ds-line-strong, #334155)', borderRadius: '6px', padding: '4px 6px',
        fontSize: '10px', fontFamily: 'var(--ds-mono, monospace)'
      }
    });
    [['', 'All relations'], ['HAS_SERVICE', 'HAS_SERVICE'], ['CONNECTS_TO', 'CONNECTS_TO'],
     ['ADJACENT_TO', 'ADJACENT_TO'], ['ROUTES_VIA', 'ROUTES_VIA'], ['TALKS_TO', 'TALKS_TO'],
     ['HAS_SESSION', 'HAS_SESSION'], ['ALIAS_OF', 'ALIAS_OF'], ['HAS_FINDING', 'HAS_FINDING']].forEach(function (pair) {
      var o = el('option', { value: pair[0] }, pair[1]);
      relSel.appendChild(o);
    });
    relSel.disabled = (currentMode === 'workflow');
    relSel.title = 'Relation filter (disabled in Workflow Map)';
    controls.appendChild(relSel);
    function btn(text, onclick, title) {
      return el('button', {
        type: 'button', title: title || '',
        style: {
          background: 'var(--ds-raised, #111827)', color: 'var(--ds-ink, #cbd5e1)',
          border: '1px solid var(--ds-line-strong, #334155)', borderRadius: '6px',
          padding: '4px 8px', fontSize: '10px', cursor: 'pointer', fontWeight: '600'
        }, onclick: onclick
      }, text);
    }
    var refreshBtn = btn('Refresh', function () { load(); });
    controls.appendChild(refreshBtn);
    controls.appendChild(btn('JSON', function () { downloadExport('json'); }));
    controls.appendChild(btn('GraphML', function () { downloadExport('graphml'); }));
    controls.appendChild(btn('DOT', function () { downloadExport('dot'); }));
    controls.appendChild(btn('Close', function () { close(); }));
    header.appendChild(controls);
    panel.appendChild(header);

    var body = el('div', { style: { flex: '1', display: 'flex', minHeight: '0' } });
    var canvas = el('div', { id: 'proxsynthTopologyCanvas', style: { flex: '1', minWidth: '0', overflow: 'auto', position: 'relative' } });
    var inspector = el('aside', {
      style: {
        width: '270px', borderLeft: '1px solid var(--ds-line, #1e293b)',
        background: 'var(--ds-raised, #0f172a)', padding: '10px', overflowY: 'auto',
        boxSizing: 'border-box', flex: '0 0 270px'
      }
    });
    inspector.appendChild(el('div', { style: { fontWeight: '700', marginBottom: '6px' } }, 'Node Inspector'));
    var inspectorBody = el('div', { style: { fontSize: '10px', color: 'var(--ds-ink-dim, #94a3b8)', lineHeight: '1.5' } },
      'Select a node to inspect its attributes and relations.');
    inspector.appendChild(inspectorBody);
    body.appendChild(canvas);
    body.appendChild(inspector);
    panel.appendChild(body);
    var footer = el('div', {
      style: {
        padding: '6px 12px', borderTop: '1px solid var(--ds-line, #1e293b)',
        display: 'flex', justifyContent: 'space-between', fontSize: '10px', color: 'var(--ds-ink-dim, #94a3b8)'
      }
    });
    footer.appendChild(status);
    footer.appendChild(el('span', null, 'Click node to inspect · click-and-drag not required'));
    panel.appendChild(footer);
    overlay.appendChild(panel);

    overlay.addEventListener('click', function (ev) { if (ev.target === overlay) close(); });
    function onKey(ev) { if (ev.key === 'Escape') close(); }
    document.addEventListener('keydown', onKey);
    function close() {
      document.removeEventListener('keydown', onKey);
      if (overlay.parentNode) overlay.parentNode.removeChild(overlay);
    }
    document.body.appendChild(overlay);

    function resetInspector() {
      clear(inspectorBody);
      inspectorBody.appendChild(el('div', null, 'Select a node to inspect its attributes and relations.'));
    }
    var currentGraph = null;
    var loadSeq = 0;
    function renderCurrent() {
      if (!currentGraph) return;
      var modeLabel = currentMode === 'workflow' ? 'Workflow Map' : 'All Graph';
      var graph = currentMode === 'workflow' ? workflowFilter(currentGraph) : currentGraph;
      clear(canvas);
      render(canvas, graph, {
        onSelect: function (node, nodeEdges) { showInspector(node, nodeEdges); },
        emptyText: currentMode === 'workflow'
          ? 'No workflow records yet. Run crawl/engagement or /api/workflows/sync to map multi-step workflows.'
          : undefined
      });
      var nodeCount = (graph.nodes || []).length;
      var edgeCount = (graph.edges || []).length;
      var s = (graph && graph.summary) || {};
      status.textContent = modeLabel + ' · ' + nodeCount + ' nodes · ' + edgeCount + ' edges' +
        (currentMode !== 'workflow' && s.host_count !== undefined ? ' · ' + s.host_count + ' hosts' : '') +
        ' · project ' + (graph.project || proj);
    }
    function showInspector(node, nodeEdges) {
      clear(inspectorBody);
      inspectorBody.appendChild(el('div', { style: { fontWeight: '700', color: 'var(--ds-ink, #e2e8f0)', marginBottom: '4px' } }, node.label || node.id));
      inspectorBody.appendChild(el('div', { style: { marginBottom: '6px' } }, 'id: ' + node.id));
      inspectorBody.appendChild(el('div', { style: { marginBottom: '6px' } }, 'type: ' + (node.type || 'unknown')));
      if (node.attrs && Object.keys(node.attrs).length) {
        inspectorBody.appendChild(el('div', { style: { fontWeight: '700', margin: '6px 0 2px' } }, 'Attributes'));
        node.attrs && Object.keys(node.attrs).forEach(function (k) {
          var v = node.attrs[k];
          if (v === '' || v === null || v === undefined) return;
          if (typeof v === 'object') { try { v = JSON.stringify(v); } catch (e) { v = String(v); } }
          inspectorBody.appendChild(el('div', { style: { wordBreak: 'break-word' } }, k + ': ' + String(v)));
        });
      }
      inspectorBody.appendChild(el('div', { style: { fontWeight: '700', margin: '6px 0 2px' } },
        'Relations (' + nodeEdges.length + ')'));
      nodeEdges.slice(0, 40).forEach(function (e) {
        var dir = e.source === node.id ? '→ ' + e.target : '← ' + e.source;
        var tool = e.source_tool ? ' [' + e.source_tool + ']' : '';
        inspectorBody.appendChild(el('div', { style: { wordBreak: 'break-word', marginBottom: '2px' } },
          e.relation + ' ' + dir + tool));
      });
    }

    function load() {
      var seq = ++loadSeq;
      status.textContent = 'Loading topology…';
      var rel = (currentMode !== 'workflow' && relSel.value) ? '&relation=' + encodeURIComponent(relSel.value) : '';
      var url = '/api/graph/topology?project=' + encodeURIComponent(proj) + rel;
      Promise.resolve(getApi()(url, { method: 'GET' })).then(function (res) {
        if (!res || !res.ok) throw new Error('HTTP ' + (res ? res.status : '?'));
        return res.json();
      }).then(function (data) {
        if (seq !== loadSeq) return;
        currentGraph = data;
        renderCurrent();
        opts.onLoaded && opts.onLoaded(data);
      }).catch(function (err) {
        if (seq !== loadSeq) return;
        status.textContent = 'Failed to load topology: ' + (err && err.message ? err.message : String(err));
        clear(canvas);
        canvas.appendChild(el('div', { style: { padding: '20px', color: '#f87171' } },
          'Failed to load topology: ' + (err && err.message ? err.message : String(err))));
      });
    }

    function downloadExport(fmt) {
      var url = '/api/graph/export?project=' + encodeURIComponent(proj) + '&format=' + encodeURIComponent(fmt);
      if (window.proxsynthApi && typeof window.proxsynthApi.appendKey === 'function') {
        url = window.proxsynthApi.appendKey(url);
      }
      var done = function (text) {
        var mime = fmt === 'graphml' ? 'application/graphml+xml' : (fmt === 'dot' ? 'text/vnd.graphviz' : 'application/json');
        var ext = fmt === 'graphml' ? 'graphml' : (fmt === 'dot' ? 'dot' : 'json');
        try {
          var blob = new Blob([text], { type: mime });
          var a = document.createElement('a');
          a.href = URL.createObjectURL(blob);
          a.download = 'proxsynth_graph_' + proj + '.' + ext;
          document.body.appendChild(a);
          a.click();
          setTimeout(function () { URL.revokeObjectURL(a.href); a.parentNode && a.parentNode.removeChild(a); }, 50);
        } catch (e) {
          status.textContent = 'Export ready: ' + url;
        }
      };
      Promise.resolve(getApi()(url, { method: 'GET' })).then(function (res) {
        if (!res || !res.ok) throw new Error('HTTP ' + (res ? res.status : '?'));
        return res.text();
      }).then(done).catch(function (e) {
        status.textContent = 'Export failed: ' + (e && e.message ? e.message : String(e));
      });
    }

    relSel.addEventListener('change', load);
    modeSel.addEventListener('change', function () {
      currentMode = modeSel.value === 'workflow' ? 'workflow' : 'all';
      relSel.disabled = (currentMode === 'workflow');
      resetInspector();
      // Workflow mode always needs the unfiltered graph; a relation filter also requires a refetch.
      if (relSel.value || !currentGraph) {
        load();
      } else {
        renderCurrent();
      }
    });
    load();
    return { close: close, reload: load };
  }

  window.proxsynthGraph = {
    render: render,
    openModal: openModal,
    TYPE_COLORS: TYPE_COLORS,
    workflowFilter: workflowFilter
  };
})();
