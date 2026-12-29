/*
 * Proxsynth target map (offline SVG, no external libraries).
 *
 * One renderer draws every lens of the Targets map: structure, features, workflow
 * and attack paths. It only draws. The Targets view (attack_surface.js) decides
 * what is selected, so the list and the map always show the same selection.
 *
 *   render(container, graph, opts)     -> map with zoom, pan, search marks and arrow keys
 *   renderList(container, graph, opts) -> the same nodes as rows, for a narrow window
 */
(function () {
  if (window.proxsynthGraph) return;

  var SVG_NS = 'http://www.w3.org/2000/svg';
  var NODE_W = 236, NODE_H = 46, ROW_H = 58, COL_W = 316, PAD = 24, MAX_ROWS = 14;
  var MIN_SCALE = 0.2, MAX_SCALE = 2.5;

  // Both spellings: the topology API uses lower case, the attack graph API upper case.
  var TYPE_ALIASES = { asset: 'host', vulnerability: 'finding' };
  var TYPE_LABELS = {
    entry_point: ['Entry point', 'Entry points'], host: ['Host', 'Hosts'], domain: ['Domain', 'Domains'],
    service: ['Service', 'Services'], share: ['Share', 'Shares'], identity: ['Identity', 'Identities'],
    session_credential: ['Session', 'Sessions'], workflow: ['Workflow', 'Workflows'], role: ['Role', 'Roles'],
    entity: ['Object', 'Objects'], endpoint: ['Endpoint', 'Endpoints'], feature: ['Feature', 'Features'],
    hypothesis: ['Hypothesis', 'Hypotheses'], candidate: ['Test idea', 'Test ideas'], finding: ['Finding', 'Findings'],
    evidence: ['Evidence', 'Evidence'], exploit_chain: ['Attack chain', 'Attack chains'], crown_jewel: ['Impact', 'Impacts']
  };
  var TYPE_ORDER = Object.keys(TYPE_LABELS);

  var WORKFLOW_NODE_TYPES = { workflow: true, candidate: true, feature: true, role: true, entity: true, finding: true };
  var WORKFLOW_EDGE_RELATIONS = {
    CONTAINS: true, TRANSITIONS_TO: true, HAS_CANDIDATE: true, TARGETS: true,
    REQUIRES_ROLE: true, OPERATES_ON: true, CONFIRMED_BY: true, OBSERVED_TRANSITION: true
  };
  // These have their own lens, so the structure map stays readable.
  var NOT_STRUCTURE = { workflow: true, candidate: true, role: true, entity: true, feature: true };

  /* ---------- reading nodes and edges ---------- */

  function typeOf(node) {
    var t = String((node && node.type) || '').trim().toLowerCase();
    return TYPE_ALIASES[t] || t || 'host';
  }
  function typeLabel(type, many) {
    var pair = TYPE_LABELS[type];
    if (pair) return pair[many ? 1 : 0];
    var text = String(type || '').replace(/_/g, ' ');
    return text.charAt(0).toUpperCase() + text.slice(1);
  }
  function sourceOf(e) { return e && (e.source || e.from || e.src_key); }
  function targetOf(e) { return e && (e.target || e.to || e.dst_key); }
  function relationOf(e) { return String((e && (e.relation || e.relationship)) || 'RELATED').trim().toUpperCase(); }
  function relationLabel(rel) { return String(rel || 'RELATED').replace(/_/g, ' ').toLowerCase(); }
  function attrsOf(n) { return (n && (n.attrs || n.data)) || {}; }

  // The type is printed under the name, so prefixes such as "Host:" only cost room.
  function labelOf(n) {
    return String((n && (n.label || n.id)) || '')
      .replace(/^\[[A-Z ]+\]\s*/, '')
      .replace(/^(Host|Workflow|Feature|Crown Jewel|Chained Exploit|Hypothesis \[[A-Z_ ]+\]):\s*/, '')
      .replace(/\s*\[[A-Za-z_ ]+\]$/, '');
  }
  function word(v) {
    if (!v) return '';
    var ui = window.proxsynthUi;
    return (ui && ui.humanStatus ? ui.humanStatus(v) : String(v).replace(/_/g, ' ')).toLowerCase();
  }
  /* `inColumn`: the column title already names the type. */
  function subOf(n, inColumn) {
    var a = attrsOf(n);
    var type = typeOf(n);
    var bits = inColumn ? [] : [typeLabel(type)];
    if (type === 'endpoint') bits.push(word(a.tested_status || a.severity));
    else if (type === 'workflow') bits.push(a.host || '', (a.roles || []).slice(-1)[0] || '');
    else if (type !== 'host' && type !== 'entry_point' && type !== 'feature') {
      var status = a.verification_status || a.status || n.status;
      // A pending test idea waits for a test, not for an approval.
      if (type === 'candidate' && status === 'PENDING') status = 'NOT_TESTED';
      bits.push(word(a.severity || n.severity), word(status));
    } else if (type === 'host') bits.push(a.ip && a.ip !== n.label ? a.ip : '');
    else if (type === 'feature') bits.push(a.route || a.path || '');
    return bits.filter(Boolean).join(', ') || typeLabel(type);
  }
  /* Colour carries test state or risk, never the node type: the type is written out. */
  function toneOf(n) {
    var a = attrsOf(n);
    var type = typeOf(n);
    var status = String(a.tested_status || '').toUpperCase();
    if (status === 'VULNERABLE') return 'risk';
    if (status === 'TESTED') return 'ok';
    if (status === 'IN_PROGRESS') return 'active';
    if (type === 'crown_jewel' || type === 'exploit_chain') return 'risk';
    if (type === 'candidate') return /CONFIRMED|VULNERABLE/i.test(String(a.status || a.verdict || '')) ? 'risk' : 'plain';
    var sev = String(a.severity || n.severity || '').toUpperCase();
    if (type === 'finding' || type === 'endpoint') {
      if (sev === 'CRITICAL' || sev === 'HIGH') return 'risk';
      if (type === 'finding' && sev === 'MEDIUM') return 'check';
    }
    return 'plain';
  }

  function filterGraph(graph, keepNode, keepEdge) {
    graph = graph || {};
    var kept = {};
    var nodes = (graph.nodes || []).filter(function (n) {
      var ok = keepNode(n);
      if (ok) kept[n.id] = true;
      return ok;
    });
    var edges = (graph.edges || []).filter(function (e) {
      return e && kept[sourceOf(e)] && kept[targetOf(e)] && (!keepEdge || keepEdge(e));
    });
    return Object.assign({}, graph, { nodes: nodes, edges: edges });
  }
  function workflowFilter(graph) {
    return filterGraph(graph, function (n) { return WORKFLOW_NODE_TYPES[typeOf(n)]; },
      function (e) { return WORKFLOW_EDGE_RELATIONS[relationOf(e)]; });
  }
  function structureFilter(graph) {
    return filterGraph(graph, function (n) { return !NOT_STRUCTURE[typeOf(n)]; });
  }
  /* Only edges of one relation, and the nodes they join. */
  function relationFilter(graph, relation) {
    if (!relation) return graph;
    var used = {};
    (graph.edges || []).forEach(function (e) {
      if (relationOf(e) === relation) { used[sourceOf(e)] = true; used[targetOf(e)] = true; }
    });
    return filterGraph(graph, function (n) { return used[n.id]; }, function (e) { return relationOf(e) === relation; });
  }
  /* Only these nodes, for showing one attack chain by itself. */
  function nodesFilter(graph, ids) {
    if (!ids) return graph;
    return filterGraph(graph, function (n) { return ids.indexOf(n.id) >= 0; });
  }
  function relationsIn(graph) {
    var seen = {};
    ((graph && graph.edges) || []).forEach(function (e) { seen[relationOf(e)] = true; });
    return Object.keys(seen).sort();
  }
  /* Everything one step away from a node, grouped by what the link means. */
  function connections(graph, nodeId) {
    var byId = {};
    ((graph && graph.nodes) || []).forEach(function (n) { byId[n.id] = n; });
    var seen = {};
    var out = [];
    ((graph && graph.edges) || []).forEach(function (e) {
      var s = sourceOf(e), t = targetOf(e);
      if (s !== nodeId && t !== nodeId) return;
      var other = byId[s === nodeId ? t : s];
      var key = relationOf(e) + '|' + (s === nodeId) + '|' + (s === nodeId ? t : s);
      if (!other || seen[key]) return;
      seen[key] = true;
      out.push({
        key: key, node: other, outgoing: s === nodeId, relation: relationLabel(relationOf(e)), tone: toneOf(other),
        label: labelOf(other), sub: subOf(other), why: (e.metadata && e.metadata.evidence) || e.evidence || ''
      });
    });
    return out.sort(function (a, b) { return a.relation.localeCompare(b.relation) || a.label.localeCompare(b.label); });
  }

  /* ---------- DOM helpers ---------- */

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }
  function svgEl(tag, attrs, text) {
    var node = document.createElementNS(SVG_NS, tag);
    Object.keys(attrs || {}).forEach(function (k) { node.setAttribute(k, String(attrs[k])); });
    if (text !== undefined) node.textContent = String(text);
    return node;
  }
  function clear(node) { while (node && node.firstChild) node.removeChild(node.firstChild); }
  // Machine names keep both ends, because paths usually differ at the end.
  var MACHINE_NAMES = { endpoint: true, host: true, service: true, share: true, identity: true, domain: true };
  function shorten(s, max, keepEnd) {
    s = String(s || '');
    if (s.length <= max) return s;
    if (!keepEnd) return s.slice(0, max - 1).trimEnd() + '…';
    var tail = Math.floor((max - 1) * 0.55);
    return s.slice(0, max - 1 - tail) + '…' + s.slice(-tail);
  }

  /* ---------- layout ---------- */

  function columnsFor(nodes, edges) {
    var groups = {};
    nodes.forEach(function (n) { var t = typeOf(n); (groups[t] = groups[t] || []).push(n); });
    var types = Object.keys(groups).sort(function (a, b) {
      var ia = TYPE_ORDER.indexOf(a), ib = TYPE_ORDER.indexOf(b);
      return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib) || a.localeCompare(b);
    });
    if (types.length > 1) return types.map(function (t) { return { title: typeLabel(t, true), nodes: groups[t] }; });

    // One type only (features): order by distance from where the flow starts.
    var next = {}, incoming = {}, level = {};
    edges.forEach(function (e) {
      if (e.source === e.target) return;
      (next[e.source] = next[e.source] || []).push(e.target);
      incoming[e.target] = (incoming[e.target] || 0) + 1;
    });
    var starts = nodes.filter(function (n) { return !incoming[n.id] && next[n.id]; });
    if (!starts.length) starts = nodes.filter(function (n) { return next[n.id]; }).slice(0, 1);
    var queue = starts.map(function (n) { level[n.id] = 0; return n.id; });
    while (queue.length) {
      var id = queue.shift();
      (next[id] || []).forEach(function (t) { if (level[t] === undefined) { level[t] = level[id] + 1; queue.push(t); } });
    }
    var cols = [], loose = [];
    nodes.forEach(function (n) {
      if (level[n.id] === undefined) { loose.push(n); return; }
      (cols[level[n.id]] = cols[level[n.id]] || { title: level[n.id] ? 'Step ' + (level[n.id] + 1) : 'Starts here', nodes: [] }).nodes.push(n);
    });
    cols = cols.filter(Boolean);
    if (loose.length) cols.push({ title: 'Not linked yet', nodes: loose });
    return cols;
  }

  function layout(nodes, edges) {
    var neighbours = {};
    edges.forEach(function (e) {
      (neighbours[e.source] = neighbours[e.source] || []).push(e.target);
      (neighbours[e.target] = neighbours[e.target] || []).push(e.source);
    });
    var cols = columnsFor(nodes, edges);
    var rank = {};
    cols.forEach(function (c) {
      c.nodes.sort(function (a, b) { return labelOf(a).localeCompare(labelOf(b)); });
      c.nodes.forEach(function (n, i) { rank[n.id] = i / c.nodes.length; });
    });
    // Put each node next to what it links to, so fewer lines cross.
    [cols, cols.slice().reverse(), cols].forEach(function (pass) {
      pass.forEach(function (c) {
        var weight = {};
        c.nodes.forEach(function (n) {
          var near = neighbours[n.id] || [];
          weight[n.id] = near.length ? near.reduce(function (sum, id) { return sum + rank[id]; }, 0) / near.length : rank[n.id];
        });
        c.nodes.sort(function (a, b) { return weight[a.id] - weight[b.id] || rank[a.id] - rank[b.id]; });
        c.nodes.forEach(function (n, i) { rank[n.id] = i / c.nodes.length; });
      });
    });
    var pos = {}, titles = [], x = PAD, rows = 0, colIndex = 0;
    cols.forEach(function (c) {
      titles.push({ x: x, text: c.title + ' (' + c.nodes.length + ')' });
      for (var start = 0; start < c.nodes.length; start += MAX_ROWS) {
        c.nodes.slice(start, start + MAX_ROWS).forEach(function (n, i) {
          pos[n.id] = { x: x, y: PAD + 24 + i * ROW_H, col: colIndex };
          rows = Math.max(rows, i + 1);
        });
        colIndex += 1;
        x += start + MAX_ROWS < c.nodes.length ? NODE_W + 18 : COL_W;
      }
    });
    return { pos: pos, titles: titles, width: x - (COL_W - NODE_W) + PAD, height: PAD * 2 + 24 + rows * ROW_H };
  }

  function curve(a, b) {
    var y1 = a.y + NODE_H / 2, y2 = b.y + NODE_H / 2;
    if (a.col === b.col) {
      var side = a.x + NODE_W, bulge = 26 + Math.min(44, Math.abs(y2 - y1) * 0.12);
      return 'M' + side + ' ' + y1 + 'C' + (side + bulge) + ' ' + y1 + ' ' + (side + bulge) + ' ' + y2 + ' ' + side + ' ' + y2;
    }
    var right = b.col > a.col;
    var x1 = right ? a.x + NODE_W : a.x, x2 = right ? b.x : b.x + NODE_W;
    var dx = Math.max(30, Math.abs(x2 - x1) * 0.45) * (right ? 1 : -1);
    return 'M' + x1 + ' ' + y1 + 'C' + (x1 + dx) + ' ' + y1 + ' ' + (x2 - dx) + ' ' + y2 + ' ' + x2 + ' ' + y2;
  }

  /* Most connected first when the graph is too large to draw at once. */
  function pick(graph, max) {
    var nodes = ((graph && graph.nodes) || []).slice();
    var total = nodes.length;
    if (max && total > max) {
      nodes.sort(function (a, b) { return (b.degree || 0) - (a.degree || 0); });
      nodes = nodes.slice(0, max);
    }
    var ids = {};
    nodes.forEach(function (n) { ids[n.id] = true; });
    var seen = {}, edges = [];
    ((graph && graph.edges) || []).forEach(function (e) {
      var s = sourceOf(e), t = targetOf(e), key = s + '|' + t;
      if (!ids[s] || !ids[t]) return;
      if (seen[key]) { if (seen[key].relations.indexOf(relationOf(e)) < 0) seen[key].relations.push(relationOf(e)); return; }
      seen[key] = { source: s, target: t, relations: [relationOf(e)] };
      edges.push(seen[key]);
    });
    return { nodes: nodes, edges: edges, total: total };
  }

  /* ---------- the map ---------- */

  function render(container, graph, opts) {
    opts = opts || {};
    clear(container);
    var data = pick(graph, opts.maxNodes === undefined ? 140 : opts.maxNodes);
    if (!data.nodes.length) return null;

    var lay = layout(data.nodes, data.edges);
    var svg = svgEl('svg', { class: 'pg' + (data.edges.length > 60 ? ' is-dense' : ''), width: '100%', height: '100%', role: 'group', 'aria-label': opts.label || 'Target map. Use the arrow keys to move between nodes and Enter to open one.' });
    var world = svgEl('g');
    var edgeLayer = svgEl('g', { class: 'pg-edges' }), nodeLayer = svgEl('g'), labelLayer = svgEl('g', { class: 'pg-edge-labels' });
    var defs = svgEl('defs');
    [['pg-arrow', 'pg-head'], ['pg-arrow-on', 'pg-head is-on']].forEach(function (m) {
      var marker = svgEl('marker', { id: m[0], viewBox: '0 0 10 10', refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, markerUnits: 'userSpaceOnUse', orient: 'auto-start-reverse' });
      marker.appendChild(svgEl('path', { d: 'M0 0L10 5L0 10z', class: m[1] }));
      defs.appendChild(marker);
    });
    svg.appendChild(defs);
    lay.titles.forEach(function (t) { world.appendChild(svgEl('text', { x: t.x, y: PAD + 8, class: 'pg-title' }, t.text)); });

    data.edges.forEach(function (e) {
      e.path = svgEl('path', { d: curve(lay.pos[e.source], lay.pos[e.target]), class: 'pg-edge', 'marker-end': 'url(#pg-arrow)' });
      edgeLayer.appendChild(e.path);
    });

    var parts = {};
    data.nodes.forEach(function (n) {
      var p = lay.pos[n.id];
      var g = svgEl('g', {
        class: 'pg-node', transform: 'translate(' + p.x + ',' + p.y + ')', 'data-node-id': n.id, 'data-tone': toneOf(n),
        role: 'button', tabindex: -1, 'aria-label': labelOf(n) + ', ' + subOf(n)
      });
      g.appendChild(svgEl('rect', { class: 'pg-box', width: NODE_W, height: NODE_H, rx: 4 }));
      g.appendChild(svgEl('rect', { class: 'pg-tone', width: 5, height: NODE_H, rx: 2 }));
      var machine = MACHINE_NAMES[typeOf(n)];
      g.appendChild(svgEl('text', { class: 'pg-label' + (machine ? ' is-machine' : ''), x: 14, y: 19 }, shorten(labelOf(n), machine ? 26 : 31, machine)));
      g.appendChild(svgEl('text', { class: 'pg-sub', x: 14, y: 36 }, shorten(subOf(n, true), 37)));
      g.appendChild(svgEl('title', {}, labelOf(n) + '\n' + subOf(n)));
      nodeLayer.appendChild(g);
      parts[n.id] = { node: n, el: g, pos: p };
    });
    world.appendChild(edgeLayer); world.appendChild(nodeLayer); world.appendChild(labelLayer);
    svg.appendChild(world);
    container.appendChild(svg);

    /* zoom and pan */
    var view = { x: 0, y: 0, k: 1 };
    function apply() { world.setAttribute('transform', 'translate(' + view.x + ',' + view.y + ') scale(' + view.k + ')'); }
    function size() { return { w: container.clientWidth || 800, h: container.clientHeight || 500 }; }
    function keepInside() {
      var s = size(), w = lay.width * view.k, h = lay.height * view.k;
      view.x = Math.min(s.w * 0.6, Math.max(s.w * 0.4 - w, view.x));
      view.y = Math.min(s.h * 0.6, Math.max(s.h * 0.4 - h, view.y));
    }
    function zoomTo(k, cx, cy) {
      var s = size();
      if (cx === undefined) { cx = s.w / 2; cy = s.h / 2; }
      k = Math.min(MAX_SCALE, Math.max(MIN_SCALE, k));
      view.x = cx - (cx - view.x) * (k / view.k);
      view.y = cy - (cy - view.y) * (k / view.k);
      view.k = k;
      keepInside(); apply();
    }
    function fit() {
      var s = size();
      view.k = Math.min(1, Math.max(MIN_SCALE, Math.min(s.w / lay.width, s.h / lay.height)));
      view.x = Math.max(0, (s.w - lay.width * view.k) / 2); view.y = 0;
      apply();
    }
    function reveal(id, centre) {
      var part = parts[id];
      if (!part) return;
      var s = size(), left = view.x + part.pos.x * view.k, top = view.y + part.pos.y * view.k;
      var w = NODE_W * view.k, h = NODE_H * view.k, gap = 16;
      if (centre && (left < 0 || top < 0 || left + w > s.w || top + h > s.h)) {
        view.x += s.w / 2 - (left + w / 2); view.y += s.h / 2 - (top + h / 2);
      } else {
        if (left < gap) view.x += gap - left; else if (left + w > s.w - gap) view.x -= left + w - (s.w - gap);
        if (top < gap) view.y += gap - top; else if (top + h > s.h - gap) view.y -= top + h - (s.h - gap);
      }
      apply();
    }
    // Open at full size, so the text is readable. "Fit" shows everything at once.
    fit();
    if (view.k < 1) { view = { x: 0, y: 0, k: 1 }; apply(); }

    /* selection, search marks and highlighted path */
    var state = { selected: null, match: null };
    function paint() {
      var near = {};
      clear(labelLayer);
      data.edges.forEach(function (e) {
        var on = Boolean(state.selected && (e.source === state.selected || e.target === state.selected));
        if (on) { near[e.source] = true; near[e.target] = true; }
        e.path.setAttribute('class', 'pg-edge' + (on ? ' is-on' : (state.selected || state.match) ? ' is-faded' : ''));
        e.path.setAttribute('marker-end', on ? 'url(#pg-arrow-on)' : 'url(#pg-arrow)');
        if (on) {
          edgeLayer.appendChild(e.path);
          var a = lay.pos[e.source], b = lay.pos[e.target];
          labelLayer.appendChild(svgEl('text', {
            x: a.col === b.col ? a.x + NODE_W + 26 : (a.x + b.x + NODE_W) / 2,
            y: (a.y + b.y + NODE_H) / 2 + 4, 'text-anchor': a.col === b.col ? 'start' : 'middle'
          }, e.relations.map(relationLabel).join(', ')));
        }
      });
      Object.keys(parts).forEach(function (id) {
        var dim = state.match ? !state.match(parts[id].node)
          : state.selected ? !(near[id] || id === state.selected) : false;
        parts[id].el.classList.toggle('is-selected', id === state.selected);
        parts[id].el.classList.toggle('is-faded', dim && id !== state.selected);
        parts[id].el.setAttribute('aria-pressed', id === state.selected ? 'true' : 'false');
      });
    }

    /* keyboard: one tab stop, arrow keys move to the nearest node that way */
    var focusId = data.nodes.reduce(function (best, n) {
      var a = lay.pos[n.id], b = lay.pos[best];
      return a.col < b.col || (a.col === b.col && a.y < b.y) ? n.id : best;
    }, data.nodes[0].id);
    parts[focusId].el.setAttribute('tabindex', 0);
    function moveFocus(id, quiet) {
      if (!parts[id]) return;
      parts[focusId].el.setAttribute('tabindex', -1);
      focusId = id;
      parts[id].el.setAttribute('tabindex', 0);
      if (quiet) return;
      parts[id].el.focus({ preventScroll: true });
      reveal(id);
    }
    function nearest(key) {
      var from = lay.pos[focusId], best = null, bestScore = Infinity;
      Object.keys(parts).forEach(function (id) {
        var p = lay.pos[id], dx = p.x - from.x, dy = p.y - from.y;
        var along = key === 'ArrowRight' ? dx : key === 'ArrowLeft' ? -dx : key === 'ArrowDown' ? dy : -dy;
        var across = key === 'ArrowRight' || key === 'ArrowLeft' ? Math.abs(dy) : Math.abs(dx);
        if (along <= 0) return;
        var score = along + across * 3;
        if (score < bestScore) { bestScore = score; best = id; }
      });
      return best;
    }
    svg.addEventListener('keydown', function (ev) {
      if (ev.ctrlKey || ev.metaKey || ev.altKey) return;
      if (/^Arrow/.test(ev.key)) { var id = nearest(ev.key); if (id) moveFocus(id); }
      else if (ev.key === 'Enter' || ev.key === ' ') { if (opts.onSelect) opts.onSelect(parts[focusId].node); }
      else if (ev.key === '+' || ev.key === '=') zoomTo(view.k * 1.25);
      else if (ev.key === '-') zoomTo(view.k / 1.25);
      else if (ev.key === '0') fit();
      else return;
      ev.preventDefault(); ev.stopPropagation();
    });

    /* pointer: drag anywhere to pan, two fingers to zoom, click a node to open it */
    var pointers = {}, moved = false, startNode = null, pinch = 0;
    function at(ev) { var r = svg.getBoundingClientRect(); return { x: ev.clientX - r.left, y: ev.clientY - r.top }; }
    svg.addEventListener('pointerdown', function (ev) {
      if (ev.button) return;
      pointers[ev.pointerId] = at(ev);
      moved = false; pinch = 0;
      var hit = ev.target.closest && ev.target.closest('.pg-node');
      startNode = hit ? hit.getAttribute('data-node-id') : null;
      try { svg.setPointerCapture(ev.pointerId); } catch (e) { }
    });
    svg.addEventListener('pointermove', function (ev) {
      var last = pointers[ev.pointerId];
      if (!last) return;
      var now = at(ev), ids = Object.keys(pointers);
      if (ids.length === 2) {
        pointers[ev.pointerId] = now;
        var a = pointers[ids[0]], b = pointers[ids[1]], gap = Math.hypot(a.x - b.x, a.y - b.y);
        if (pinch) zoomTo(view.k * gap / pinch, (a.x + b.x) / 2, (a.y + b.y) / 2);
        pinch = gap; moved = true;
        return;
      }
      if (!moved && Math.hypot(now.x - last.x, now.y - last.y) < 4) return;
      moved = true;
      view.x += now.x - last.x; view.y += now.y - last.y;
      pointers[ev.pointerId] = now;
      keepInside(); apply();
    });
    function release(ev) {
      if (!pointers[ev.pointerId]) return;
      delete pointers[ev.pointerId];
      if (ev.type === 'pointerup' && !moved && startNode && parts[startNode]) {
        moveFocus(startNode, true);
        parts[startNode].el.focus({ preventScroll: true });
        if (opts.onSelect) opts.onSelect(parts[startNode].node);
      }
    }
    svg.addEventListener('pointerup', release);
    svg.addEventListener('pointercancel', release);
    svg.addEventListener('wheel', function (ev) {
      ev.preventDefault();
      if (ev.ctrlKey || ev.metaKey) { var p = at(ev); zoomTo(view.k * Math.exp(-ev.deltaY * 0.0022), p.x, p.y); return; }
      view.x -= ev.shiftKey ? ev.deltaY : ev.deltaX;
      view.y -= ev.shiftKey ? 0 : ev.deltaY;
      keepInside(); apply();
    }, { passive: false });

    return {
      shown: data.nodes.length, total: data.total, links: data.edges.length,
      has: function (id) { return Boolean(parts[id]); },
      zoomIn: function () { zoomTo(view.k * 1.25); },
      zoomOut: function () { zoomTo(view.k / 1.25); },
      fit: fit,
      scale: function () { return view.k; },
      select: function (id) {
        state.selected = id && parts[id] ? id : null;
        paint();
        if (state.selected) { moveFocus(id, true); reveal(id, true); }
      },
      setMatch: function (fn) { state.match = fn || null; paint(); }
    };
  }

  /* ---------- narrow window: the same nodes as rows ---------- */

  function renderList(container, graph, opts) {
    opts = opts || {};
    clear(container);
    var nodes = ((graph && graph.nodes) || []);
    if (!nodes.length) return null;
    var links = {}, rows = {}, groups = {}, heads = {};
    ((graph && graph.edges) || []).forEach(function (e) {
      [sourceOf(e), targetOf(e)].forEach(function (id) { links[id] = (links[id] || 0) + 1; });
    });
    nodes.forEach(function (n) { var t = typeOf(n); (groups[t] = groups[t] || []).push(n); });
    var wrap = el('div', 'pg-list');
    Object.keys(groups).sort(function (a, b) {
      var ia = TYPE_ORDER.indexOf(a), ib = TYPE_ORDER.indexOf(b);
      return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib);
    }).forEach(function (t) {
      var section = el('section');
      section.appendChild(el('h3', 'pg-list__head', typeLabel(t, true) + ' (' + groups[t].length + ')'));
      var box = el('div', 'ds-greenbar');
      groups[t].slice().sort(function (a, b) { return labelOf(a).localeCompare(labelOf(b)); }).forEach(function (n) {
        var row = el('button', 'pg-list__row ds-row');
        row.type = 'button';
        row.setAttribute('data-tone', toneOf(n));
        row.appendChild(el('span', 'pg-list__label', labelOf(n)));
        row.appendChild(el('span', 'pg-list__count', (links[n.id] || 0) + (links[n.id] === 1 ? ' link' : ' links')));
        row.appendChild(el('span', 'pg-list__sub', subOf(n, true)));
        row.addEventListener('click', function () { if (opts.onSelect) opts.onSelect(n); });
        box.appendChild(row);
        rows[n.id] = { el: row, node: n, type: t };
      });
      section.appendChild(box);
      wrap.appendChild(section);
      heads[t] = section;
    });
    container.appendChild(wrap);
    function show(test) {
      var left = {};
      Object.keys(rows).forEach(function (id) {
        var ok = !test || test(rows[id].node);
        rows[id].el.hidden = !ok;
        if (ok) left[rows[id].type] = true;
      });
      Object.keys(heads).forEach(function (t) { heads[t].hidden = !left[t]; });
    }
    var none = function () { };
    return {
      isList: true, shown: nodes.length, total: nodes.length, links: ((graph && graph.edges) || []).length,
      has: function (id) { return Boolean(rows[id]); },
      zoomIn: none, zoomOut: none, fit: none, scale: function () { return 1; },
      select: function (id) { Object.keys(rows).forEach(function (r) { rows[r].el.classList.toggle('is-selected', r === id); }); },
      setMatch: function (fn) { show(fn); }
    };
  }

  function exportGraph(project, format) {
    var ui = window.proxsynthUi;
    var types = { json: 'application/json', graphml: 'application/graphml+xml', dot: 'text/vnd.graphviz' };
    var call = window.proxsynthApi && window.proxsynthApi.apiFetch ? window.proxsynthApi.apiFetch : fetch;
    return Promise.resolve(call('/api/graph/export?project=' + encodeURIComponent(project) + '&format=' + encodeURIComponent(format)))
      .then(function (res) {
        if (!res || !res.ok) throw new Error('the server answered ' + (res ? res.status : 'nothing'));
        return res.text();
      }).then(function (text) {
        var a = document.createElement('a');
        a.href = URL.createObjectURL(new Blob([text], { type: types[format] || 'text/plain' }));
        a.download = 'proxsynth_graph_' + project + '.' + format;
        document.body.appendChild(a);
        a.click();
        setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 50);
      }).catch(function (err) { ui.toast('The map was not exported', err.message, 'error'); });
  }

  window.proxsynthGraph = {
    render: render, renderList: renderList, exportGraph: exportGraph,
    workflowFilter: workflowFilter, structureFilter: structureFilter, relationFilter: relationFilter, nodesFilter: nodesFilter,
    relationsIn: relationsIn, connections: connections,
    typeOf: typeOf, typeLabel: typeLabel, labelOf: labelOf, subOf: subOf, toneOf: toneOf, relationLabel: relationLabel
  };
})();
