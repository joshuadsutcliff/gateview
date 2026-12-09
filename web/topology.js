// Gateview Multi-Topology Interactive Renderer (11 Scale-Proof Layouts + Cursor Zoom + XSS-Safe Escaping)

function escHtml(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}
function escJs(s) {
  return String(s ?? '').replace(/\\/g, '\\\\').replace(/'/g, "\\'");
}

const TOPO_STATE = {
  layout: localStorage.getItem('gateview.topo.layout') || 'layered',
  action: 'all',
  dir: 'both',
  locked: null,
  hover: null,
  selectedEdgeId: null,
  zoom: 1,
  panX: 0,
  panY: 0,
  dragging: false,
  dragStartX: 0,
  dragStartY: 0,
  vbW: 1160,
  vbH: 680,
};

function initTopoControls() {
  const sel = document.getElementById('topoLayoutSelect');
  if (sel) sel.value = TOPO_STATE.layout;
  const svg = document.getElementById('topoSvg');
  if (!svg || svg.dataset.panBound) return;
  svg.dataset.panBound = '1';

  // Cursor-centered smooth wheel zoom
  svg.addEventListener('wheel', (ev) => {
    ev.preventDefault();
    const rect = svg.getBoundingClientRect();
    const mx = ((ev.clientX - rect.left) / rect.width) * TOPO_STATE.vbW;
    const my = ((ev.clientY - rect.top) / rect.height) * TOPO_STATE.vbH;

    const oldZoom = TOPO_STATE.zoom;
    const factor = ev.deltaY < 0 ? 1.14 : 0.87;
    const newZoom = Math.max(0.4, Math.min(3.5, oldZoom * factor));

    // Keep point (mx, my) fixed under cursor
    TOPO_STATE.panX = mx - ((mx - TOPO_STATE.panX) / oldZoom) * newZoom;
    TOPO_STATE.panY = my - ((my - TOPO_STATE.panY) / oldZoom) * newZoom;
    TOPO_STATE.zoom = newZoom;
    applyTopoTransform();
  }, { passive: false });

  svg.addEventListener('dblclick', (ev) => {
    if (ev.target.closest('.topo-node') || ev.target.closest('.topo-edge')) return;
    fitTopoView();
  });

  svg.addEventListener('mousedown', (ev) => {
    if (ev.target.closest('.topo-node') || ev.target.closest('.topo-edge')) return;
    TOPO_STATE.dragging = true;
    TOPO_STATE.dragStartX = ev.clientX;
    TOPO_STATE.dragStartY = ev.clientY;
    TOPO_STATE.origPanX = TOPO_STATE.panX;
    TOPO_STATE.origPanY = TOPO_STATE.panY;
    svg.style.cursor = 'grabbing';
  });
  window.addEventListener('mousemove', (ev) => {
    if (!TOPO_STATE.dragging) return;
    const rect = svg.getBoundingClientRect();
    const scaleX = TOPO_STATE.vbW / Math.max(1, rect.width);
    const scaleY = TOPO_STATE.vbH / Math.max(1, rect.height);
    TOPO_STATE.panX = TOPO_STATE.origPanX + (ev.clientX - TOPO_STATE.dragStartX) * scaleX;
    TOPO_STATE.panY = TOPO_STATE.origPanY + (ev.clientY - TOPO_STATE.dragStartY) * scaleY;
    applyTopoTransform();
  });
  window.addEventListener('mouseup', () => {
    if (!TOPO_STATE.dragging) return;
    TOPO_STATE.dragging = false;
    const s = document.getElementById('topoSvg');
    if (s) s.style.cursor = 'grab';
  });
}

function zoomTopo(factor) {
  const cx = TOPO_STATE.vbW / 2;
  const cy = TOPO_STATE.vbH / 2;
  const oldZoom = TOPO_STATE.zoom;
  const newZoom = Math.max(0.4, Math.min(3.5, oldZoom * factor));
  TOPO_STATE.panX = cx - ((cx - TOPO_STATE.panX) / oldZoom) * newZoom;
  TOPO_STATE.panY = cy - ((cy - TOPO_STATE.panY) / oldZoom) * newZoom;
  TOPO_STATE.zoom = newZoom;
  applyTopoTransform();
}

function applyTopoTransform() {
  const vp = document.getElementById('topoViewport');
  if (vp) {
    vp.setAttribute('transform', `translate(${TOPO_STATE.panX.toFixed(1)}, ${TOPO_STATE.panY.toFixed(1)}) scale(${TOPO_STATE.zoom.toFixed(3)})`);
  }
  const zl = document.getElementById('zoomPct');
  if (zl) zl.textContent = `${Math.round(TOPO_STATE.zoom * 100)}%`;
}

function fitTopoView() {
  TOPO_STATE.zoom = 1;
  TOPO_STATE.panX = 0;
  TOPO_STATE.panY = 0;
  applyTopoTransform();
}

function setTopoLayout(layout) {
  TOPO_STATE.layout = layout;
  localStorage.setItem('gateview.topo.layout', layout);
  fitTopoView();
  if (window.BUNDLE) renderTopology(window.BUNDLE.graph);
}

function setTopoFilter(mode, btn) {
  TOPO_STATE.action = mode;
  document.querySelectorAll('#actionFilterGroup .pill').forEach(p => p.classList.remove('active'));
  btn.classList.add('active');
  if (window.BUNDLE) renderTopology(window.BUNDLE.graph);
}

function setTopoDir(dir, btn) {
  TOPO_STATE.dir = dir;
  document.querySelectorAll('#dirFilterGroup .pill').forEach(p => p.classList.remove('active'));
  btn.classList.add('active');
  if (window.BUNDLE) renderTopology(window.BUNDLE.graph);
}

function clearTopoFocus() {
  TOPO_STATE.locked = null;
  TOPO_STATE.hover = null;
  TOPO_STATE.selectedEdgeId = null;
  closePopover();
  if (window.BUNDLE) renderTopology(window.BUNDLE.graph);
}

function toggleTopoNode(id) {
  TOPO_STATE.selectedEdgeId = null;
  TOPO_STATE.locked = (TOPO_STATE.locked === id) ? null : id;
  if (window.BUNDLE) renderTopology(window.BUNDLE.graph);
}

function hoverTopoNode(id) {
  if (TOPO_STATE.locked || TOPO_STATE.selectedEdgeId) return;
  TOPO_STATE.hover = id;
  if (window.BUNDLE) renderTopology(window.BUNDLE.graph);
}

function selectTopoEdge(edgeId, ev) {
  if (ev) ev.stopPropagation();
  TOPO_STATE.locked = null;
  TOPO_STATE.hover = null;
  TOPO_STATE.selectedEdgeId = (TOPO_STATE.selectedEdgeId === edgeId) ? null : edgeId;
  if (window.BUNDLE) renderTopology(window.BUNDLE.graph);
}

function openNodeRulesPopout(nodeId, ev) {
  if (ev) ev.stopPropagation();
  if (!window.BUNDLE) return;
  const s = window.BUNDLE.snapshot;
  const node = window.BUNDLE.graph.nodes.find(n => n.id === nodeId);
  const rules = s.rules.filter(r => !r.automatic && (r.interface.toLowerCase().split(',').map(x => x.trim()).includes(nodeId.toLowerCase()) || r.interface === 'floating'));
  const rows = rules.slice(0, 8).map(r => `
    <div class="pop-row" onclick="jumpToRule('${escJs(r.id)}')" style="cursor:pointer;">
      <span class="badge b-${escHtml(r.action)}">${escHtml(r.action)}</span>
      <span style="font-family:var(--mono); font-size:11px;">#${r.order} ${escHtml(r.src)} → ${escHtml(r.dst)}${r.dst_port ? ':' + escHtml(r.dst_port) : ''}</span>
      <div style="font-size:11px; color:var(--muted); margin-top:2px;">${escHtml(r.description || 'No description')}</div>
    </div>`).join('') || '<div style="font-size:12px; color:var(--muted);">No user rules on this interface.</div>';

  const html = `
    <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
      <strong>${escHtml(node ? node.label : nodeId)} (${rules.length} rules)</strong>
      <button class="btn" style="padding:2px 7px; font-size:11px;" onclick="closePopover()">✕</button>
    </div>
    <div style="max-height:240px; overflow-y:auto; margin-bottom:10px;">${rows}</div>
    <div style="display:flex; gap:6px;">
      <button class="btn btn-primary" style="flex:1; justify-content:center;" onclick="closePopover(); filterByNode('${escJs(nodeId)}')">Open in Rules</button>
      <button class="btn" style="flex:1; justify-content:center;" onclick="closePopover(); prefillSimFromZones('${escJs(nodeId)}', 'any', null)">Test Packet</button>
    </div>`;
  showPopoverAt(html, ev ? ev.clientX : 420, ev ? ev.clientY : 260);
}

function exportTopoSvg() {
  const svg = document.getElementById('topoSvg');
  if (!svg) return;
  const clone = svg.cloneNode(true);
  clone.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
  const style = document.createElementNS('http://www.w3.org/2000/svg', 'style');
  style.textContent = `svg { background: #090d14; font-family: Inter, -apple-system, sans-serif; }`;
  clone.insertBefore(style, clone.firstChild);
  const blob = new Blob([new XMLSerializer().serializeToString(clone)], { type: 'image/svg+xml;charset=utf-8' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  const host = (window.BUNDLE?.snapshot?.hostname || 'gateview').replace(/[^a-zA-Z0-9_-]/g, '_');
  a.download = `gateview-${host}-${TOPO_STATE.layout}.svg`;
  a.click();
  URL.revokeObjectURL(a.href);
}

function nodeColor(node) {
  if (node.kind === 'wan') return '#fbbf24';
  if (node.kind === 'external' || node.kind === 'vpn' || node.kind === 'untrusted') return '#a78bfa';
  return '#38bdf8';
}

function trustTier(node) {
  const lbl = `${node.id} ${node.label}`.toLowerCase();
  if (lbl.includes('mgmt')) return 0;
  if (lbl.includes('server') || lbl.includes('media')) return 1;
  if (node.kind === 'lan' || node.kind === 'vlan' || node.kind === 'vpn') return 2;
  return 3;
}

function resolveLabelCollisions(pills, obstacles, W, H) {
  const pad = 7;
  for (let iter = 0; iter < 28; iter++) {
    let moved = false;
    for (let i = 0; i < pills.length; i++) {
      const a = pills[i];
      for (let j = i + 1; j < pills.length; j++) {
        const b = pills[j];
        const dx = a.x - b.x, dy = a.y - b.y;
        const minX = (a.w + b.w) / 2 + pad;
        const minY = (a.h + b.h) / 2 + pad;
        if (Math.abs(dx) < minX && Math.abs(dy) < minY) {
          const pushY = (minY - Math.abs(dy)) / 2 + 1.5;
          const sign = dy >= 0 ? 1 : -1;
          a.y += sign * pushY;
          b.y -= sign * pushY;
          moved = true;
        }
      }
      for (const ob of obstacles) {
        const dx = a.x - ob.x, dy = a.y - ob.y;
        const minX = (a.w + ob.w) / 2 + 10;
        const minY = (a.h + ob.h) / 2 + 10;
        if (Math.abs(dx) < minX && Math.abs(dy) < minY) {
          const ox = minX - Math.abs(dx), oy = minY - Math.abs(dy);
          if (oy < ox) a.y += (dy >= 0 ? 1 : -1) * (oy + 2);
          else a.x += (dx >= 0 ? 1 : -1) * (ox + 2);
          moved = true;
        }
      }
      a.x = Math.max(a.w / 2 + 12, Math.min(W - a.w / 2 - 12, a.x));
      a.y = Math.max(a.h / 2 + 12, Math.min(H - a.h / 2 - 12, a.y));
    }
    if (!moved) break;
  }
}

function computeDynamicCanvas(layout, g) {
  const n = g.nodes.length || 1;
  const leftKinds = new Set(['external', 'wan', 'vpn', 'untrusted']);
  if (layout === 'layered') {
    const leftN = g.nodes.filter(x => leftKinds.has(x.kind)).length;
    const rightN = n - leftN;
    const maxCol = Math.max(leftN, rightN, 1);
    return { W: 1160, H: Math.max(680, 150 + maxCol * 78) };
  }
  if (layout === 'bus') {
    const half = Math.ceil(n / 2);
    return { W: Math.max(1160, 190 + half * 192), H: 680 };
  }
  if (layout === 'ring' || layout === 'star') {
    const scale = Math.max(1, n / 10);
    return { W: Math.round(1160 * scale), H: Math.round(680 * scale) };
  }
  if (layout === 'tree') {
    const maxTier = Math.max(1, n - 2);
    return { W: Math.max(1160, 220 + maxTier * 175), H: 720 };
  }
  if (layout === 'trust') {
    const scale = Math.max(1, n / 11);
    return { W: Math.round(1200 * scale), H: Math.round(700 * scale) };
  }
  if (layout === 'sankey') {
    return { W: 1160, H: Math.max(680, 120 + n * 48) };
  }
  if (layout === 'mesh' || layout === 'force' || layout === 'hybrid') {
    const scale = Math.max(1, Math.sqrt(n / 9));
    return { W: Math.round(1160 * scale), H: Math.round(680 * scale) };
  }
  return { W: 1160, H: 680 };
}

function renderTopology(g) {
  initTopoControls();
  const svg = document.getElementById('topoSvg');
  const layout = TOPO_STATE.layout;
  const dims = computeDynamicCanvas(layout, g);
  TOPO_STATE.vbW = dims.W;
  TOPO_STATE.vbH = dims.H;
  const W = dims.W, H = dims.H;
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`);

  const focusId = TOPO_STATE.locked || TOPO_STATE.hover;
  const selEdgeId = TOPO_STATE.selectedEdgeId;

  const visibleEdges = g.edges.filter(e => {
    if (TOPO_STATE.action === 'pass' && e.action !== 'pass') return false;
    if (TOPO_STATE.action === 'block' && e.action === 'pass') return false;
    return true;
  });

  const isEdgeFocused = (e) => {
    if (selEdgeId) return e.id === selEdgeId;
    if (!focusId) return false;
    if (TOPO_STATE.dir === 'out') return e.source === focusId;
    if (TOPO_STATE.dir === 'in') return e.target === focusId;
    return e.source === focusId || e.target === focusId;
  };

  const hasFocus = !!(focusId || selEdgeId);
  const connectedNodes = new Set();
  if (focusId) connectedNodes.add(focusId);
  if (hasFocus) {
    visibleEdges.forEach(e => {
      if (isEdgeFocused(e)) { connectedNodes.add(e.source); connectedNodes.add(e.target); }
    });
  }

  const pairGroups = {};
  visibleEdges.forEach(e => {
    const k = [e.source, e.target].sort().join('::');
    (pairGroups[k] ||= []).push(e);
  });

  let inner = '';
  if (layout === 'sankey') {
    inner = renderSankeyLayout(g, visibleEdges, hasFocus, focusId, isEdgeFocused, W, H);
  } else if (layout === 'chord') {
    inner = renderChordLayout(g, visibleEdges, hasFocus, focusId, isEdgeFocused, connectedNodes, W, H);
  } else {
    inner = renderNodeEdgeLayout(layout, g, visibleEdges, pairGroups, hasFocus, focusId, isEdgeFocused, connectedNodes, W, H);
  }

  svg.innerHTML = `<defs>
    <marker id="arr-pass" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M 0 1 L 10 5 L 0 9 z" fill="#34d399"/></marker>
    <marker id="arr-block" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M 0 1 L 10 5 L 0 9 z" fill="#fb7185"/></marker>
    <marker id="arr-inward" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M 0 1 L 10 5 L 0 9 z" fill="#fbbf24"/></marker>
    <filter id="glow"><feGaussianBlur stdDeviation="2.5" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>
  </defs>
  <g id="topoViewport">${inner}</g>`;

  applyTopoTransform();
  renderTopoInspector(g, visibleEdges, focusId, selEdgeId);
}

function computeLayout(layout, g, edges, W, H) {
  const pos = {};
  const obstacles = [];
  let bgSvg = '';
  let fgBadgeSvg = '';
  const nodeW = 162, nodeH = 58;
  const host = escHtml(window.BUNDLE?.snapshot?.hostname || 'firewall');
  const leftKinds = new Set(['external', 'wan', 'vpn', 'untrusted']);

  if (layout === 'layered') {
    const left = g.nodes.filter(n => leftKinds.has(n.kind));
    const right = g.nodes.filter(n => !leftKinds.has(n.kind));
    if (!right.length && left.length > 1) right.push(...left.splice(Math.ceil(left.length / 2)));
    const placeCol = (list, x, side) => {
      const top = 104, bot = H - 62;
      const step = list.length > 1 ? (bot - top) / (list.length - 1) : 0;
      list.forEach((n, i) => { pos[n.id] = { x, y: list.length === 1 ? H / 2 : top + i * step, side, node: n }; });
    };
    placeCol(left, 200, 'left');
    placeCol(right, W - 200, 'right');

    bgSvg += `<text x="200" y="30" text-anchor="middle" fill="#64748b" font-size="11" font-weight="700" letter-spacing="1.2">EDGE / INGRESS / UNTRUSTED</text>`;
    bgSvg += `<text x="${W - 200}" y="30" text-anchor="middle" fill="#64748b" font-size="11" font-weight="700" letter-spacing="1.2">TRUSTED / CORE ZONES</text>`;
    bgSvg += `<line x1="${W/2}" y1="74" x2="${W/2}" y2="${H - 28}" stroke="rgba(56,189,248,0.22)" stroke-width="1.5" stroke-dasharray="5 5"/>`;
    fgBadgeSvg += `<rect x="${W/2 - 80}" y="16" width="160" height="46" rx="10" fill="#0d1422" stroke="rgba(56,189,248,0.5)" stroke-width="1.4"/>
              <text x="${W/2}" y="36" text-anchor="middle" fill="#38bdf8" font-size="11.5" font-weight="700" letter-spacing="0.9">PF CORE</text>
              <text x="${W/2}" y="52" text-anchor="middle" fill="#8b9bb4" font-size="10" font-family="monospace">${host}</text>`;
    obstacles.push({ x: W / 2, y: 39, w: 170, h: 56 });
  } else if (layout === 'bus') {
    const busY = H / 2;
    bgSvg += `<line x1="60" y1="${busY}" x2="${W - 60}" y2="${busY}" stroke="#38bdf8" stroke-width="4" stroke-opacity="0.55" stroke-linecap="round"/>`;
    // Place PF BACKBONE title cleanly at top center ABOVE the bus so zero flow lines cross it
    fgBadgeSvg += `<rect x="${W/2 - 108}" y="18" width="216" height="32" rx="9" fill="#0d1422" stroke="rgba(56,189,248,0.55)" stroke-width="1.3"/>
              <text x="${W/2}" y="38" text-anchor="middle" fill="#38bdf8" font-size="11" font-weight="700" font-family="monospace">PF BACKBONE • ${host}</text>`;
    obstacles.push({ x: W / 2, y: 34, w: 224, h: 40 });
    const n = g.nodes.length || 1;
    const span = W - 220;
    g.nodes.forEach((node, i) => {
      const x = 110 + (n > 1 ? (i * span) / (n - 1) : span / 2);
      const top = i % 2 === 0;
      const y = top ? 132 : H - 118;
      pos[node.id] = { x, y, side: top ? 'top' : 'bottom', node };
      bgSvg += `<line x1="${x}" y1="${top ? y + nodeH / 2 : y - nodeH / 2}" x2="${x}" y2="${busY}" stroke="rgba(148,163,184,0.35)" stroke-width="1.5"/>`;
      bgSvg += `<circle cx="${x}" cy="${busY}" r="4.5" fill="${nodeColor(node)}"/>`;
    });
  } else if (layout === 'ring') {
    const cx = W / 2, cy = H / 2 + 8, rx = W * 0.37, ry = H * 0.37;
    bgSvg += `<ellipse cx="${cx}" cy="${cy}" rx="${rx}" ry="${ry}" fill="none" stroke="rgba(56,189,248,0.18)" stroke-width="2" stroke-dasharray="6 6"/>`;
    const n = g.nodes.length || 1;
    g.nodes.forEach((node, i) => {
      const a = (2 * Math.PI * i) / n - Math.PI / 2;
      pos[node.id] = { x: cx + rx * Math.cos(a), y: cy + ry * Math.sin(a), side: 'ring', node };
    });
  } else if (layout === 'star') {
    const cx = W / 2, cy = H / 2, rx = W * 0.37, ry = H * 0.37;
    fgBadgeSvg += `<circle cx="${cx}" cy="${cy}" r="56" fill="#0d1422" stroke="#38bdf8" stroke-width="2" filter="url(#glow)"/>
              <text x="${cx}" y="${cy - 4}" text-anchor="middle" fill="#e6edf7" font-size="12.5" font-weight="700">PF HUB</text>
              <text x="${cx}" y="${cy + 14}" text-anchor="middle" fill="#8b9bb4" font-size="10" font-family="monospace">${host}</text>`;
    obstacles.push({ x: cx, y: cy, w: 126, h: 126 });
    const n = g.nodes.length || 1;
    g.nodes.forEach((node, i) => {
      const a = (2 * Math.PI * i) / n - Math.PI / 2;
      const x = cx + rx * Math.cos(a), y = cy + ry * Math.sin(a);
      pos[node.id] = { x, y, side: 'star', node, hub: { x: cx, y: cy } };
      bgSvg += `<line x1="${cx}" y1="${cy}" x2="${x}" y2="${y}" stroke="rgba(148,163,184,0.16)" stroke-width="1.2"/>`;
    });
  } else if (layout === 'mesh') {
    const cols = Math.ceil(Math.sqrt(g.nodes.length));
    const rows = Math.ceil(g.nodes.length / cols);
    const padX = 165, padY = 105;
    const stepX = cols > 1 ? (W - padX * 2) / (cols - 1) : 0;
    const stepY = rows > 1 ? (H - padY * 2) / (rows - 1) : 0;
    g.nodes.forEach((node, i) => {
      const c = i % cols, r = Math.floor(i / cols);
      const jitterX = (r % 2 === 1 && cols > 2) ? 28 : 0;
      pos[node.id] = { x: padX + c * stepX + jitterX, y: padY + r * stepY, side: 'mesh', node };
    });
  } else if (layout === 'tree') {
    const tier0 = g.nodes.filter(n => n.kind === 'external' || n.kind === 'wan');
    const tier2 = g.nodes.filter(n => !leftKinds.has(n.kind));
    const tier3 = g.nodes.filter(n => n.kind === 'untrusted' || n.kind === 'vpn');
    const placeRow = (list, y) => {
      const pad = 155;
      const step = list.length > 1 ? (W - pad * 2) / (list.length - 1) : 0;
      list.forEach((n, i) => { pos[n.id] = { x: list.length === 1 ? W / 2 : pad + i * step, y, side: 'tree', node: n }; });
    };
    placeRow(tier0, 82);
    const hubY = 238;
    fgBadgeSvg += `<rect x="${W/2 - 84}" y="${hubY - 24}" width="168" height="48" rx="10" fill="#0d1422" stroke="#38bdf8" stroke-width="1.6"/>
              <text x="${W/2}" y="${hubY - 3}" text-anchor="middle" fill="#38bdf8" font-size="12" font-weight="700">PF CORE</text>
              <text x="${W/2}" y="${hubY + 13}" text-anchor="middle" fill="#8b9bb4" font-size="10" font-family="monospace">${host}</text>`;
    obstacles.push({ x: W / 2, y: hubY, w: 176, h: 56 });
    placeRow(tier2, 418);
    placeRow(tier3, 595);
    tier0.forEach(n => { const p = pos[n.id]; bgSvg += `<line x1="${p.x}" y1="${p.y + nodeH/2}" x2="${W/2}" y2="${hubY - 24}" stroke="rgba(148,163,184,0.22)" stroke-width="1.3"/>`; });
    [...tier2, ...tier3].forEach(n => { const p = pos[n.id]; bgSvg += `<line x1="${W/2}" y1="${hubY + 24}" x2="${p.x}" y2="${p.y - nodeH/2}" stroke="rgba(148,163,184,0.16)" stroke-width="1.1"/>`; });
  } else if (layout === 'hybrid') {
    const hubX = 415, hubY = H / 2;
    fgBadgeSvg += `<circle cx="${hubX}" cy="${hubY}" r="50" fill="#0d1422" stroke="#38bdf8" stroke-width="1.8"/>
              <text x="${hubX}" y="${hubY - 4}" text-anchor="middle" fill="#38bdf8" font-size="11.5" font-weight="700">PF CORE</text>
              <text x="${hubX}" y="${hubY + 12}" text-anchor="middle" fill="#8b9bb4" font-size="9.5" font-family="monospace">${host}</text>`;
    obstacles.push({ x: hubX, y: hubY, w: 112, h: 112 });

    const edgeNodes = g.nodes.filter(n => n.kind === 'external' || n.kind === 'wan' || n.kind === 'vpn');
    const coreNodes = g.nodes.filter(n => !leftKinds.has(n.kind));
    const isoNodes = g.nodes.filter(n => n.kind === 'untrusted');

    edgeNodes.forEach((n, i) => {
      const y = edgeNodes.length === 1 ? hubY : 130 + (i * (H - 260)) / (edgeNodes.length - 1);
      pos[n.id] = { x: 135, y, side: 'left', node: n };
      bgSvg += `<line x1="216" y1="${y}" x2="${hubX - 50}" y2="${hubY}" stroke="rgba(251,191,36,0.25)" stroke-width="1.4"/>`;
    });
    const busY = 175;
    bgSvg += `<line x1="${hubX + 50}" y1="${busY}" x2="${W - 48}" y2="${busY}" stroke="rgba(56,189,248,0.45)" stroke-width="3"/>
              <line x1="${hubX + 35}" y1="${hubY - 36}" x2="${hubX + 50}" y2="${busY}" stroke="rgba(56,189,248,0.45)" stroke-width="2"/>
              <text x="${W - 150}" y="30" text-anchor="middle" fill="#64748b" font-size="10.5" font-weight="700">CORE BUS</text>`;
    coreNodes.forEach((n, i) => {
      const x = 585 + (coreNodes.length > 1 ? (i * 455) / (coreNodes.length - 1) : 220);
      const y = i % 2 === 0 ? 88 : 262;
      pos[n.id] = { x, y, side: 'right', node: n };
      bgSvg += `<line x1="${x}" y1="${y}" x2="${x}" y2="${busY}" stroke="rgba(56,189,248,0.3)" stroke-width="1.4"/>`;
    });
    const rcx = 820, rcy = 525, rrx = 210, rry = 92;
    bgSvg += `<ellipse cx="${rcx}" cy="${rcy}" rx="${rrx}" ry="${rry}" fill="none" stroke="rgba(167,139,250,0.28)" stroke-width="1.6" stroke-dasharray="4 4"/>
              <text x="${rcx}" y="${rcy + 4}" text-anchor="middle" fill="#64748b" font-size="10.5" font-weight="700">ISOLATED RING</text>`;
    isoNodes.forEach((n, i) => {
      const a = (2 * Math.PI * i) / Math.max(1, isoNodes.length);
      pos[n.id] = { x: rcx + rrx * Math.cos(a), y: rcy + rry * Math.sin(a), side: 'ring', node: n };
    });
  } else if (layout === 'trust') {
    const cx = W / 2, cy = H / 2 + 12;
    const rings = [
      { rx: 115, ry: 75, color: 'rgba(56,189,248,0.32)' },
      { rx: 255, ry: 155, color: 'rgba(52,211,153,0.25)' },
      { rx: 390, ry: 230, color: 'rgba(167,139,250,0.24)' },
      { rx: 505, ry: 295, color: 'rgba(251,191,36,0.24)' },
    ];
    rings.forEach(rg => {
      bgSvg += `<ellipse cx="${cx}" cy="${cy}" rx="${rg.rx}" ry="${rg.ry}" fill="none" stroke="${rg.color}" stroke-width="1.4" stroke-dasharray="4 4"/>`;
    });
    bgSvg += `<text x="20" y="28" fill="#64748b" font-size="11" font-weight="700">ZERO-TRUST BULLSEYE — AMBER = INWARD PIERCE</text>`;
    const buckets = [[], [], [], []];
    g.nodes.forEach(n => buckets[trustTier(n)].push(n));
    buckets.forEach((list, tier) => {
      if (!list.length) return;
      if (tier === 0 && list.length === 1) {
        pos[list[0].id] = { x: cx, y: cy, side: 'trust', tier, node: list[0] };
      } else {
        const rg = rings[tier];
        const phase = tier === 1 ? -Math.PI / 2 : tier === 2 ? -Math.PI / 4 : -Math.PI / 2 + 0.35;
        list.forEach((n, i) => {
          const a = (2 * Math.PI * i) / list.length + phase;
          pos[n.id] = { x: cx + rg.rx * Math.cos(a), y: cy + rg.ry * Math.sin(a), side: 'trust', tier, node: n };
        });
      }
    });
  } else if (layout === 'force') {
    const n = g.nodes.length || 1;
    const pts = {};
    g.nodes.forEach((node, i) => {
      const a = (2 * Math.PI * i) / n;
      pts[node.id] = { x: W / 2 + 290 * Math.cos(a), y: H / 2 + 195 * Math.sin(a), vx: 0, vy: 0 };
    });
    for (let it = 0; it < 130; it++) {
      const ids = g.nodes.map(x => x.id);
      for (let i = 0; i < ids.length; i++) {
        for (let j = i + 1; j < ids.length; j++) {
          const a = pts[ids[i]], b = pts[ids[j]];
          let dx = a.x - b.x, dy = a.y - b.y;
          const dist = Math.max(55, Math.hypot(dx, dy));
          const rep = 32000 / (dist * dist);
          a.vx += (dx / dist) * rep; a.vy += (dy / dist) * rep;
          b.vx -= (dx / dist) * rep; b.vy -= (dy / dist) * rep;
        }
      }
      edges.forEach(e => {
        const a = pts[e.source], b = pts[e.target];
        if (!a || !b) return;
        const dx = b.x - a.x, dy = b.y - a.y;
        const dist = Math.max(1, Math.hypot(dx, dy));
        const att = (dist - 260) * 0.012;
        a.vx += (dx / dist) * att; a.vy += (dy / dist) * att;
        b.vx -= (dx / dist) * att; b.vy -= (dy / dist) * att;
      });
      ids.forEach(id => {
        const p = pts[id];
        p.vx = (p.vx + (W / 2 - p.x) * 0.005) * 0.72;
        p.vy = (p.vy + (H / 2 - p.y) * 0.005) * 0.72;
        p.x = Math.max(115, Math.min(W - 115, p.x + p.vx));
        p.y = Math.max(65, Math.min(H - 65, p.y + p.vy));
      });
    }
    g.nodes.forEach(node => { pos[node.id] = { x: pts[node.id].x, y: pts[node.id].y, side: 'force', node }; });
  }

  Object.values(pos).forEach(p => obstacles.push({ x: p.x, y: p.y, w: nodeW + 8, h: nodeH + 8 }));
  return { pos, bgSvg, fgBadgeSvg, obstacles, nodeW, nodeH };
}

function renderNodeEdgeLayout(layout, g, visibleEdges, pairGroups, hasFocus, focusId, isEdgeFocused, connectedNodes, W, H) {
  const { pos, bgSvg, fgBadgeSvg, obstacles, nodeW, nodeH } = computeLayout(layout, g, visibleEdges, W, H);
  let html = bgSvg;

  const orderedEdges = [...visibleEdges].sort((a, b) => (isEdgeFocused(a) ? 1 : 0) - (isEdgeFocused(b) ? 1 : 0));
  const pills = [];

  orderedEdges.forEach((e) => {
    const p1 = pos[e.source], p2 = pos[e.target];
    if (!p1 || !p2) return;
    const isPass = e.action === 'pass';
    const focused = isEdgeFocused(e);
    const isInward = layout === 'trust' && isPass && p1.tier > p2.tier;
    const color = isInward ? '#fbbf24' : (isPass ? '#34d399' : '#fb7185');
    const opacity = hasFocus ? (focused ? 0.96 : 0.06) : (isInward ? 0.58 : 0.25);
    const strokeW = focused ? Math.min(4.2, 2.4 + Math.log10((e.packets || 0) + 1)) : (isInward ? 2 : 1.4);

    const k = [e.source, e.target].sort().join('::');
    const siblings = pairGroups[k] || [e];
    const sibIdx = siblings.indexOf(e);
    const spread = siblings.length > 1 ? (sibIdx - (siblings.length - 1) / 2) * 28 : 0;

    let d, lx, ly;
    if (layout === 'layered' && p1.side !== p2.side) {
      const x1 = p1.side === 'left' ? p1.x + nodeW / 2 : p1.x - nodeW / 2;
      const x2 = p2.side === 'left' ? p2.x + nodeW / 2 : p2.x - nodeW / 2;
      const cx1 = x1 + (x2 - x1) * 0.42;
      const cx2 = x1 + (x2 - x1) * 0.58;
      d = `M ${x1} ${p1.y + spread * 0.25} C ${cx1} ${p1.y + spread}, ${cx2} ${p2.y + spread}, ${x2} ${p2.y + spread * 0.25}`;
      lx = (x1 + x2) / 2 + (p1.side === 'left' ? -60 : 60);
      ly = (p1.y + p2.y) / 2 + spread * 0.7;
    } else if (layout === 'layered' && p1.side === p2.side) {
      const isLeft = p1.side === 'left';
      const xEdge = isLeft ? p1.x - nodeW / 2 : p1.x + nodeW / 2;
      const dist = Math.abs(p2.y - p1.y);
      const bow = (isLeft ? -1 : 1) * (Math.min(96, 36 + dist * 0.14) + spread * 0.6);
      d = `M ${xEdge} ${p1.y} C ${xEdge + bow} ${p1.y}, ${xEdge + bow} ${p2.y}, ${xEdge} ${p2.y}`;
      lx = xEdge + bow * 0.78;
      ly = (p1.y + p2.y) / 2;
    } else if (layout === 'bus') {
      const busY = H / 2 + (isPass ? -10 : 10) + spread * 0.4;
      const y1 = p1.side === 'top' ? p1.y + nodeH / 2 : p1.y - nodeH / 2;
      const y2 = p2.side === 'top' ? p2.y + nodeH / 2 : p2.y - nodeH / 2;
      d = `M ${p1.x} ${y1} L ${p1.x} ${busY} L ${p2.x} ${busY} L ${p2.x} ${y2}`;
      lx = (p1.x + p2.x) / 2;
      ly = busY + (isPass ? -18 : 18);
    } else if (layout === 'star') {
      const hx = W / 2, hy = H / 2;
      const dx = p2.x - p1.x, dy = p2.y - p1.y;
      const len = Math.max(1, Math.hypot(dx, dy));
      const nx = -dy / len, ny = dx / len;
      const cx = hx + nx * (spread * 1.1);
      const cy = hy + ny * (spread * 1.1);
      d = `M ${p1.x} ${p1.y} Q ${cx} ${cy} ${p2.x} ${p2.y}`;
      lx = (p1.x + 2 * cx + p2.x) / 4;
      ly = (p1.y + 2 * cy + p2.y) / 4;
    } else {
      const dx = p2.x - p1.x, dy = p2.y - p1.y;
      const len = Math.max(1, Math.hypot(dx, dy));
      const nx = -dy / len, ny = dx / len;
      const curve = (layout === 'ring' ? -26 : 20) + spread * 1.3;
      const mx = (p1.x + p2.x) / 2 + nx * curve;
      const my = (p1.y + p2.y) / 2 + ny * curve;
      d = `M ${p1.x} ${p1.y} Q ${mx} ${my} ${p2.x} ${p2.y}`;
      lx = (p1.x + 2 * mx + p2.x) / 4;
      ly = (p1.y + 2 * my + p2.y) / 4;
    }

    const animCls = (focused && isPass) ? 'edge-flow' : '';
    const dashAttr = (!isPass) ? 'stroke-dasharray="5 4"' : '';
    const mId = isInward ? 'arr-inward' : (isPass ? 'arr-pass' : 'arr-block');
    const marker = focused ? `marker-end="url(#${mId})"` : '';
    const filt = focused ? 'filter="url(#glow)"' : '';

    // Wider invisible hit target for easy edge clicking
    html += `<g class="topo-edge" style="cursor:pointer" onclick="selectTopoEdge('${escJs(e.id)}', event)">
      <path d="${d}" fill="none" stroke="transparent" stroke-width="14"/>
      <path d="${d}" fill="none" stroke="${color}" stroke-opacity="${opacity}" stroke-width="${strokeW}" class="${animCls}" ${dashAttr} ${marker} ${filt}>
        <title>Click to inspect: ${escHtml(e.source)} -&gt; ${escHtml(e.target)} (${escHtml(e.action.toUpperCase())}) | ${e.rule_count} rules | ports: ${escHtml(e.ports.join(', ') || 'any')}</title>
      </path>
    </g>`;

    if (focused) {
      const portTxt = e.ports.slice(0, 2).join(', ') || 'any';
      const pw = Math.max(44, portTxt.length * 6.8 + 14);
      pills.push({ x: lx, y: ly, w: pw, h: 20, text: portTxt, color });
    }
  });

  // Render foreground badges (PF CORE / PF HUB) above edges so lines never slice their text
  html += fgBadgeSvg;

  // Render Zone Nodes with clickable "N rules" sub-pill
  g.nodes.forEach(node => {
    const p = pos[node.id];
    if (!p) return;
    const isFocus = focusId === node.id;
    const isDim = hasFocus && !connectedNodes.has(node.id);
    const stroke = nodeColor(node);
    const op = isDim ? 0.26 : 1;
    const sw = isFocus ? 2.6 : 1.5;
    const bg = isFocus ? 'rgba(24,38,58,0.98)' : 'rgba(13,19,31,0.95)';
    const rulesLabel = `${node.rule_count} rules${node.packets ? ' • ' + node.packets + 'p' : ''}`;

    html += `<g class="topo-node" transform="translate(${p.x.toFixed(1)},${p.y.toFixed(1)})" opacity="${op}" style="cursor:pointer"
        onclick="toggleTopoNode('${escJs(node.id)}')"
        onmouseenter="hoverTopoNode('${escJs(node.id)}')"
        onmouseleave="hoverTopoNode(null)">
      <rect x="${-nodeW/2}" y="${-nodeH/2}" width="${nodeW}" height="${nodeH}" rx="12" fill="${bg}" stroke="${stroke}" stroke-width="${sw}" ${isFocus ? 'filter="url(#glow)"' : ''}/>
      <text y="-8" text-anchor="middle" fill="#e6edf7" font-size="12" font-weight="700">${escHtml(node.label)}</text>
      <text y="6" text-anchor="middle" fill="#8b9bb4" font-size="9.8" font-family="monospace">${escHtml(node.cidr || node.device)}</text>
      <g onclick="openNodeRulesPopout('${escJs(node.id)}', event)" style="cursor:pointer">
        <rect x="-48" y="11" width="96" height="15" rx="4" fill="rgba(56,189,248,0.1)" stroke="rgba(56,189,248,0.28)" stroke-width="0.7"/>
        <text y="21.5" text-anchor="middle" fill="${stroke}" font-size="9.2" font-weight="600" font-family="monospace">${escHtml(rulesLabel)} ↗</text>
      </g>
    </g>`;
  });

  resolveLabelCollisions(pills, obstacles, W, H);
  pills.forEach(lp => {
    html += `<g transform="translate(${lp.x.toFixed(1)},${lp.y.toFixed(1)})" pointer-events="none">
      <rect x="${-lp.w/2}" y="-10" width="${lp.w}" height="20" rx="6" fill="#090e18" stroke="${lp.color}" stroke-width="1.1"/>
      <text y="3.5" text-anchor="middle" fill="#e6edf7" font-size="9.8" font-family="monospace">${escHtml(lp.text)}</text>
    </g>`;
  });

  return html;
}

function renderSankeyLayout(g, edges, hasFocus, focusId, isEdgeFocused, W, H) {
  const leftX = 200, rightX = W - 200, barW = 18;
  const srcIds = [...new Set(edges.map(e => e.source))];
  const dstIds = [...new Set(edges.map(e => e.target))];
  const labelOf = id => g.nodes.find(n => n.id === id)?.label || id;
  const nodeOf = id => g.nodes.find(n => n.id === id) || { id, label: id, kind: 'lan' };

  const layoutCol = (ids, isSrc) => {
    const totals = {};
    ids.forEach(id => {
      totals[id] = edges
        .filter(e => (isSrc ? e.source : e.target) === id)
        .reduce((acc, e) => acc + Math.max(1, e.rule_count), 0);
    });
    const sum = Object.values(totals).reduce((a, b) => a + b, 0) || 1;
    const gap = 16, padTop = 58, avail = H - padTop - 34 - gap * Math.max(0, ids.length - 1);
    const map = {};
    let y = padTop;
    ids.forEach(id => {
      const h = Math.max(24, (totals[id] / sum) * avail);
      map[id] = { y, h, cursor: y, total: totals[id] };
      y += h + gap;
    });
    return map;
  };

  const srcMap = layoutCol(srcIds, true);
  const dstMap = layoutCol(dstIds, false);
  let html = `<text x="${leftX}" y="28" text-anchor="middle" fill="#64748b" font-size="11" font-weight="700" letter-spacing="1">SOURCE ZONES</text>
              <text x="${rightX}" y="28" text-anchor="middle" fill="#64748b" font-size="11" font-weight="700" letter-spacing="1">DESTINATION ZONES</text>`;

  const pills = [];
  edges.forEach(e => {
    const sm = srcMap[e.source], dm = dstMap[e.target];
    if (!sm || !dm) return;
    const w = Math.max(1, e.rule_count);
    const sh = (w / sm.total) * sm.h;
    const dh = (w / dm.total) * dm.h;
    const y1 = sm.cursor + sh / 2; sm.cursor += sh;
    const y2 = dm.cursor + dh / 2; dm.cursor += dh;
    const focused = isEdgeFocused(e);
    const color = e.action === 'pass' ? '#34d399' : '#fb7185';
    const op = hasFocus ? (focused ? 0.82 : 0.05) : 0.34;
    const x1 = leftX + barW / 2, x2 = rightX - barW / 2;
    const c1 = x1 + (x2 - x1) * 0.45, c2 = x1 + (x2 - x1) * 0.55;
    html += `<path class="topo-edge" style="cursor:pointer" onclick="selectTopoEdge('${e.id}', event)" d="M ${x1} ${y1} C ${c1} ${y1}, ${c2} ${y2}, ${x2} ${y2}" fill="none" stroke="${color}" stroke-opacity="${op}" stroke-width="${Math.max(4, (sh + dh) / 2)}">
      <title>Click to inspect: ${labelOf(e.source)} -> ${labelOf(e.target)} (${e.action}) | ${e.ports.join(', ') || 'any'}</title>
    </path>`;
    if (focused) {
      const txt = e.ports.slice(0, 2).join(', ') || 'any';
      pills.push({ x: W / 2, y: (y1 + y2) / 2, w: Math.max(44, txt.length * 6.8 + 14), h: 20, text: txt, color });
    }
  });

  const drawBars = (ids, map, x, align) => {
    ids.forEach(id => {
      const m = map[id], nd = nodeOf(id), col = nodeColor(nd);
      const isF = focusId === id;
      html += `<g class="topo-node" style="cursor:pointer" onclick="toggleTopoNode('${id}')" onmouseenter="hoverTopoNode('${id}')" onmouseleave="hoverTopoNode(null)">
        <rect x="${x - barW/2}" y="${m.y}" width="${barW}" height="${m.h}" rx="5" fill="${col}" fill-opacity="${isF ? 1 : 0.78}"/>
        <text x="${align === 'left' ? x - 18 : x + 18}" y="${m.y + m.h/2 + 4}" text-anchor="${align === 'left' ? 'end' : 'start'}" fill="#e6edf7" font-size="12" font-weight="600">${escHtml(labelOf(id))}</text>
      </g>`;
    });
  };
  drawBars(srcIds, srcMap, leftX, 'left');
  drawBars(dstIds, dstMap, rightX, 'right');

  resolveLabelCollisions(pills, [], W, H);
  pills.forEach(lp => {
    html += `<g transform="translate(${lp.x.toFixed(1)},${lp.y.toFixed(1)})" pointer-events="none">
      <rect x="${-lp.w/2}" y="-10" width="${lp.w}" height="20" rx="6" fill="#090e18" stroke="${lp.color}" stroke-width="1"/>
      <text y="3.5" text-anchor="middle" fill="#e6edf7" font-size="9.8" font-family="monospace">${lp.text}</text>
    </g>`;
  });
  return html;
}

function renderChordLayout(g, edges, hasFocus, focusId, isEdgeFocused, connectedNodes, W, H) {
  const cx = W / 2, cy = H / 2, R = 250;
  const n = g.nodes.length || 1;
  const gap = 0.08;
  const span = (2 * Math.PI - n * gap) / n;
  const arcs = {};
  let html = '';

  g.nodes.forEach((node, i) => {
    const a0 = i * (span + gap) - Math.PI / 2;
    const a1 = a0 + span;
    const mid = (a0 + a1) / 2;
    arcs[node.id] = { a0, a1, mid, node };
    const x0 = cx + R * Math.cos(a0), y0 = cy + R * Math.sin(a0);
    const x1 = cx + R * Math.cos(a1), y1 = cy + R * Math.sin(a1);
    const lx = cx + (R + 30) * Math.cos(mid), ly = cy + (R + 30) * Math.sin(mid);
    const anchor = Math.cos(mid) > 0.15 ? 'start' : Math.cos(mid) < -0.15 ? 'end' : 'middle';
    const col = nodeColor(node);
    const op = hasFocus && !connectedNodes.has(node.id) ? 0.25 : 1;

    html += `<g class="topo-node" opacity="${op}" style="cursor:pointer" onclick="toggleTopoNode('${node.id}')" onmouseenter="hoverTopoNode('${node.id}')" onmouseleave="hoverTopoNode(null)">
      <path d="M ${x0} ${y0} A ${R} ${R} 0 0 1 ${x1} ${y1}" fill="none" stroke="${col}" stroke-width="${focusId === node.id ? 16 : 11}" stroke-linecap="round"/>
      <text x="${lx}" y="${ly + 4}" text-anchor="${anchor}" fill="#e6edf7" font-size="12" font-weight="600">${escHtml(node.label)}</text>
    </g>`;
  });

  const pills = [];
  edges.forEach((e, idx) => {
    const s = arcs[e.source], t = arcs[e.target];
    if (!s || !t) return;
    const focused = isEdgeFocused(e);
    const color = e.action === 'pass' ? '#34d399' : '#fb7185';
    const op = hasFocus ? (focused ? 0.92 : 0.04) : 0.26;
    const sa = s.mid + ((idx % 3) - 1) * 0.06;
    const ta = t.mid + ((idx % 3) - 1) * 0.06;
    const x1 = cx + (R - 12) * Math.cos(sa), y1 = cy + (R - 12) * Math.sin(sa);
    const x2 = cx + (R - 12) * Math.cos(ta), y2 = cy + (R - 12) * Math.sin(ta);
    html += `<path class="topo-edge" style="cursor:pointer" onclick="selectTopoEdge('${e.id}', event)" d="M ${x1} ${y1} Q ${cx} ${cy} ${x2} ${y2}" fill="none" stroke="${color}" stroke-opacity="${op}" stroke-width="${focused ? 3.2 : 1.7}" ${e.action !== 'pass' ? 'stroke-dasharray="5 4"' : ''}>
      <title>Click to inspect: ${s.node.label} -> ${t.node.label} (${e.action}) | ${e.ports.join(', ') || 'any'}</title>
    </path>`;
    if (focused) {
      const txt = e.ports.slice(0, 2).join(', ') || 'any';
      pills.push({ x: (x1 + 2 * cx + x2) / 4, y: (y1 + 2 * cy + y2) / 4, w: Math.max(44, txt.length * 6.8 + 14), h: 20, text: txt, color });
    }
  });

  resolveLabelCollisions(pills, [], W, H);
  pills.forEach(lp => {
    html += `<g transform="translate(${lp.x.toFixed(1)},${lp.y.toFixed(1)})" pointer-events="none">
      <rect x="${-lp.w/2}" y="-10" width="${lp.w}" height="20" rx="6" fill="#090e18" stroke="${lp.color}" stroke-width="1"/>
      <text y="3.5" text-anchor="middle" fill="#e6edf7" font-size="9.8" font-family="monospace">${lp.text}</text>
    </g>`;
  });
  return html;
}

function renderTopoInspector(g, edges, focusId, selEdgeId) {
  const el = document.getElementById('topoInspector');
  if (!el) return;
  const labelOf = (id) => (g.nodes.find(n => n.id === id)?.label || id);

  // Selected specific edge view
  if (selEdgeId) {
    const e = edges.find(x => x.id === selEdgeId);
    if (e) {
      const rules = findBackingRules(e.source, e.target, e.action);
      const firstPort = e.ports[0] && /^\d+$/.test(e.ports[0]) ? parseInt(e.ports[0], 10) : 443;
      el.innerHTML = `
        <div class="insp-title">
          <span>${escHtml(labelOf(e.source))} → ${escHtml(labelOf(e.target))}</span>
          <span class="badge b-${escHtml(e.action)}">${escHtml(e.action)}</span>
        </div>
        <div style="font-size:11.5px; color:var(--muted);">Ports: ${e.ports.map(p => `<span class="chip">${escHtml(p)}</span>`).join('')}</div>
        <button class="btn btn-primary" style="justify-content:center;" onclick="prefillSimFromZones('${escJs(e.source)}', '${escJs(e.target)}', ${firstPort})">Simulate This Flow →</button>
        <div>
          <div class="insp-sec">Backing Rules (${rules.length})</div>
          ${rules.map(r => `
            <div class="flow-row" style="cursor:pointer" onclick="jumpToRule('${escJs(r.id)}')">
              <div style="display:flex; justify-content:space-between; margin-bottom:3px;">
                <span style="font-family:var(--mono); font-weight:600;">#${r.order} ${r.floating ? '(FLT)' : escHtml(r.interface)}</span>
                <span class="badge b-${escHtml(r.action)}">${escHtml(r.action)}</span>
              </div>
              <div style="font-family:var(--mono); font-size:11px; color:var(--cyan);">${escHtml(r.src)} → ${escHtml(r.dst)}${r.dst_port ? ':' + escHtml(r.dst_port) : ''}</div>
              <div style="font-size:11px; color:var(--muted); margin-top:2px;">${escHtml(r.description || '-')}</div>
            </div>`).join('') || '<div style="font-size:12px; color:var(--muted);">No direct rules matched.</div>'}
        </div>`;
      return;
    }
  }

  if (!focusId) {
    const passCount = edges.filter(e => e.action === 'pass').length;
    const blockCount = edges.filter(e => e.action !== 'pass').length;
    el.innerHTML = `
      <div class="insp-title"><span>Topology Overview</span><span class="chip">${g.nodes.length} zones</span></div>
      <div style="font-size:12.5px; color:var(--muted);">Layout: <b style="color:var(--cyan); text-transform:uppercase;">${TOPO_STATE.layout}</b>. Hover or click any zone card, click a zone's <b>rules ↗</b> pill, or click any flow line to inspect rules.</div>
      <div class="flow-row"><span style="color:var(--emerald); font-weight:700;">${passCount}</span> explicit allow flows</div>
      <div class="flow-row"><span style="color:var(--rose); font-weight:700;">${blockCount}</span> explicit block flows</div>
      <div style="font-size:11.5px; color:var(--muted); margin-top:4px;">Scroll zooms toward your cursor. Drag background to pan. Double-click background to fit.</div>
    `;
    return;
  }

  const node = g.nodes.find(n => n.id === focusId);
  const outEdges = edges.filter(e => e.source === focusId);
  const inEdges = edges.filter(e => e.target === focusId);

  const fmtRows = (list, dir) => list.length ? list.map(e => {
    const fp = e.ports[0] && /^\d+$/.test(e.ports[0]) ? parseInt(e.ports[0], 10) : 443;
    return `
    <div class="flow-row">
      <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:4px;">
        <span style="font-weight:600; cursor:pointer;" onclick="selectTopoEdge('${escJs(e.id)}')">${dir === 'out' ? '→ ' + escHtml(labelOf(e.target)) : '← ' + escHtml(labelOf(e.source))}</span>
        <span class="badge b-${escHtml(e.action)}">${escHtml(e.action)}</span>
      </div>
      <div style="display:flex; justify-content:space-between; align-items:center; gap:6px;">
        <div>${e.ports.map(p => `<span class="chip">${escHtml(p)}</span>`).join('')}</div>
        <button class="btn" style="padding:2px 7px; font-size:10.5px;" onclick="prefillSimFromZones('${escJs(e.source)}', '${escJs(e.target)}', ${fp})">Test</button>
      </div>
    </div>`;
  }).join('') : `<div style="font-size:12px; color:var(--muted); margin-bottom:8px;">None</div>`;

  el.innerHTML = `
    <div class="insp-title">
      <span>${escHtml(node ? node.label : focusId)}</span>
      ${TOPO_STATE.locked ? '<span class="chip" style="color:var(--cyan);">LOCKED</span>' : '<span class="chip">PREVIEW</span>'}
    </div>
    <div style="font-size:11.5px; font-family:var(--mono); color:var(--muted);">${escHtml(node?.cidr || node?.device || '')} • ${node?.rule_count || 0} rules</div>
    <div><div class="insp-sec">Outbound Flows (${outEdges.length})</div>${fmtRows(outEdges, 'out')}</div>
    <div><div class="insp-sec">Inbound Flows (${inEdges.length})</div>${fmtRows(inEdges, 'in')}</div>
    ${focusId !== 'any' ? `<button class="btn btn-primary" style="justify-content:center;" onclick="filterByNode('${escJs(focusId)}')">Inspect ${escHtml(node?.label || focusId)} Rules</button>` : ''}
  `;
}
