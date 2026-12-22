// Gateview Multi-Topology Interactive Renderer (11 Layouts, Theme-Reactive, Zero Inline Handlers, XSS-Safe)

function escHtml(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const TOPO_STATE = {
  layout: (function () {
    try {
      return localStorage.getItem('gateview.topo.layout') || 'layered';
    } catch (e) {
      return 'layered';
    }
  })(),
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
  origPanX: 0,
  origPanY: 0,
  vbW: 1160,
  vbH: 680,
};

function topoTokens() {
  return window.getThemeTokens();
}

function initTopoControls() {
  const sel = document.getElementById('topoLayoutSelect');
  if (sel) sel.value = TOPO_STATE.layout;
  const svg = document.getElementById('topoSvg');
  if (!svg || svg.dataset.panBound) return;
  svg.dataset.panBound = '1';

  svg.addEventListener('wheel', (ev) => {
    ev.preventDefault();
    const rect = svg.getBoundingClientRect();
    const mx = ((ev.clientX - rect.left) / Math.max(1, rect.width)) * TOPO_STATE.vbW;
    const my = ((ev.clientY - rect.top) / Math.max(1, rect.height)) * TOPO_STATE.vbH;
    const oldZoom = TOPO_STATE.zoom;
    const factor = ev.deltaY < 0 ? 1.14 : 0.87;
    const newZoom = Math.max(0.4, Math.min(3.5, oldZoom * factor));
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
    if (ev.button !== 0 || ev.target.closest('.topo-node') || ev.target.closest('.topo-edge')) return;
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
    svg.style.cursor = 'grab';
  });

  // Delegated click handler for nodes, popout rule pills, and edges
  svg.addEventListener('click', (ev) => {
    const popEl = ev.target.closest('[data-popout-node]');
    if (popEl) {
      ev.stopPropagation();
      openNodeRulesPopout(popEl.getAttribute('data-popout-node'), ev);
      return;
    }
    const edgeEl = ev.target.closest('[data-edge-id]');
    if (edgeEl) {
      ev.stopPropagation();
      selectTopoEdge(edgeEl.getAttribute('data-edge-id'));
      return;
    }
    const nodeEl = ev.target.closest('[data-node-id]');
    if (nodeEl) {
      ev.stopPropagation();
      toggleTopoNode(nodeEl.getAttribute('data-node-id'));
    }
  });

  // Keyboard support for SVG topology nodes
  svg.addEventListener('keydown', (ev) => {
    if (ev.key !== 'Enter' && ev.key !== ' ') return;
    const nodeEl = ev.target.closest('[data-node-id]');
    if (!nodeEl) return;
    ev.preventDefault();
    toggleTopoNode(nodeEl.getAttribute('data-node-id'));
  });

  // Anti-flicker delegated hover: ignore transitions between child elements of the same node
  svg.addEventListener('mouseover', (ev) => {
    const nodeEl = ev.target.closest('[data-node-id]');
    if (!nodeEl) return;
    if (ev.relatedTarget && nodeEl.contains(ev.relatedTarget)) return;
    const id = nodeEl.getAttribute('data-node-id');
    if (id && id !== TOPO_STATE.hover) hoverTopoNode(id);
  });

  svg.addEventListener('mouseout', (ev) => {
    const nodeEl = ev.target.closest('[data-node-id]');
    if (!nodeEl) return;
    if (ev.relatedTarget && nodeEl.contains(ev.relatedTarget)) return;
    if (TOPO_STATE.hover !== null) hoverTopoNode(null);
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
    vp.setAttribute(
      'transform',
      `translate(${TOPO_STATE.panX.toFixed(1)}, ${TOPO_STATE.panY.toFixed(1)}) scale(${TOPO_STATE.zoom.toFixed(3)})`,
    );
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
  try {
    localStorage.setItem('gateview.topo.layout', layout);
  } catch (e) {
    void e;
  }
  fitTopoView();
  if (window.BUNDLE) renderTopology(window.BUNDLE.graph);
}

function setTopoFilter(mode, btn) {
  TOPO_STATE.action = mode;
  document.querySelectorAll('#actionFilterGroup .pill').forEach((p) => {
    const active = p === btn;
    p.classList.toggle('active', active);
    p.setAttribute('aria-pressed', active ? 'true' : 'false');
  });
  if (window.BUNDLE) renderTopology(window.BUNDLE.graph);
}

function setTopoDir(dir, btn) {
  TOPO_STATE.dir = dir;
  document.querySelectorAll('#dirFilterGroup .pill').forEach((p) => {
    const active = p === btn;
    p.classList.toggle('active', active);
    p.setAttribute('aria-pressed', active ? 'true' : 'false');
  });
  if (window.BUNDLE) renderTopology(window.BUNDLE.graph);
}

function clearTopoFocus() {
  TOPO_STATE.locked = null;
  TOPO_STATE.hover = null;
  TOPO_STATE.selectedEdgeId = null;
  if (typeof closePopover === 'function') closePopover();
  if (window.BUNDLE) renderTopology(window.BUNDLE.graph);
}

function toggleTopoNode(id) {
  TOPO_STATE.selectedEdgeId = null;
  TOPO_STATE.locked = TOPO_STATE.locked === id ? null : id;
  if (TOPO_STATE.locked && window.innerWidth <= 900) {
    document.getElementById('topoInspector')?.classList.remove('collapsed');
  }
  if (window.BUNDLE) renderTopology(window.BUNDLE.graph);
}

function hoverTopoNode(id) {
  if (TOPO_STATE.locked || TOPO_STATE.selectedEdgeId) return;
  if (TOPO_STATE.hover === id) return;
  TOPO_STATE.hover = id;
  if (window.BUNDLE) renderTopology(window.BUNDLE.graph);
}

function selectTopoEdge(edgeId) {
  TOPO_STATE.locked = null;
  TOPO_STATE.hover = null;
  TOPO_STATE.selectedEdgeId = TOPO_STATE.selectedEdgeId === edgeId ? null : edgeId;
  if (TOPO_STATE.selectedEdgeId && window.innerWidth <= 900) {
    document.getElementById('topoInspector')?.classList.remove('collapsed');
  }
  if (window.BUNDLE) renderTopology(window.BUNDLE.graph);
}

function openNodeRulesPopout(nodeId, ev) {
  if (!window.BUNDLE) return;
  const s = window.BUNDLE.snapshot;
  const node = window.BUNDLE.graph.nodes.find((n) => n.id === nodeId);
  const rules = s.rules.filter(
    (r) =>
      !r.automatic &&
      (r.interface.toLowerCase().split(',').map((x) => x.trim()).includes(nodeId.toLowerCase()) ||
        r.interface === 'floating'),
  );
  const rows =
    rules
      .slice(0, 8)
      .map(
        (r) => `
    <button type="button" class="pop-row" data-jump-rule="${escHtml(r.id)}" data-close-popover="1">
      <span class="badge b-${escHtml(r.action)}">${escHtml(r.action)}</span>
      <span class="mono" style="font-size:11px;">#${escHtml(r.order)} ${escHtml(r.src)} → ${escHtml(r.dst)}${r.dst_port ? ':' + escHtml(r.dst_port) : ''}</span>
      <div class="text-muted" style="font-size:11px; margin-top:2px;">${escHtml(r.description || 'No description')}</div>
    </button>`,
      )
      .join('') || '<div class="text-muted" style="font-size:12px;">No user rules on this interface.</div>';

  const html = `
    <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px; gap:8px;">
      <strong style="font-weight:600;">${escHtml(node ? node.label : nodeId)} (${rules.length} rules)</strong>
      <button type="button" class="btn btn-icon-sm" data-close-popover="1" aria-label="Close popup">×</button>
    </div>
    <div style="max-height:240px; overflow-y:auto; margin-bottom:10px;">${rows}</div>
    <div style="display:flex; gap:6px;">
      <button type="button" class="btn btn-primary" style="flex:1;" data-filter-node="${escHtml(nodeId)}" data-close-popover="1">Open in Rules</button>
      <button type="button" class="btn" style="flex:1;" data-sim-src="${escHtml(nodeId)}" data-sim-dst="any" data-sim-port="" data-close-popover="1">Test Packet</button>
    </div>`;
  if (typeof showPopoverAt === 'function') {
    const trigger = ev?.target?.closest?.('.topo-node, [tabindex], button') || null;
    showPopoverAt(html, ev ? ev.clientX : 420, ev ? ev.clientY : 260, trigger);
  }
}

function exportTopoSvg() {
  const svg = document.getElementById('topoSvg');
  if (!svg) return;
  const tok = topoTokens();
  const clone = svg.cloneNode(true);
  clone.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
  clone.removeAttribute('style');
  const style = document.createElementNS('http://www.w3.org/2000/svg', 'style');
  style.textContent = `svg { font-family: ${tok.sans}; } text { font-family: ${tok.sans}; } .svg-mono { font-family: ${tok.mono}; }`;
  clone.insertBefore(style, clone.firstChild);
  const bg = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
  bg.setAttribute('x', '0');
  bg.setAttribute('y', '0');
  bg.setAttribute('width', String(TOPO_STATE.vbW));
  bg.setAttribute('height', String(TOPO_STATE.vbH));
  bg.setAttribute('fill', tok.canvas);
  clone.insertBefore(bg, style.nextSibling);

  const blob = new Blob([new XMLSerializer().serializeToString(clone)], {
    type: 'image/svg+xml;charset=utf-8',
  });
  const a = document.createElement('a');
  const url = URL.createObjectURL(blob);
  a.href = url;
  const host = (window.BUNDLE?.snapshot?.hostname || 'gateview').replace(/[^a-zA-Z0-9_-]/g, '_');
  a.download = `gateview-${host}-${TOPO_STATE.layout}.svg`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function nodeColor(node, tok) {
  if (node.kind === 'wan') return tok.warn;
  if (node.kind === 'external' || node.kind === 'vpn' || node.kind === 'untrusted') return tok.vpn;
  return tok.cobalt;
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
        const dx = a.x - b.x;
        const dy = a.y - b.y;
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
        const dx = a.x - ob.x;
        const dy = a.y - ob.y;
        const minX = (a.w + ob.w) / 2 + 10;
        const minY = (a.h + ob.h) / 2 + 10;
        if (Math.abs(dx) < minX && Math.abs(dy) < minY) {
          const ox = minX - Math.abs(dx);
          const oy = minY - Math.abs(dy);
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
    const leftN = g.nodes.filter((x) => leftKinds.has(x.kind)).length;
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
  if (!svg || !g) return;
  const activeEl = document.activeElement;
  const refocusNodeId = activeEl && svg.contains(activeEl) ? activeEl.getAttribute('data-node-id') : null;
  const tok = topoTokens();
  const layout = TOPO_STATE.layout;
  const dims = computeDynamicCanvas(layout, g);
  TOPO_STATE.vbW = dims.W;
  TOPO_STATE.vbH = dims.H;
  const W = dims.W;
  const H = dims.H;
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`);

  const focusId = TOPO_STATE.locked || TOPO_STATE.hover;
  const selEdgeId = TOPO_STATE.selectedEdgeId;

  const visibleEdges = g.edges.filter((e) => {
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
    visibleEdges.forEach((e) => {
      if (isEdgeFocused(e)) {
        connectedNodes.add(e.source);
        connectedNodes.add(e.target);
      }
    });
  }

  const pairGroups = {};
  visibleEdges.forEach((e) => {
    const k = [e.source, e.target].sort().join('::');
    (pairGroups[k] ||= []).push(e);
  });

  let inner = '';
  if (layout === 'sankey') {
    inner = renderSankeyLayout(g, visibleEdges, hasFocus, focusId, isEdgeFocused, W, H, tok);
  } else if (layout === 'chord') {
    inner = renderChordLayout(g, visibleEdges, hasFocus, focusId, isEdgeFocused, connectedNodes, W, H, tok);
  } else {
    inner = renderNodeEdgeLayout(
      layout,
      g,
      visibleEdges,
      pairGroups,
      hasFocus,
      focusId,
      isEdgeFocused,
      connectedNodes,
      W,
      H,
      tok,
    );
  }

  svg.innerHTML = `<defs>
    <marker id="arr-pass" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M 0 1 L 10 5 L 0 9 z" fill="${tok.allow}"/></marker>
    <marker id="arr-block" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M 0 1 L 10 5 L 0 9 z" fill="${tok.block}"/></marker>
    <marker id="arr-inward" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M 0 1 L 10 5 L 0 9 z" fill="${tok.warn}"/></marker>
  </defs>
  <g id="topoViewport">${inner}</g>`;

  if (refocusNodeId) {
    const safeId = typeof CSS !== 'undefined' && typeof CSS.escape === 'function' ? CSS.escape(refocusNodeId) : refocusNodeId.replace(/"/g, '\\"');
    svg.querySelector(`[data-node-id="${safeId}"]`)?.focus();
  }

  applyTopoTransform();
  renderTopoInspector(g, visibleEdges, focusId, selEdgeId);
}

function computeLayout(layout, g, edges, W, H, tok) {
  const pos = {};
  const obstacles = [];
  let bgSvg = '';
  let fgBadgeSvg = '';
  const nodeW = 166;
  const nodeH = 60;
  const host = escHtml(window.BUNDLE?.snapshot?.hostname || 'firewall');
  const leftKinds = new Set(['external', 'wan', 'vpn', 'untrusted']);

  if (layout === 'layered') {
    const left = g.nodes.filter((n) => leftKinds.has(n.kind));
    const right = g.nodes.filter((n) => !leftKinds.has(n.kind));
    if (!right.length && left.length > 1) right.push(...left.splice(Math.ceil(left.length / 2)));
    const placeCol = (list, x, side) => {
      const top = 128;
      const bot = H - 56;
      const step = list.length > 1 ? (bot - top) / (list.length - 1) : 0;
      list.forEach((n, i) => {
        pos[n.id] = { x, y: list.length === 1 ? H / 2 : top + i * step, side, node: n };
      });
    };
    placeCol(left, 200, 'left');
    placeCol(right, W - 200, 'right');

    bgSvg += `<text x="200" y="72" text-anchor="middle" fill="${tok.muted}" font-size="11" font-weight="600" letter-spacing="1.1">EDGE / INGRESS / UNTRUSTED</text>`;
    bgSvg += `<text x="${W - 200}" y="72" text-anchor="middle" fill="${tok.muted}" font-size="11" font-weight="600" letter-spacing="1.1">TRUSTED / CORE ZONES</text>`;
    bgSvg += `<line x1="${W / 2}" y1="112" x2="${W / 2}" y2="${H - 28}" stroke="${tok.accent}" stroke-opacity="0.28" stroke-width="1.4" stroke-dasharray="5 5"/>`;
    fgBadgeSvg += `<rect x="${W / 2 - 84}" y="58" width="168" height="46" rx="8" fill="${tok.nodeBg}" stroke="${tok.accent}" stroke-opacity="0.7" stroke-width="1.4"/>
      <text x="${W / 2}" y="78" text-anchor="middle" fill="${tok.accent}" font-size="11" font-weight="600" letter-spacing="0.9">PF CORE</text>
      <text class="svg-mono" x="${W / 2}" y="94" text-anchor="middle" fill="${tok.muted}" font-size="10" font-family="${escHtml(tok.mono)}">${host}</text>`;
    obstacles.push({ x: W / 2, y: 81, w: 176, h: 56 });
  } else if (layout === 'bus') {
    const busY = H / 2 + 12;
    bgSvg += `<line x1="60" y1="${busY}" x2="${W - 60}" y2="${busY}" stroke="${tok.accent}" stroke-width="3.5" stroke-opacity="0.55" stroke-linecap="round"/>`;
    fgBadgeSvg += `<rect x="${W / 2 - 114}" y="60" width="228" height="32" rx="8" fill="${tok.nodeBg}" stroke="${tok.accent}" stroke-opacity="0.7" stroke-width="1.3"/>
      <text class="svg-mono" x="${W / 2}" y="80" text-anchor="middle" fill="${tok.accent}" font-size="10.5" font-weight="600" font-family="${escHtml(tok.mono)}">PF BACKBONE · ${host}</text>`;
    obstacles.push({ x: W / 2, y: 76, w: 236, h: 40 });
    const n = g.nodes.length || 1;
    const span = W - 220;
    g.nodes.forEach((node, i) => {
      const x = 110 + (n > 1 ? (i * span) / (n - 1) : span / 2);
      const top = i % 2 === 0;
      const y = top ? 156 : H - 108;
      pos[node.id] = { x, y, side: top ? 'top' : 'bottom', node };
      bgSvg += `<line x1="${x}" y1="${top ? y + nodeH / 2 : y - nodeH / 2}" x2="${x}" y2="${busY}" stroke="${tok.muted}" stroke-opacity="0.45" stroke-width="1.4"/>`;
      bgSvg += `<circle cx="${x}" cy="${busY}" r="4.5" fill="${nodeColor(node, tok)}"/>`;
    });
  } else if (layout === 'ring') {
    const cx = W / 2;
    const cy = H / 2 + 24;
    const rx = W * 0.37;
    const ry = H * 0.34;
    bgSvg += `<ellipse cx="${cx}" cy="${cy}" rx="${rx}" ry="${ry}" fill="none" stroke="${tok.accent}" stroke-opacity="0.25" stroke-width="1.8" stroke-dasharray="6 6"/>`;
    const n = g.nodes.length || 1;
    g.nodes.forEach((node, i) => {
      const a = (2 * Math.PI * i) / n - Math.PI / 2;
      pos[node.id] = { x: cx + rx * Math.cos(a), y: cy + ry * Math.sin(a), side: 'ring', node };
    });
  } else if (layout === 'star') {
    const cx = W / 2;
    const cy = H / 2 + 20;
    const rx = W * 0.37;
    const ry = H * 0.34;
    fgBadgeSvg += `<circle cx="${cx}" cy="${cy}" r="56" fill="${tok.nodeBg}" stroke="${tok.accent}" stroke-width="2"/>
      <text x="${cx}" y="${cy - 4}" text-anchor="middle" fill="${tok.text}" font-size="12" font-weight="600">PF HUB</text>
      <text class="svg-mono" x="${cx}" y="${cy + 14}" text-anchor="middle" fill="${tok.muted}" font-size="10" font-family="${escHtml(tok.mono)}">${host}</text>`;
    obstacles.push({ x: cx, y: cy, w: 126, h: 126 });
    const n = g.nodes.length || 1;
    g.nodes.forEach((node, i) => {
      const a = (2 * Math.PI * i) / n - Math.PI / 2;
      const x = cx + rx * Math.cos(a);
      const y = cy + ry * Math.sin(a);
      pos[node.id] = { x, y, side: 'star', node, hub: { x: cx, y: cy } };
      bgSvg += `<line x1="${cx}" y1="${cy}" x2="${x}" y2="${y}" stroke="${tok.muted}" stroke-opacity="0.26" stroke-width="1.2"/>`;
    });
  } else if (layout === 'mesh') {
    const cols = Math.ceil(Math.sqrt(g.nodes.length));
    const rows = Math.ceil(g.nodes.length / cols);
    const padX = 165;
    const padY = 128;
    const stepX = cols > 1 ? (W - padX * 2) / (cols - 1) : 0;
    const stepY = rows > 1 ? (H - padY - 72) / (rows - 1) : 0;
    g.nodes.forEach((node, i) => {
      const c = i % cols;
      const r = Math.floor(i / cols);
      const jitterX = r % 2 === 1 && cols > 2 ? 28 : 0;
      pos[node.id] = { x: padX + c * stepX + jitterX, y: padY + r * stepY, side: 'mesh', node };
    });
  } else if (layout === 'tree') {
    const tier0 = g.nodes.filter((n) => n.kind === 'external' || n.kind === 'wan');
    const tier2 = g.nodes.filter((n) => !leftKinds.has(n.kind));
    const tier3 = g.nodes.filter((n) => n.kind === 'untrusted' || n.kind === 'vpn');
    const placeRow = (list, y) => {
      const pad = 155;
      const step = list.length > 1 ? (W - pad * 2) / (list.length - 1) : 0;
      list.forEach((n, i) => {
        pos[n.id] = { x: list.length === 1 ? W / 2 : pad + i * step, y, side: 'tree', node: n };
      });
    };
    placeRow(tier0, 108);
    const hubY = 264;
    fgBadgeSvg += `<rect x="${W / 2 - 86}" y="${hubY - 24}" width="172" height="48" rx="8" fill="${tok.nodeBg}" stroke="${tok.accent}" stroke-width="1.6"/>
      <text x="${W / 2}" y="${hubY - 3}" text-anchor="middle" fill="${tok.accent}" font-size="11.5" font-weight="600">PF CORE</text>
      <text class="svg-mono" x="${W / 2}" y="${hubY + 13}" text-anchor="middle" fill="${tok.muted}" font-size="10" font-family="${escHtml(tok.mono)}">${host}</text>`;
    obstacles.push({ x: W / 2, y: hubY, w: 180, h: 56 });
    placeRow(tier2, 434);
    placeRow(tier3, 606);
    tier0.forEach((n) => {
      const p = pos[n.id];
      bgSvg += `<line x1="${p.x}" y1="${p.y + nodeH / 2}" x2="${W / 2}" y2="${hubY - 24}" stroke="${tok.muted}" stroke-opacity="0.34" stroke-width="1.3"/>`;
    });
    [...tier2, ...tier3].forEach((n) => {
      const p = pos[n.id];
      bgSvg += `<line x1="${W / 2}" y1="${hubY + 24}" x2="${p.x}" y2="${p.y - nodeH / 2}" stroke="${tok.muted}" stroke-opacity="0.28" stroke-width="1.1"/>`;
    });
  } else if (layout === 'hybrid') {
    const hubX = 415;
    const hubY = H / 2 + 18;
    fgBadgeSvg += `<circle cx="${hubX}" cy="${hubY}" r="50" fill="${tok.nodeBg}" stroke="${tok.accent}" stroke-width="1.8"/>
      <text x="${hubX}" y="${hubY - 4}" text-anchor="middle" fill="${tok.accent}" font-size="11.5" font-weight="600">PF CORE</text>
      <text class="svg-mono" x="${hubX}" y="${hubY + 12}" text-anchor="middle" fill="${tok.muted}" font-size="9.5" font-family="${escHtml(tok.mono)}">${host}</text>`;
    obstacles.push({ x: hubX, y: hubY, w: 112, h: 112 });

    const edgeNodes = g.nodes.filter((n) => n.kind === 'external' || n.kind === 'wan' || n.kind === 'vpn');
    const coreNodes = g.nodes.filter((n) => !leftKinds.has(n.kind));
    const isoNodes = g.nodes.filter((n) => n.kind === 'untrusted');

    edgeNodes.forEach((n, i) => {
      const y = edgeNodes.length === 1 ? hubY : 148 + (i * (H - 270)) / (edgeNodes.length - 1);
      pos[n.id] = { x: 135, y, side: 'left', node: n };
      bgSvg += `<line x1="218" y1="${y}" x2="${hubX - 50}" y2="${hubY}" stroke="${tok.warn}" stroke-opacity="0.34" stroke-width="1.4"/>`;
    });
    const busY = 200;
    bgSvg += `<line x1="${hubX + 50}" y1="${busY}" x2="${W - 48}" y2="${busY}" stroke="${tok.cobalt}" stroke-opacity="0.45" stroke-width="3"/>
      <line x1="${hubX + 35}" y1="${hubY - 36}" x2="${hubX + 50}" y2="${busY}" stroke="${tok.cobalt}" stroke-opacity="0.45" stroke-width="2"/>
      <text x="${W - 150}" y="82" text-anchor="middle" fill="${tok.muted}" font-size="10.5" font-weight="600">CORE BUS</text>`;
    coreNodes.forEach((n, i) => {
      const x = 585 + (coreNodes.length > 1 ? (i * 455) / (coreNodes.length - 1) : 220);
      const y = i % 2 === 0 ? 116 : 288;
      pos[n.id] = { x, y, side: 'right', node: n };
      bgSvg += `<line x1="${x}" y1="${y}" x2="${x}" y2="${busY}" stroke="${tok.cobalt}" stroke-opacity="0.34" stroke-width="1.4"/>`;
    });
    const rcx = 820;
    const rcy = 532;
    const rrx = 210;
    const rry = 86;
    bgSvg += `<ellipse cx="${rcx}" cy="${rcy}" rx="${rrx}" ry="${rry}" fill="none" stroke="${tok.vpn}" stroke-opacity="0.36" stroke-width="1.5" stroke-dasharray="4 4"/>
      <text x="${rcx}" y="${rcy + 4}" text-anchor="middle" fill="${tok.muted}" font-size="10.5" font-weight="600">ISOLATED RING</text>`;
    isoNodes.forEach((n, i) => {
      const a = (2 * Math.PI * i) / Math.max(1, isoNodes.length);
      pos[n.id] = { x: rcx + rrx * Math.cos(a), y: rcy + rry * Math.sin(a), side: 'ring', node: n };
    });
  } else if (layout === 'trust') {
    const cx = W / 2;
    const cy = H / 2 + 28;
    const rings = [
      { rx: 115, ry: 72, color: tok.cobalt },
      { rx: 255, ry: 148, color: tok.allow },
      { rx: 390, ry: 220, color: tok.vpn },
      { rx: 505, ry: 280, color: tok.warn },
    ];
    rings.forEach((rg) => {
      bgSvg += `<ellipse cx="${cx}" cy="${cy}" rx="${rg.rx}" ry="${rg.ry}" fill="none" stroke="${rg.color}" stroke-opacity="0.35" stroke-width="1.4" stroke-dasharray="4 4"/>`;
    });
    bgSvg += `<text x="20" y="72" fill="${tok.muted}" font-size="11" font-weight="600">ZERO-TRUST BULLSEYE · AMBER = INWARD PIERCE</text>`;
    const buckets = [[], [], [], []];
    g.nodes.forEach((n) => buckets[trustTier(n)].push(n));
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
      pts[node.id] = { x: W / 2 + 290 * Math.cos(a), y: H / 2 + 20 + 185 * Math.sin(a), vx: 0, vy: 0 };
    });
    for (let it = 0; it < 130; it++) {
      const ids = g.nodes.map((x) => x.id);
      for (let i = 0; i < ids.length; i++) {
        for (let j = i + 1; j < ids.length; j++) {
          const a = pts[ids[i]];
          const b = pts[ids[j]];
          const dx = a.x - b.x;
          const dy = a.y - b.y;
          const dist = Math.max(55, Math.hypot(dx, dy));
          const rep = 32000 / (dist * dist);
          a.vx += (dx / dist) * rep;
          a.vy += (dy / dist) * rep;
          b.vx -= (dx / dist) * rep;
          b.vy -= (dy / dist) * rep;
        }
      }
      edges.forEach((e) => {
        const a = pts[e.source];
        const b = pts[e.target];
        if (!a || !b) return;
        const dx = b.x - a.x;
        const dy = b.y - a.y;
        const dist = Math.max(1, Math.hypot(dx, dy));
        const att = (dist - 260) * 0.012;
        a.vx += (dx / dist) * att;
        a.vy += (dy / dist) * att;
        b.vx -= (dx / dist) * att;
        b.vy -= (dy / dist) * att;
      });
      ids.forEach((id) => {
        const p = pts[id];
        p.vx = (p.vx + (W / 2 - p.x) * 0.005) * 0.72;
        p.vy = (p.vy + (H / 2 + 20 - p.y) * 0.005) * 0.72;
        p.x = Math.max(115, Math.min(W - 115, p.x + p.vx));
        p.y = Math.max(95, Math.min(H - 65, p.y + p.vy));
      });
    }
    g.nodes.forEach((node) => {
      pos[node.id] = { x: pts[node.id].x, y: pts[node.id].y, side: 'force', node };
    });
  }

  Object.values(pos).forEach((p) => obstacles.push({ x: p.x, y: p.y, w: nodeW + 8, h: nodeH + 8 }));
  return { pos, bgSvg, fgBadgeSvg, obstacles, nodeW, nodeH };
}

function renderNodeEdgeLayout(layout, g, visibleEdges, pairGroups, hasFocus, focusId, isEdgeFocused, connectedNodes, W, H, tok) {
  const { pos, bgSvg, fgBadgeSvg, obstacles, nodeW, nodeH } = computeLayout(layout, g, visibleEdges, W, H, tok);
  let html = bgSvg;

  const orderedEdges = [...visibleEdges].sort((a, b) => (isEdgeFocused(a) ? 1 : 0) - (isEdgeFocused(b) ? 1 : 0));
  const pills = [];

  orderedEdges.forEach((e) => {
    const p1 = pos[e.source];
    const p2 = pos[e.target];
    if (!p1 || !p2) return;
    const isPass = e.action === 'pass';
    const focused = isEdgeFocused(e);
    const isInward = layout === 'trust' && isPass && p1.tier > p2.tier;
    const color = isInward ? tok.warn : isPass ? tok.allow : tok.block;
    const opacity = hasFocus ? (focused ? 1.0 : 0.16) : isInward ? 0.85 : 0.68;
    const strokeW = focused ? Math.min(4.2, 2.4 + Math.log10((e.packets || 0) + 1)) : isInward ? 2 : 1.5;

    const k = [e.source, e.target].sort().join('::');
    const siblings = pairGroups[k] || [e];
    const sibIdx = siblings.indexOf(e);
    const spread = siblings.length > 1 ? (sibIdx - (siblings.length - 1) / 2) * 28 : 0;

    let d;
    let lx;
    let ly;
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
      const busY = H / 2 + 12 + (isPass ? -10 : 10) + spread * 0.4;
      const y1 = p1.side === 'top' ? p1.y + nodeH / 2 : p1.y - nodeH / 2;
      const y2 = p2.side === 'top' ? p2.y + nodeH / 2 : p2.y - nodeH / 2;
      d = `M ${p1.x} ${y1} L ${p1.x} ${busY} L ${p2.x} ${busY} L ${p2.x} ${y2}`;
      lx = (p1.x + p2.x) / 2;
      ly = busY + (isPass ? -18 : 18);
    } else if (layout === 'star') {
      const hx = W / 2;
      const hy = H / 2 + 20;
      const dx = p2.x - p1.x;
      const dy = p2.y - p1.y;
      const len = Math.max(1, Math.hypot(dx, dy));
      const nx = -dy / len;
      const ny = dx / len;
      const cx = hx + nx * (spread * 1.1);
      const cy = hy + ny * (spread * 1.1);
      d = `M ${p1.x} ${p1.y} Q ${cx} ${cy} ${p2.x} ${p2.y}`;
      lx = (p1.x + 2 * cx + p2.x) / 4;
      ly = (p1.y + 2 * cy + p2.y) / 4;
    } else {
      const dx = p2.x - p1.x;
      const dy = p2.y - p1.y;
      const len = Math.max(1, Math.hypot(dx, dy));
      const nx = -dy / len;
      const ny = dx / len;
      const curve = (layout === 'ring' ? -26 : 20) + spread * 1.3;
      const mx = (p1.x + p2.x) / 2 + nx * curve;
      const my = (p1.y + p2.y) / 2 + ny * curve;
      d = `M ${p1.x} ${p1.y} Q ${mx} ${my} ${p2.x} ${p2.y}`;
      lx = (p1.x + 2 * mx + p2.x) / 4;
      ly = (p1.y + 2 * my + p2.y) / 4;
    }

    const dashAttr = !isPass ? 'stroke-dasharray="5 4"' : '';
    const mId = isInward ? 'arr-inward' : isPass ? 'arr-pass' : 'arr-block';
    const marker = focused ? `marker-end="url(#${mId})"` : '';
    const sw = Math.max(1.8, strokeW);

    html += `<g class="topo-edge" data-edge-id="${escHtml(e.id)}" style="cursor:pointer">
      <path d="${d}" fill="none" stroke="transparent" stroke-width="14"/>
      <path d="${d}" fill="none" stroke="${color}" stroke-opacity="${opacity}" stroke-width="${sw}" ${dashAttr} ${marker}>
        <title>${escHtml(e.source)} -&gt; ${escHtml(e.target)} (${escHtml(e.action.toUpperCase())}): ${e.rule_count} rules on ${escHtml(e.ports.join(', ') || 'any')}. Click to inspect.</title>
      </path>
    </g>`;

    if (focused) {
      const portTxt = e.ports.slice(0, 2).join(', ') || 'any';
      const pw = Math.max(46, portTxt.length * 6.8 + 14);
      pills.push({ x: lx, y: ly, w: pw, h: 20, text: portTxt, color });
    }
  });

  html += fgBadgeSvg;

  g.nodes.forEach((node) => {
    const p = pos[node.id];
    if (!p) return;
    const isFocus = focusId === node.id;
    const isDim = hasFocus && !connectedNodes.has(node.id);
    const stroke = nodeColor(node, tok);
    const op = isDim ? 0.28 : 1;
    const sw = isFocus ? 2.4 : 1.4;
    const bg = isFocus ? tok.nodeFocusBg : tok.nodeBg;
    const rulesLabel = `${node.rule_count} ${node.rule_count === 1 ? 'rule' : 'rules'}${node.packets ? ' · ' + node.packets + 'p' : ''}`;
    const aria = `${node.label}, ${node.cidr || node.device || ''}, ${node.rule_count} ${node.rule_count === 1 ? 'rule' : 'rules'}`;

    html += `<g class="topo-node" data-node-id="${escHtml(node.id)}" tabindex="0" role="button" aria-label="${escHtml(aria)}" transform="translate(${p.x.toFixed(1)},${p.y.toFixed(1)})" opacity="${op}" style="cursor:pointer">
      <rect x="${-nodeW / 2}" y="${-nodeH / 2}" width="${nodeW}" height="${nodeH}" rx="8" fill="${bg}" stroke="${stroke}" stroke-width="${sw}"/>
      <text y="-8" text-anchor="middle" fill="${tok.text}" font-size="12" font-weight="600">${escHtml(node.label)}</text>
      <text class="svg-mono" y="6" text-anchor="middle" fill="${tok.muted}" font-size="9.8" font-family="${escHtml(tok.mono)}">${escHtml(node.cidr || node.device)}</text>
      <g data-popout-node="${escHtml(node.id)}" style="cursor:pointer">
        <rect x="-50" y="11" width="100" height="15" rx="4" fill="${tok.accentSoft}" stroke="${tok.accent}" stroke-opacity="0.45" stroke-width="0.8"/>
        <text class="svg-mono" y="21.5" text-anchor="middle" fill="${tok.accent}" font-size="9.2" font-weight="600" font-family="${escHtml(tok.mono)}">${escHtml(rulesLabel)} ↗</text>
      </g>
    </g>`;
  });

  resolveLabelCollisions(pills, obstacles, W, H);
  pills.forEach((lp) => {
    html += `<g transform="translate(${lp.x.toFixed(1)},${lp.y.toFixed(1)})" pointer-events="none">
      <rect x="${-lp.w / 2}" y="-10" width="${lp.w}" height="20" rx="5" fill="${tok.nodeBg}" stroke="${lp.color}" stroke-width="1.1"/>
      <text class="svg-mono" y="3.5" text-anchor="middle" fill="${tok.text}" font-size="9.8" font-family="${escHtml(tok.mono)}">${escHtml(lp.text)}</text>
    </g>`;
  });

  return html;
}

function renderSankeyLayout(g, edges, hasFocus, focusId, isEdgeFocused, W, H, tok) {
  const leftX = 200;
  const rightX = W - 200;
  const barW = 18;
  const srcIds = [...new Set(edges.map((e) => e.source))];
  const dstIds = [...new Set(edges.map((e) => e.target))];
  const labelOf = (id) => g.nodes.find((n) => n.id === id)?.label || id;
  const nodeOf = (id) => g.nodes.find((n) => n.id === id) || { id, label: id, kind: 'lan' };

  const layoutCol = (ids, isSrc) => {
    const totals = {};
    ids.forEach((id) => {
      totals[id] = edges
        .filter((e) => (isSrc ? e.source : e.target) === id)
        .reduce((acc, e) => acc + Math.max(1, e.rule_count), 0);
    });
    const sum = Object.values(totals).reduce((a, b) => a + b, 0) || 1;
    const gap = 16;
    const padTop = 92;
    const avail = Math.max(120, H - padTop - 34 - gap * Math.max(0, ids.length - 1));
    const map = {};
    let y = padTop;
    ids.forEach((id) => {
      const h = Math.max(24, (totals[id] / sum) * avail);
      map[id] = { y, h, cursor: y, total: totals[id] };
      y += h + gap;
    });
    return map;
  };

  const srcMap = layoutCol(srcIds, true);
  const dstMap = layoutCol(dstIds, false);
  let html = `<text x="${leftX}" y="70" text-anchor="middle" fill="${tok.muted}" font-size="11" font-weight="600" letter-spacing="1">SOURCE ZONES</text>
    <text x="${rightX}" y="70" text-anchor="middle" fill="${tok.muted}" font-size="11" font-weight="600" letter-spacing="1">DESTINATION ZONES</text>`;

  const pills = [];
  edges.forEach((e) => {
    const sm = srcMap[e.source];
    const dm = dstMap[e.target];
    if (!sm || !dm) return;
    const w = Math.max(1, e.rule_count);
    const sh = (w / sm.total) * sm.h;
    const dh = (w / dm.total) * dm.h;
    const y1 = sm.cursor + sh / 2;
    sm.cursor += sh;
    const y2 = dm.cursor + dh / 2;
    dm.cursor += dh;
    const focused = isEdgeFocused(e);
    const color = e.action === 'pass' ? tok.allow : tok.block;
    const op = hasFocus ? (focused ? 0.82 : 0.08) : 0.34;
    const x1 = leftX + barW / 2;
    const x2 = rightX - barW / 2;
    const c1 = x1 + (x2 - x1) * 0.45;
    const c2 = x1 + (x2 - x1) * 0.55;
    html += `<path class="topo-edge" data-edge-id="${escHtml(e.id)}" style="cursor:pointer" d="M ${x1} ${y1} C ${c1} ${y1}, ${c2} ${y2}, ${x2} ${y2}" fill="none" stroke="${color}" stroke-opacity="${op}" stroke-width="${Math.max(4, (sh + dh) / 2)}">
      <title>Click to inspect: ${escHtml(labelOf(e.source))} -&gt; ${escHtml(labelOf(e.target))} (${escHtml(e.action)}) | ${escHtml(e.ports.join(', ') || 'any')}</title>
    </path>`;
    if (focused) {
      const txt = e.ports.slice(0, 2).join(', ') || 'any';
      pills.push({ x: W / 2, y: (y1 + y2) / 2, w: Math.max(46, txt.length * 6.8 + 14), h: 20, text: txt, color });
    }
  });

  const drawBars = (ids, map, x, align) => {
    ids.forEach((id) => {
      const m = map[id];
      const nd = nodeOf(id);
      const col = nodeColor(nd, tok);
      const isF = focusId === id;
      const lbl = labelOf(id);
      html += `<g class="topo-node" data-node-id="${escHtml(id)}" tabindex="0" role="button" aria-label="${escHtml(lbl)}" style="cursor:pointer">
        <rect x="${x - barW / 2}" y="${m.y}" width="${barW}" height="${m.h}" rx="4" fill="${col}" fill-opacity="${isF ? 1 : 0.82}"/>
        <text x="${align === 'left' ? x - 18 : x + 18}" y="${m.y + m.h / 2 + 4}" text-anchor="${align === 'left' ? 'end' : 'start'}" fill="${tok.text}" font-size="12" font-weight="600">${escHtml(lbl)}</text>
      </g>`;
    });
  };
  drawBars(srcIds, srcMap, leftX, 'left');
  drawBars(dstIds, dstMap, rightX, 'right');

  resolveLabelCollisions(pills, [], W, H);
  pills.forEach((lp) => {
    html += `<g transform="translate(${lp.x.toFixed(1)},${lp.y.toFixed(1)})" pointer-events="none">
      <rect x="${-lp.w / 2}" y="-10" width="${lp.w}" height="20" rx="5" fill="${tok.nodeBg}" stroke="${lp.color}" stroke-width="1"/>
      <text class="svg-mono" y="3.5" text-anchor="middle" fill="${tok.text}" font-size="9.8" font-family="${escHtml(tok.mono)}">${escHtml(lp.text)}</text>
    </g>`;
  });
  return html;
}

function renderChordLayout(g, edges, hasFocus, focusId, isEdgeFocused, connectedNodes, W, H, tok) {
  const cx = W / 2;
  const cy = H / 2 + 24;
  const R = 238;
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
    const x0 = cx + R * Math.cos(a0);
    const y0 = cy + R * Math.sin(a0);
    const x1 = cx + R * Math.cos(a1);
    const y1 = cy + R * Math.sin(a1);
    const lx = cx + (R + 30) * Math.cos(mid);
    const ly = cy + (R + 30) * Math.sin(mid);
    const anchor = Math.cos(mid) > 0.15 ? 'start' : Math.cos(mid) < -0.15 ? 'end' : 'middle';
    const col = nodeColor(node, tok);
    const op = hasFocus && !connectedNodes.has(node.id) ? 0.25 : 1;

    html += `<g class="topo-node" data-node-id="${escHtml(node.id)}" tabindex="0" role="button" aria-label="${escHtml(node.label)}" opacity="${op}" style="cursor:pointer">
      <path d="M ${x0} ${y0} A ${R} ${R} 0 0 1 ${x1} ${y1}" fill="none" stroke="${col}" stroke-width="${focusId === node.id ? 16 : 11}" stroke-linecap="round"/>
      <text x="${lx}" y="${ly + 4}" text-anchor="${anchor}" fill="${tok.text}" font-size="12" font-weight="600">${escHtml(node.label)}</text>
    </g>`;
  });

  const pills = [];
  edges.forEach((e, idx) => {
    const s = arcs[e.source];
    const t = arcs[e.target];
    if (!s || !t) return;
    const focused = isEdgeFocused(e);
    const color = e.action === 'pass' ? tok.allow : tok.block;
    const op = hasFocus ? (focused ? 0.92 : 0.05) : 0.28;
    const sa = s.mid + ((idx % 3) - 1) * 0.06;
    const ta = t.mid + ((idx % 3) - 1) * 0.06;
    const x1 = cx + (R - 12) * Math.cos(sa);
    const y1 = cy + (R - 12) * Math.sin(sa);
    const x2 = cx + (R - 12) * Math.cos(ta);
    const y2 = cy + (R - 12) * Math.sin(ta);
    html += `<path class="topo-edge" data-edge-id="${escHtml(e.id)}" style="cursor:pointer" d="M ${x1} ${y1} Q ${cx} ${cy} ${x2} ${y2}" fill="none" stroke="${color}" stroke-opacity="${op}" stroke-width="${focused ? 3.2 : 1.7}" ${e.action !== 'pass' ? 'stroke-dasharray="5 4"' : ''}>
      <title>Click to inspect: ${escHtml(s.node.label)} -&gt; ${escHtml(t.node.label)} (${escHtml(e.action)}) | ${escHtml(e.ports.join(', ') || 'any')}</title>
    </path>`;
    if (focused) {
      const txt = e.ports.slice(0, 2).join(', ') || 'any';
      pills.push({ x: (x1 + 2 * cx + x2) / 4, y: (y1 + 2 * cy + y2) / 4, w: Math.max(46, txt.length * 6.8 + 14), h: 20, text: txt, color });
    }
  });

  resolveLabelCollisions(pills, [], W, H);
  pills.forEach((lp) => {
    html += `<g transform="translate(${lp.x.toFixed(1)},${lp.y.toFixed(1)})" pointer-events="none">
      <rect x="${-lp.w / 2}" y="-10" width="${lp.w}" height="20" rx="5" fill="${tok.nodeBg}" stroke="${lp.color}" stroke-width="1"/>
      <text class="svg-mono" y="3.5" text-anchor="middle" fill="${tok.text}" font-size="9.8" font-family="${escHtml(tok.mono)}">${escHtml(lp.text)}</text>
    </g>`;
  });
  return html;
}

function sheetHeaderHtml(title, targetId) {
  return `<div class="sheet-handle">
    <h2 class="insp-title">${escHtml(title)}</h2>
    <button type="button" class="btn btn-icon-sm" data-toggle-side="${escHtml(targetId)}" aria-label="Close inspector">×</button>
  </div>`;
}

function renderTopoInspector(g, edges, focusId, selEdgeId) {
  const el = document.getElementById('topoInspector');
  if (!el) return;
  const labelOf = (id) => g.nodes.find((n) => n.id === id)?.label || id;

  if (selEdgeId) {
    const e = edges.find((x) => x.id === selEdgeId);
    if (e) {
      const rules = typeof findBackingRules === 'function' ? findBackingRules(e.source, e.target, e.action) : [];
      const firstPort = e.ports[0] && /^\d+$/.test(e.ports[0]) ? parseInt(e.ports[0], 10) : 443;
      el.innerHTML = `
        ${sheetHeaderHtml('Flow Inspector', 'topoInspector')}
        <div class="insp-title">
          <h2 class="insp-title-desktop">${escHtml(labelOf(e.source))} → ${escHtml(labelOf(e.target))}</h2>
          <span class="badge b-${escHtml(e.action)}">${escHtml(e.action)}</span>
        </div>
        <div class="text-muted" style="font-size:11.5px;">Ports: ${e.ports.map((p) => `<span class="chip">${escHtml(p)}</span>`).join('') || '<span class="chip">any</span>'}</div>
        <button type="button" class="btn btn-primary" data-sim-src="${escHtml(e.source)}" data-sim-dst="${escHtml(e.target)}" data-sim-port="${firstPort}">Simulate This Flow →</button>
        <div>
          <h3 class="insp-sec">Backing Rules (${rules.length})</h3>
          ${
            rules
              .map(
                (r) => `
            <button type="button" class="flow-row flow-row-btn" data-jump-rule="${escHtml(r.id)}">
              <div style="display:flex; justify-content:space-between; margin-bottom:3px; gap:6px;">
                <span class="mono" style="font-weight:600;">#${escHtml(r.order)} ${r.floating ? '(FLT)' : escHtml(r.interface)}</span>
                <span class="badge b-${escHtml(r.action)}">${escHtml(r.action)}</span>
              </div>
              <div class="mono text-accent" style="font-size:11px;">${escHtml(r.src)} → ${escHtml(r.dst)}${r.dst_port ? ':' + escHtml(r.dst_port) : ''}</div>
              <div class="text-muted" style="font-size:11px; margin-top:2px;">${escHtml(r.description || '-')}</div>
            </button>`,
              )
              .join('') || '<div class="text-muted" style="font-size:12px;">No direct rules matched.</div>'
          }
        </div>`;
      return;
    }
  }

  if (!focusId) {
    const passCount = edges.filter((e) => e.action === 'pass').length;
    const blockCount = edges.filter((e) => e.action !== 'pass').length;
    el.innerHTML = `
      ${sheetHeaderHtml('Topology Overview', 'topoInspector')}
      <div class="insp-title"><h2 class="insp-title-desktop">Topology Overview</h2><span class="chip">${g.nodes.length} zones</span></div>
      <div class="text-secondary" style="font-size:12px;">Layout: <strong class="text-accent mono" style="text-transform:uppercase; font-weight:600;">${escHtml(TOPO_STATE.layout)}</strong>. Hover or click any zone card, click its <strong style="font-weight:600;">rules ↗</strong> pill, or click a flow edge.</div>
      <div class="flow-row"><span class="text-allow mono" style="font-weight:600;">${passCount}</span> explicit allow flows</div>
      <div class="flow-row"><span class="text-block mono" style="font-weight:600;">${blockCount}</span> explicit block flows</div>
      <div class="text-muted" style="font-size:11.5px;">Scroll zooms toward your cursor. Drag background to pan. Double-click to fit.</div>
    `;
    return;
  }

  const node = g.nodes.find((n) => n.id === focusId);
  const outEdges = edges.filter((e) => e.source === focusId);
  const inEdges = edges.filter((e) => e.target === focusId);

  const fmtRows = (list, dir) =>
    list.length
      ? list
          .map((e) => {
            const fp = e.ports[0] && /^\d+$/.test(e.ports[0]) ? parseInt(e.ports[0], 10) : 443;
            return `
    <div class="flow-row">
      <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:4px; gap:6px;">
        <button type="button" class="btn-ghost" style="padding:0; border:none; color:var(--text); font-weight:600; cursor:pointer; font-size:12px; text-align:left;" data-select-edge="${escHtml(e.id)}">${dir === 'out' ? '→ ' + escHtml(labelOf(e.target)) : '← ' + escHtml(labelOf(e.source))}</button>
        <span class="badge b-${escHtml(e.action)}">${escHtml(e.action)}</span>
      </div>
      <div style="display:flex; justify-content:space-between; align-items:center; gap:6px; flex-wrap:wrap;">
        <div>${e.ports.map((p) => `<span class="chip">${escHtml(p)}</span>`).join('') || '<span class="chip">any</span>'}</div>
        <button type="button" class="btn btn-sm" data-sim-src="${escHtml(e.source)}" data-sim-dst="${escHtml(e.target)}" data-sim-port="${fp}">Test</button>
      </div>
    </div>`;
          })
          .join('')
      : '<div class="text-muted" style="font-size:12px; margin-bottom:8px;">None</div>';

  el.innerHTML = `
    ${sheetHeaderHtml('Zone Inspector', 'topoInspector')}
    <div class="insp-title">
      <h2 class="insp-title-desktop">${escHtml(node ? node.label : focusId)}</h2>
      ${TOPO_STATE.locked ? '<span class="chip text-accent">LOCKED</span>' : '<span class="chip">PREVIEW</span>'}
    </div>
    <div class="mono text-muted" style="font-size:11.5px;">${escHtml(node?.cidr || node?.device || '')} · ${node?.rule_count || 0} rules</div>
    <div><h3 class="insp-sec">Outbound Flows (${outEdges.length})</h3>${fmtRows(outEdges, 'out')}</div>
    <div><h3 class="insp-sec">Inbound Flows (${inEdges.length})</h3>${fmtRows(inEdges, 'in')}</div>
    ${focusId !== 'any' ? `<button type="button" class="btn btn-primary" data-filter-node="${escHtml(focusId)}">Inspect ${escHtml(node?.label || focusId)} Rules</button>` : ''}
  `;
}
