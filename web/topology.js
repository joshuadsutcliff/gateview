// Gateview Multi-Topology Interactive Renderer
// 11 Layouts, Port Spreading (edgeports), Sugiyama Barycenter Ordering, Staggered Outer Corridors,
// Deterministic Overlap Resolution, Collapsible Semantic Tiers, Multi-View Projections,
// Editable .drawio (mxGraph XML) Export, and Deterministic routeScore() Harness.
// Zero external dependencies, Zero inline handlers, CSP-safe, XSS-safe.

function escHtml(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function escXml(s) {
  return String(s ?? '')
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F]/g, '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;')
    .replace(/\r/g, '&#13;')
    .replace(/\n/g, '&#10;');
}

const TIER_DEFS = [
  { id: 'wan_edge', label: 'WAN / Edge', side: 'left', order: 0 },
  { id: 'vpn', label: 'VPN', side: 'left', order: 1 },
  { id: 'dmz', label: 'DMZ / Untrusted', side: 'left', order: 2 },
  { id: 'user_vlans', label: 'User VLANs', side: 'right', order: 3 },
  { id: 'app_data', label: 'App / Data Tier', side: 'right', order: 4 },
  { id: 'mgmt', label: 'Mgmt', side: 'right', order: 5 },
];
const TIER_BY_ID = Object.fromEntries(TIER_DEFS.map((t) => [t.id, t]));
const LEFT_KINDS = new Set(['external', 'wan', 'vpn', 'untrusted']);

const TOPO_STATE = {
  layout: (function () {
    try {
      return localStorage.getItem('gateview.topo.layout') || 'layered';
    } catch (e) {
      return 'layered';
    }
  })(),
  view: 'all', // 'all' | 'reachability' | 'violations' | 'blast'
  action: 'all', // 'all' | 'pass' | 'block'
  dir: 'both', // 'both' | 'out' | 'in'
  grouped: false,
  expandedTiers: new Set(),
  animateFlow: false,
  trafficOverlay: false,
  locked: null,
  hover: null,
  selectedEdgeId: null,
  lastGraphKey: null,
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
  lastRenderStats: null,
};

function topoTokens() {
  return window.getThemeTokens();
}

function isReducedMotion() {
  return !!(window.reducedMotionMql && window.reducedMotionMql.matches);
}

function graphKeyFor(g) {
  if (!g || !Array.isArray(g.nodes)) return '';
  const snapId = window.BUNDLE?.snapshot_id ?? '';
  const host = window.BUNDLE?.snapshot?.hostname || '';
  const nIds = g.nodes.map((n) => n.id).sort().join(',');
  const eIds = (g.edges || []).map((e) => e.id).sort().join(',');
  return `${snapId}|${host}|${g.nodes.length}|${(g.edges || []).length}|${nIds}|${eIds}`;
}

function ensureTopoDefaults(g) {
  if (!g) return;
  const key = graphKeyFor(g);
  if (key === TOPO_STATE.lastGraphKey) return;
  TOPO_STATE.lastGraphKey = key;
  TOPO_STATE.locked = null;
  TOPO_STATE.hover = null;
  TOPO_STATE.selectedEdgeId = null;
  TOPO_STATE.grouped = g.nodes.length >= 12;
  TOPO_STATE.expandedTiers = new Set();
  TOPO_STATE.view = (g.edges || []).length > 40 ? 'reachability' : 'all';
  TOPO_STATE.action = 'all';
  syncTopoToolbarUI();
}

function syncTopoToolbarUI() {
  const layoutSel = document.getElementById('topoLayoutSelect');
  if (layoutSel) layoutSel.value = TOPO_STATE.layout;
  const viewSel = document.getElementById('topoViewSelect');
  if (viewSel) viewSel.value = TOPO_STATE.view;

  document.querySelectorAll('#actionFilterGroup .pill').forEach((p) => {
    const mode = p.getAttribute('data-topo-action');
    const active = mode === TOPO_STATE.action;
    p.classList.toggle('active', active);
    p.setAttribute('aria-pressed', active ? 'true' : 'false');
  });
  document.querySelectorAll('#dirFilterGroup .pill').forEach((p) => {
    const mode = p.getAttribute('data-topo-dir');
    const active = mode === TOPO_STATE.dir;
    p.classList.toggle('active', active);
    p.setAttribute('aria-pressed', active ? 'true' : 'false');
  });

  const grpBtn = document.getElementById('btnTopoGroup');
  if (grpBtn) {
    grpBtn.classList.toggle('active', TOPO_STATE.grouped);
    grpBtn.setAttribute('aria-pressed', TOPO_STATE.grouped ? 'true' : 'false');
    grpBtn.textContent = TOPO_STATE.grouped ? 'Tiers: On' : 'Tiers: Off';
  }
  const expBtn = document.getElementById('btnTopoExpandAll');
  if (expBtn) {
    expBtn.classList.toggle('hidden', !TOPO_STATE.grouped);
    const presentTiers = window.BUNDLE?.graph?.nodes
      ? [...new Set(window.BUNDLE.graph.nodes.map((n) => nodeTierId(n)))]
      : TIER_DEFS.map((t) => t.id);
    const allOpen = presentTiers.length > 0 && presentTiers.every((tid) => TOPO_STATE.expandedTiers.has(tid));
    const flipToCollapse = TOPO_STATE.layout === 'layered' ? allOpen : TOPO_STATE.expandedTiers.size > 0;
    expBtn.textContent = flipToCollapse ? 'Collapse All' : 'Expand All';
    expBtn.setAttribute('aria-pressed', flipToCollapse ? 'true' : 'false');
  }
  const flowBtn = document.getElementById('btnTopoFlow');
  if (flowBtn) {
    const rm = isReducedMotion();
    const active = TOPO_STATE.animateFlow && !rm;
    flowBtn.classList.toggle('active', active);
    flowBtn.setAttribute('aria-pressed', active ? 'true' : 'false');
    flowBtn.disabled = rm;
    flowBtn.title = rm
      ? 'Disabled by prefers-reduced-motion'
      : 'Animate focused paths only (zero idle CPU)';
  }
  const trafBtn = document.getElementById('btnTopoTraffic');
  if (trafBtn) {
    trafBtn.classList.toggle('active', TOPO_STATE.trafficOverlay);
    trafBtn.setAttribute('aria-pressed', TOPO_STATE.trafficOverlay ? 'true' : 'false');
    trafBtn.textContent = TOPO_STATE.trafficOverlay ? 'Traffic / Decay: On' : 'Traffic / Decay';
  }
  const decayLegend = document.getElementById('topoDecayLegend');
  if (decayLegend) {
    decayLegend.classList.toggle('hidden', !TOPO_STATE.trafficOverlay);
  }
}

function initTopoControls() {
  syncTopoToolbarUI();

  const viewSel = document.getElementById('topoViewSelect');
  if (viewSel && !viewSel.dataset.bound) {
    viewSel.dataset.bound = '1';
    viewSel.addEventListener('change', (ev) => setTopoView(ev.target.value));
  }
  const grpBtn = document.getElementById('btnTopoGroup');
  if (grpBtn && !grpBtn.dataset.bound) {
    grpBtn.dataset.bound = '1';
    grpBtn.addEventListener('click', () => setTopoGrouped(!TOPO_STATE.grouped));
  }
  const expBtn = document.getElementById('btnTopoExpandAll');
  if (expBtn && !expBtn.dataset.bound) {
    expBtn.dataset.bound = '1';
    expBtn.addEventListener('click', () => toggleExpandAllTiers());
  }
  const flowBtn = document.getElementById('btnTopoFlow');
  if (flowBtn && !flowBtn.dataset.bound) {
    flowBtn.dataset.bound = '1';
    flowBtn.addEventListener('click', () => setTopoAnimateFlow(!TOPO_STATE.animateFlow));
  }
  const trafBtn = document.getElementById('btnTopoTraffic');
  if (trafBtn && !trafBtn.dataset.bound) {
    trafBtn.dataset.bound = '1';
    trafBtn.addEventListener('click', () => setTopoTrafficOverlay(!TOPO_STATE.trafficOverlay));
  }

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
    const newZoom = Math.max(0.35, Math.min(3.5, oldZoom * factor));
    TOPO_STATE.panX = mx - ((mx - TOPO_STATE.panX) / oldZoom) * newZoom;
    TOPO_STATE.panY = my - ((my - TOPO_STATE.panY) / oldZoom) * newZoom;
    TOPO_STATE.zoom = newZoom;
    applyTopoTransform();
  }, { passive: false });

  svg.addEventListener('dblclick', (ev) => {
    if (ev.target.closest('.topo-node') || ev.target.closest('.topo-edge') || ev.target.closest('[data-tier-toggle]')) return;
    fitTopoView();
  });

  svg.addEventListener('mousedown', (ev) => {
    if (ev.button !== 0 || ev.target.closest('.topo-node') || ev.target.closest('.topo-edge') || ev.target.closest('[data-tier-toggle]')) return;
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

  document.addEventListener('visibilitychange', () => {
    svg.classList.toggle('topo-page-hidden', !!document.hidden);
  });

  if (window.reducedMotionMql && !svg.dataset.rmBound) {
    svg.dataset.rmBound = '1';
    const onRmChange = () => {
      syncTopoToolbarUI();
      if (window.BUNDLE) renderTopology(window.BUNDLE.graph);
    };
    if (typeof window.reducedMotionMql.addEventListener === 'function') {
      window.reducedMotionMql.addEventListener('change', onRmChange);
    } else if (typeof window.reducedMotionMql.addListener === 'function') {
      window.reducedMotionMql.addListener(onRmChange);
    }
  }

  // Delegated click handler for tier toggles, popout rule pills, edges, and nodes
  svg.addEventListener('click', (ev) => {
    const tierEl = ev.target.closest('[data-tier-toggle]');
    if (tierEl) {
      ev.stopPropagation();
      toggleTopoTier(tierEl.getAttribute('data-tier-toggle'));
      return;
    }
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

  // Keyboard support for SVG topology nodes and tier headers
  svg.addEventListener('keydown', (ev) => {
    if (ev.key !== 'Enter' && ev.key !== ' ') return;
    const tierEl = ev.target.closest('[data-tier-toggle]');
    if (tierEl) {
      ev.preventDefault();
      toggleTopoTier(tierEl.getAttribute('data-tier-toggle'));
      return;
    }
    const nodeEl = ev.target.closest('[data-node-id]');
    if (!nodeEl) return;
    ev.preventDefault();
    toggleTopoNode(nodeEl.getAttribute('data-node-id'));
  });

  // Anti-flicker delegated hover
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
  const newZoom = Math.max(0.35, Math.min(3.5, oldZoom * factor));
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

function setTopoView(view) {
  if (window.BUNDLE?.graph) TOPO_STATE.lastGraphKey = graphKeyFor(window.BUNDLE.graph);
  TOPO_STATE.view = view;
  TOPO_STATE.selectedEdgeId = null;
  if (view === 'reachability') TOPO_STATE.action = 'all';
  syncTopoToolbarUI();
  if (window.BUNDLE) renderTopology(window.BUNDLE.graph);
}

function setTopoGrouped(grouped) {
  if (window.BUNDLE?.graph) TOPO_STATE.lastGraphKey = graphKeyFor(window.BUNDLE.graph);
  TOPO_STATE.grouped = !!grouped;
  TOPO_STATE.locked = null;
  TOPO_STATE.hover = null;
  TOPO_STATE.selectedEdgeId = null;
  fitTopoView();
  syncTopoToolbarUI();
  if (window.BUNDLE) renderTopology(window.BUNDLE.graph);
}

function toggleTopoTier(tierId) {
  if (!tierId) return;
  if (window.BUNDLE?.graph) TOPO_STATE.lastGraphKey = graphKeyFor(window.BUNDLE.graph);
  if (!TOPO_STATE.grouped) TOPO_STATE.grouped = true;
  if (TOPO_STATE.expandedTiers.has(tierId)) {
    TOPO_STATE.expandedTiers.delete(tierId);
  } else {
    TOPO_STATE.expandedTiers.add(tierId);
  }
  TOPO_STATE.hover = null;
  TOPO_STATE.selectedEdgeId = null;
  if (TOPO_STATE.locked === `tier:${tierId}`) TOPO_STATE.locked = null;
  fitTopoView();
  syncTopoToolbarUI();
  if (window.BUNDLE) renderTopology(window.BUNDLE.graph);
}

function toggleExpandAllTiers() {
  if (window.BUNDLE?.graph) TOPO_STATE.lastGraphKey = graphKeyFor(window.BUNDLE.graph);
  const presentTiers = window.BUNDLE?.graph?.nodes
    ? [...new Set(window.BUNDLE.graph.nodes.map((n) => nodeTierId(n)))]
    : TIER_DEFS.map((t) => t.id);
  const allOpen = presentTiers.length > 0 && presentTiers.every((tid) => TOPO_STATE.expandedTiers.has(tid));
  const shouldCollapse = TOPO_STATE.layout === 'layered' ? allOpen : TOPO_STATE.expandedTiers.size > 0;
  if (shouldCollapse) {
    TOPO_STATE.expandedTiers = new Set();
  } else {
    TOPO_STATE.expandedTiers = new Set(TIER_DEFS.map((t) => t.id));
  }
  TOPO_STATE.hover = null;
  TOPO_STATE.selectedEdgeId = null;
  fitTopoView();
  syncTopoToolbarUI();
  if (window.BUNDLE) renderTopology(window.BUNDLE.graph);
}

function setTopoAnimateFlow(enabled) {
  TOPO_STATE.animateFlow = !!enabled;
  syncTopoToolbarUI();
  if (window.BUNDLE) renderTopology(window.BUNDLE.graph);
}

function setTopoTrafficOverlay(enabled) {
  TOPO_STATE.trafficOverlay = !!enabled;
  syncTopoToolbarUI();
  if (window.BUNDLE) renderTopology(window.BUNDLE.graph);
}

function setTopoFilter(mode) {
  if (window.BUNDLE?.graph) TOPO_STATE.lastGraphKey = graphKeyFor(window.BUNDLE.graph);
  TOPO_STATE.action = mode;
  if ((mode === 'all' || mode === 'block') && TOPO_STATE.view === 'reachability') {
    TOPO_STATE.view = 'all';
  }
  syncTopoToolbarUI();
  if (window.BUNDLE) renderTopology(window.BUNDLE.graph);
}

function setTopoDir(dir) {
  TOPO_STATE.dir = dir;
  syncTopoToolbarUI();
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
  if (id && id.startsWith('tier:')) {
    toggleTopoTier(id.slice(5));
    return;
  }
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
  clone.querySelectorAll('.topo-edge-flow').forEach((el) => el.remove());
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

// ---- Semantic Classification & Tier Helpers ----

function nodeTierId(node) {
  if (node.isTierSummary && node.tierId) return node.tierId;
  const lbl = `${node.id || ''} ${node.label || ''} ${node.device || ''}`.toLowerCase();
  if (node.kind === 'wan' || node.kind === 'external') return 'wan_edge';
  if (node.kind === 'vpn' || /\bwg\d|\bovpn|ipsec/.test(lbl)) return 'vpn';
  if (node.kind === 'untrusted' || /(dmz|guest|iot|untrust|public)/.test(lbl)) return 'dmz';
  if (/(mgmt|oob|admin|bmc|ipmi|idrac|ilo)/.test(lbl)) return 'mgmt';
  if (/(server|storage|san|nas|media|\bdb\b|database|sql|app_|prod|infra|k8s|docker|vm_)/.test(lbl)) return 'app_data';
  return 'user_vlans';
}

function tierColor(tierId, tok) {
  if (tierId === 'wan_edge') return tok.warn;
  if (tierId === 'vpn' || tierId === 'dmz') return tok.vpn;
  if (tierId === 'mgmt') return tok.accent;
  return tok.cobalt;
}

function nodeColor(node, tok) {
  if (node.isTierSummary) return tierColor(node.tierId, tok);
  if (node.kind === 'wan') return tok.warn;
  if (node.kind === 'external' || node.kind === 'vpn' || node.kind === 'untrusted') return tok.vpn;
  if (nodeTierId(node) === 'mgmt') return tok.accent;
  return tok.cobalt;
}

function trustTier(node) {
  const tid = nodeTierId(node);
  if (tid === 'mgmt') return 0;
  if (tid === 'app_data') return 1;
  if (tid === 'user_vlans' || tid === 'vpn') return 2;
  return 3;
}

function buildActiveGraph(g, grouped, expandedTiers) {
  const rawNodes = g.nodes || [];
  const rawEdges = g.edges || [];
  if (!grouped) {
    return {
      nodes: rawNodes,
      edges: rawEdges,
      tierMap: new Map(),
      intraCounts: new Map(),
      nodeToActive: new Map(rawNodes.map((n) => [n.id, n.id])),
    };
  }

  const byTier = new Map();
  TIER_DEFS.forEach((td) => byTier.set(td.id, []));
  rawNodes.forEach((n) => {
    const tid = nodeTierId(n);
    if (!byTier.has(tid)) byTier.set(tid, []);
    byTier.get(tid).push(n);
  });

  const nodes = [];
  const nodeToActive = new Map();
  const intraCounts = new Map();

  TIER_DEFS.forEach((td) => {
    const members = byTier.get(td.id) || [];
    if (!members.length) return;
    if (expandedTiers.has(td.id)) {
      members.forEach((m) => {
        nodes.push(Object.assign({}, m, { tierId: td.id }));
        nodeToActive.set(m.id, m.id);
      });
    } else {
      const tid = `tier:${td.id}`;
      const rules = members.reduce((acc, m) => acc + (m.rule_count || 0), 0);
      const pkts = members.reduce((acc, m) => acc + (m.packets || 0), 0);
      const kind = td.id === 'wan_edge' ? 'wan' : td.id === 'vpn' ? 'vpn' : td.id === 'dmz' ? 'untrusted' : 'vlan';
      const cidrs = members.map((m) => m.cidr || m.device).filter(Boolean);
      const cidrSummary = cidrs.length <= 1 ? (cidrs[0] || '') : `${members.length} zones · ${rules} rules`;
      nodes.push({
        id: tid,
        tierId: td.id,
        isTierSummary: true,
        label: td.label,
        device: `${members.length} zones`,
        cidr: cidrSummary,
        kind,
        rule_count: rules,
        packets: pkts,
        memberIds: members.map((m) => m.id),
        memberLabels: members.map((m) => m.label),
      });
      members.forEach((m) => nodeToActive.set(m.id, tid));
    }
  });

  const edgeAcc = new Map();
  rawEdges.forEach((e) => {
    const src = nodeToActive.get(e.source);
    const dst = nodeToActive.get(e.target);
    if (!src || !dst) return;
    if (src === dst && src.startsWith('tier:')) {
      intraCounts.set(src, (intraCounts.get(src) || 0) + 1);
      return;
    }
    if (src === dst) return;
    const key = `${src}->${dst}:${e.action}`;
    if (!edgeAcc.has(key)) {
      edgeAcc.set(key, {
        id: key,
        source: src,
        target: dst,
        action: e.action,
        portsSet: new Set(),
        rule_count: 0,
        packets: 0,
        bytes: 0,
        has_stats: false,
        active_rules: 0,
        zero_hit_rules: 0,
        max_decay_days: null,
        memberEdgeIds: [],
        aggregated: src.startsWith('tier:') || dst.startsWith('tier:'),
      });
    }
    const acc = edgeAcc.get(key);
    (e.ports || []).forEach((p) => acc.portsSet.add(p));
    acc.rule_count += e.rule_count || 0;
    acc.packets += e.packets || 0;
    acc.bytes += e.bytes || 0;
    if (e.has_stats) acc.has_stats = true;
    acc.active_rules += e.active_rules || 0;
    acc.zero_hit_rules += e.zero_hit_rules || 0;
    if (e.max_decay_days != null) {
      acc.max_decay_days = acc.max_decay_days == null ? e.max_decay_days : Math.max(acc.max_decay_days, e.max_decay_days);
    }
    acc.memberEdgeIds.push(e.id);
  });

  const edges = [...edgeAcc.values()]
    .map((a) => ({
      id: a.id,
      source: a.source,
      target: a.target,
      action: a.action,
      ports: [...a.portsSet].sort().slice(0, 4),
      rule_count: a.rule_count,
      packets: a.packets,
      bytes: a.bytes,
      has_stats: a.has_stats,
      active_rules: a.active_rules,
      zero_hit_rules: a.zero_hit_rules,
      max_decay_days: a.max_decay_days,
      all_zero_hit: a.has_stats && a.rule_count > 0 && a.zero_hit_rules === a.rule_count && a.packets === 0,
      aggregated: a.aggregated,
      memberEdgeIds: a.memberEdgeIds,
    }))
    .sort((a, b) => a.id.localeCompare(b.id));

  return { nodes, edges, tierMap: byTier, intraCounts, nodeToActive };
}

// ---- Semantic Analysis: Trust Violations & Blast Radius ----

function buildMatrixStatusMap(matrix) {
  const map = new Map();
  if (matrix && Array.isArray(matrix.cells)) {
    matrix.cells.forEach((c) => {
      map.set(`${c.src_zone.toLowerCase()}->${c.dst_zone.toLowerCase()}`, c.status);
    });
  }
  return map;
}

function edgePairFromId(eid) {
  const s = String(eid || '');
  const idx = s.lastIndexOf(':');
  return idx > 0 ? s.slice(0, idx) : s;
}

function isPassEdgeShadowed(e, matrixStatus) {
  if (!matrixStatus || !matrixStatus.size || e.action !== 'pass') return false;
  if (!e.aggregated) {
    return matrixStatus.get(`${e.source.toLowerCase()}->${e.target.toLowerCase()}`) === 'blocked';
  }
  if (Array.isArray(e.memberEdgeIds) && e.memberEdgeIds.length) {
    return e.memberEdgeIds.every((mid) => matrixStatus.get(edgePairFromId(mid).toLowerCase()) === 'blocked');
  }
  return false;
}

function classifyViolation(e, nodeById, matrixStatus) {
  if (e.action !== 'pass') return null;
  if (isPassEdgeShadowed(e, matrixStatus)) return null;
  const src = nodeById.get(e.source);
  const dst = nodeById.get(e.target);
  if (!src || !dst) return null;
  const st = trustTier(src);
  const dt = trustTier(dst);
  const isBroad = (e.ports || []).some((p) => p === 'any' || p === 'all');
  const isUntrustedToInternal = st >= 3 && dt <= 2 && dst.id !== 'any' && dst.tierId !== 'wan_edge';
  if (st > dt) {
    const gap = st - dt;
    const sev = (st >= 3 && dt === 0) || (src.kind === 'wan' || src.kind === 'external') && dt <= 2
      ? 'critical'
      : gap >= 2 || isBroad
        ? 'high'
        : 'medium';
    return { severity: sev, reason: `T${st}→T${dt} inward pierce` };
  }
  if (isUntrustedToInternal && isBroad) {
    return { severity: 'high', reason: 'Broad untrusted allow' };
  }
  return null;
}

function computeBlastRadius(startId, ag, matrix) {
  const result = {
    sourceId: startId || null,
    hops: new Map(),
    reachEdges: new Set(),
    partialEdges: new Set(),
    stoppedEdges: new Set(),
  };
  if (!startId) return result;
  const nodeById = new Map(ag.nodes.map((n) => [n.id, n]));
  if (!nodeById.has(startId)) return result;

  const matrixStatus = buildMatrixStatusMap(matrix);

  const outPass = new Map();
  const outBlock = new Map();
  ag.edges.forEach((e) => {
    if (e.action === 'pass') {
      if (!outPass.has(e.source)) outPass.set(e.source, []);
      outPass.get(e.source).push(e);
    } else {
      if (!outBlock.has(e.source)) outBlock.set(e.source, []);
      outBlock.get(e.source).push(e);
    }
  });

  result.hops.set(startId, 0);
  const queue = [startId];
  while (queue.length) {
    const u = queue.shift();
    const uNode = nodeById.get(u);
    const hop = result.hops.get(u);

    // Explicit block boundaries stopping lateral movement out of u
    (outBlock.get(u) || []).forEach((be) => {
      result.stoppedEdges.add(be.id);
    });

    // Do not transit back through Internet/Any or WAN edge into unrelated internal zones
    if (
      u !== startId &&
      (u === 'any' ||
        (uNode &&
          (uNode.kind === 'wan' ||
            uNode.kind === 'external' ||
            (uNode.isTierSummary && uNode.tierId === 'wan_edge'))))
    ) {
      continue;
    }

    (outPass.get(u) || []).forEach((pe) => {
      if (isPassEdgeShadowed(pe, matrixStatus)) {
        result.stoppedEdges.add(pe.id);
        return;
      }
      const mStat = !pe.aggregated ? matrixStatus.get(`${pe.source.toLowerCase()}->${pe.target.toLowerCase()}`) : null;
      if (mStat === 'allowpartial' && (outBlock.get(u) || []).some((b) => b.target === pe.target)) {
        result.partialEdges.add(pe.id);
      }
      result.reachEdges.add(pe.id);
      if (!result.hops.has(pe.target)) {
        result.hops.set(pe.target, hop + 1);
        queue.push(pe.target);
      }
    });
  }
  return result;
}

// ---- Sugiyama Barycenter Ordering for Layered Layout ----

function countCrossSideCrossings(leftList, rightList, edges) {
  const lIdx = new Map(leftList.map((n, i) => [n.id, i]));
  const rIdx = new Map(rightList.map((n, i) => [n.id, i]));
  const segs = [];
  edges.forEach((e) => {
    const aL = lIdx.has(e.source);
    const aR = rIdx.has(e.source);
    const bL = lIdx.has(e.target);
    const bR = rIdx.has(e.target);
    if (aL && bR) segs.push([lIdx.get(e.source), rIdx.get(e.target)]);
    else if (aR && bL) segs.push([lIdx.get(e.target), rIdx.get(e.source)]);
  });
  let cross = 0;
  for (let i = 0; i < segs.length; i++) {
    for (let j = i + 1; j < segs.length; j++) {
      const d1 = segs[i][0] - segs[j][0];
      const d2 = segs[i][1] - segs[j][1];
      if ((d1 < 0 && d2 > 0) || (d1 > 0 && d2 < 0)) cross++;
    }
  }
  return cross;
}

function orderByBarycenter(list, oppIndexMap, adj) {
  const origIdx = new Map(list.map((n, i) => [n.id, i]));
  return [...list].sort((a, b) => {
    const na = (adj.get(a.id) || []).filter((id) => oppIndexMap.has(id));
    const nb = (adj.get(b.id) || []).filter((id) => oppIndexMap.has(id));
    const ba = na.length ? na.reduce((s, id) => s + oppIndexMap.get(id), 0) / na.length : origIdx.get(a.id);
    const bb = nb.length ? nb.reduce((s, id) => s + oppIndexMap.get(id), 0) / nb.length : origIdx.get(b.id);
    if (Math.abs(ba - bb) > 1e-6) return ba - bb;
    return origIdx.get(a.id) - origIdx.get(b.id);
  });
}

function runSugiyamaOrdering(leftInit, rightInit, edges, groupedByTier) {
  const adj = new Map();
  edges.forEach((e) => {
    if (!adj.has(e.source)) adj.set(e.source, []);
    if (!adj.has(e.target)) adj.set(e.target, []);
    adj.get(e.source).push(e.target);
    adj.get(e.target).push(e.source);
  });

  const groupOrder = (list) => {
    const tiers = new Map();
    list.forEach((n) => {
      const tid = nodeTierId(n);
      if (!tiers.has(tid)) tiers.set(tid, []);
      tiers.get(tid).push(n);
    });
    return TIER_DEFS.filter((t) => tiers.has(t.id)).map((t) => ({ id: t.id, nodes: tiers.get(t.id) }));
  };

  const sortCol = (col, oppList) => {
    const oppIdx = new Map(oppList.map((n, i) => [n.id, i]));
    if (!groupedByTier) return orderByBarycenter(col, oppIdx, adj);
    const groups = groupOrder(col);
    const out = [];
    groups.forEach((gr) => {
      orderByBarycenter(gr.nodes, oppIdx, adj).forEach((n) => out.push(n));
    });
    return out;
  };

  let curL = [...leftInit];
  let curR = [...rightInit];
  let bestL = [...curL];
  let bestR = [...curR];
  let bestCross = countCrossSideCrossings(curL, curR, edges);

  for (let it = 0; it < 12; it++) {
    curR = sortCol(curR, curL);
    let c = countCrossSideCrossings(curL, curR, edges);
    if (c < bestCross) { bestCross = c; bestL = [...curL]; bestR = [...curR]; }
    curL = sortCol(curL, curR);
    c = countCrossSideCrossings(curL, curR, edges);
    if (c < bestCross) { bestCross = c; bestL = [...curL]; bestR = [...curR]; }
    if (bestCross === 0) break;
  }
  return { left: bestL, right: bestR, crossings: bestCross };
}

// ---- Port Assignment (ported from drawio-skill/scripts/edgeports.py) ----

function sideFacingRect(srcCenter, dstCenter) {
  const dx = dstCenter.x - srcCenter.x;
  const dy = dstCenter.y - srcCenter.y;
  if (Math.abs(dx) >= Math.abs(dy)) return dx >= 0 ? 'E' : 'W';
  return dy >= 0 ? 'S' : 'N';
}

function assignEdgePorts(layout, pos, edges, nodeW, nodeH) {
  const groups = new Map();
  const addEnd = (edge, end, meId, peerId, side) => {
    const peer = pos[peerId];
    if (!peer) return;
    const key = `${meId}|${side}`;
    if (!groups.has(key)) groups.set(key, { nodeId: meId, side, ends: [] });
    groups.get(key).ends.push({ edge, end, peer });
  };

  edges.forEach((e) => {
    const p1 = pos[e.source];
    const p2 = pos[e.target];
    if (!p1 || !p2) return;
    let sSide;
    let tSide;
    if (layout === 'layered') {
      if (p1.side !== p2.side) {
        sSide = p1.side === 'left' ? 'E' : 'W';
        tSide = p2.side === 'left' ? 'E' : 'W';
      } else {
        sSide = p1.side === 'left' ? 'W' : 'E';
        tSide = sSide;
      }
    } else if (layout === 'bus') {
      sSide = p1.side === 'top' ? 'S' : 'N';
      tSide = p2.side === 'top' ? 'S' : 'N';
    } else {
      sSide = sideFacingRect(p1, p2);
      tSide = sideFacingRect(p2, p1);
    }
    addEnd(e, 'source', e.source, e.target, sSide);
    addEnd(e, 'target', e.target, e.source, tSide);
  });

  const ports = new Map();
  for (const { nodeId, side, ends } of groups.values()) {
    const alongX = side === 'N' || side === 'S';
    const fixed = side === 'N' || side === 'W' ? 0.0 : 1.0;
    const p = pos[nodeId];
    ends.sort((a, b) => {
      const pa = alongX ? a.peer.x : a.peer.y;
      const pb = alongX ? b.peer.x : b.peer.y;
      if (Math.abs(pa - pb) > 1e-6) return pa - pb;
      const sa = alongX ? a.peer.y : a.peer.x;
      const sb = alongX ? b.peer.y : b.peer.x;
      if (Math.abs(sa - sb) > 1e-6) return sa - sb;
      if (a.edge.action !== b.edge.action) return a.edge.action === 'pass' ? -1 : 1;
      if (a.end !== b.end) return a.end === 'source' ? -1 : 1;
      return a.edge.id.localeCompare(b.edge.id);
    });

    const k = ends.length;
    const edgePad = Math.min(0.11, 1 / (k + 1));
    ends.forEach((item, i) => {
      // Keep ports evenly spaced and away from rounded corners (rx=8)
      const slot = k === 1 ? 0.5 : edgePad + (i / (k - 1)) * (1 - 2 * edgePad);
      const px = alongX ? slot : fixed;
      const py = alongX ? fixed : slot;
      const x = p.x - nodeW / 2 + px * nodeW;
      const y = p.y - nodeH / 2 + py * nodeH;
      ports.set(`${item.edge.id}|${item.end}`, { x, y, px, py, side });
    });
  }
  return ports;
}

// ---- Interval-Graph Corridor Packing for Same-Side Hairpins ----

function assignCorridorLanes(edges, pos, ports, sideName, baseGap, laneStep) {
  const items = [];
  edges.forEach((e) => {
    const p1 = pos[e.source];
    const p2 = pos[e.target];
    if (!p1 || !p2 || p1.side !== sideName || p2.side !== sideName) return;
    const sp = ports.get(`${e.id}|source`);
    const tp = ports.get(`${e.id}|target`);
    if (!sp || !tp) return;
    const yMin = Math.min(sp.y, tp.y);
    const yMax = Math.max(sp.y, tp.y);
    items.push({ edge: e, yMin, yMax, span: yMax - yMin });
  });
  // Shorter spans hug the column closer; longer spans wrap cleanly outside.
  items.sort((a, b) => {
    if (Math.abs(a.span - b.span) > 0.5) return a.span - b.span;
    if (Math.abs(a.yMin - b.yMin) > 0.5) return a.yMin - b.yMin;
    return a.edge.id.localeCompare(b.edge.id);
  });

  const tracks = [];
  const laneMap = new Map();
  const yGap = 5;
  items.forEach((it) => {
    let chosen = -1;
    for (let t = 0; t < tracks.length; t++) {
      const conflict = tracks[t].some(([a, b]) => !(it.yMax + yGap < a || it.yMin - yGap > b));
      if (!conflict) { chosen = t; break; }
    }
    if (chosen === -1) {
      chosen = tracks.length;
      tracks.push([]);
    }
    tracks[chosen].push([it.yMin, it.yMax]);
    laneMap.set(it.edge.id, baseGap + chosen * laneStep);
  });
  return { laneMap, maxTrack: tracks.length };
}

function roundedOrthoHairpinPath(x1, y1, x2, y2, tx) {
  const dir = tx < x1 ? -1 : 1;
  const dy = y2 - y1;
  if (Math.abs(dy) < 2) return `M ${x1.toFixed(1)} ${y1.toFixed(1)} L ${tx.toFixed(1)} ${y1.toFixed(1)} L ${x2.toFixed(1)} ${y2.toFixed(1)}`;
  const r = Math.min(7, Math.abs(dy) / 2, Math.abs(tx - x1) / 2, Math.abs(tx - x2) / 2);
  const sy = dy >= 0 ? 1 : -1;
  const p1x = tx - dir * r;
  const p2y = y1 + sy * r;
  const p3y = y2 - sy * r;
  const p4x = tx - dir * r;
  return `M ${x1.toFixed(1)} ${y1.toFixed(1)} L ${p1x.toFixed(1)} ${y1.toFixed(1)} Q ${tx.toFixed(1)} ${y1.toFixed(1)} ${tx.toFixed(1)} ${p2y.toFixed(1)} L ${tx.toFixed(1)} ${p3y.toFixed(1)} Q ${tx.toFixed(1)} ${y2.toFixed(1)} ${p4x.toFixed(1)} ${y2.toFixed(1)} L ${x2.toFixed(1)} ${y2.toFixed(1)}`;
}

// ---- Deterministic Bounding-Box Overlap Resolution ----

function resolveNodeOverlaps(pos, nodeW, nodeH, fixedObstacles, opts = {}) {
  const ids = Object.keys(pos).sort();
  if (!ids.length) return { minX: 0, minY: 0, maxX: 1160, maxY: 680 };
  const padX = opts.padX ?? 24;
  const padY = opts.padY ?? 20;
  const minSepX = nodeW + padX;
  const minSepY = nodeH + padY;
  const iters = opts.iters ?? 200;

  for (let it = 0; it < iters; it++) {
    let moved = false;
    for (let i = 0; i < ids.length; i++) {
      const a = pos[ids[i]];
      for (let j = i + 1; j < ids.length; j++) {
        const b = pos[ids[j]];
        let dx = a.x - b.x;
        let dy = a.y - b.y;
        if (Math.abs(dx) < 1e-4 && Math.abs(dy) < 1e-4) {
          dx = 1;
          dy = 0.5;
        }
        const ox = minSepX - Math.abs(dx);
        const oy = minSepY - Math.abs(dy);
        if (ox > 0 && oy > 0) {
          if (ox <= oy) {
            const push = (ox / 2) + 0.5;
            const s = dx >= 0 ? 1 : -1;
            a.x += s * push;
            b.x -= s * push;
          } else {
            const push = (oy / 2) + 0.5;
            const s = dy >= 0 ? 1 : -1;
            a.y += s * push;
            b.y -= s * push;
          }
          moved = true;
        }
      }
      for (const ob of fixedObstacles) {
        let dx = a.x - ob.x;
        let dy = a.y - ob.y;
        if (Math.abs(dx) < 1e-4 && Math.abs(dy) < 1e-4) {
          dx = 0;
          dy = 1;
        }
        const ox = (nodeW + ob.w) / 2 + 12 - Math.abs(dx);
        const oy = (nodeH + ob.h) / 2 + 12 - Math.abs(dy);
        if (ox > 0 && oy > 0) {
          if (ox <= oy) a.x += (dx >= 0 ? 1 : -1) * (ox + 1);
          else a.y += (dy >= 0 ? 1 : -1) * (oy + 1);
          moved = true;
        }
      }
    }
    if (!moved) break;
  }

  let minX = Infinity;
  let minY = Infinity;
  let maxX = -Infinity;
  let maxY = -Infinity;
  ids.forEach((id) => {
    const p = pos[id];
    minX = Math.min(minX, p.x - nodeW / 2);
    maxX = Math.max(maxX, p.x + nodeW / 2);
    minY = Math.min(minY, p.y - nodeH / 2);
    maxY = Math.max(maxY, p.y + nodeH / 2);
  });
  fixedObstacles.forEach((ob) => {
    minX = Math.min(minX, ob.x - ob.w / 2);
    maxX = Math.max(maxX, ob.x + ob.w / 2);
    minY = Math.min(minY, ob.y - ob.h / 2);
    maxY = Math.max(maxY, ob.y + ob.h / 2);
  });
  return { minX, minY, maxX, maxY };
}

// ---- Focused Pill Placement & Culling (Guaranteed 0 Overlaps) ----

function rectsOverlap(a, b, pad = 0) {
  return (
    a.x - pad < b.x + b.w &&
    b.x - pad < a.x + a.w &&
    a.y - pad < b.y + b.h &&
    b.y - pad < a.y + a.h
  );
}

function placeAndCullPills(candidates, obstacles, W, H, maxPills = 14) {
  if (!candidates.length) return { placed: [], culledCount: 0 };
  const sorted = [...candidates].sort((a, b) => {
    if ((a.priority || 0) !== (b.priority || 0)) return (b.priority || 0) - (a.priority || 0);
    if ((a.ruleCount || 0) !== (b.ruleCount || 0)) return (b.ruleCount || 0) - (a.ruleCount || 0);
    if ((a.packets || 0) !== (b.packets || 0)) return (b.packets || 0) - (a.packets || 0);
    return (a.edgeId || '').localeCompare(b.edgeId || '');
  });

  const obsBoxes = obstacles.map((o) => ({ x: o.x - o.w / 2, y: o.y - o.h / 2, w: o.w, h: o.h }));
  const placed = [];
  const placedBoxes = [];
  let culledCount = 0;

  const minX = 12;
  const maxX = W - 12;
  const minY = 66;
  const maxY = H - 12;

  const offsets = [[0, 0]];
  for (let ring = 1; ring <= 4; ring++) {
    const stepY = 26 * ring;
    const stepX = 36 * ring;
    offsets.push(
      [0, -stepY], [0, stepY],
      [-stepX, 0], [stepX, 0],
      [-stepX, -stepY], [stepX, -stepY],
      [-stepX, stepY], [stepX, stepY],
    );
  }

  for (const cand of sorted) {
    if (placed.length >= maxPills) {
      culledCount++;
      continue;
    }
    let chosen = null;
    for (const [dx, dy] of offsets) {
      const cx = Math.max(minX + cand.w / 2, Math.min(maxX - cand.w / 2, cand.x + dx));
      const cy = Math.max(minY + cand.h / 2, Math.min(maxY - cand.h / 2, cand.y + dy));
      const box = { x: cx - cand.w / 2, y: cy - cand.h / 2, w: cand.w, h: cand.h };
      if (box.x < minX || box.x + box.w > maxX || box.y < minY || box.y + box.h > maxY) continue;
      if (obsBoxes.some((ob) => rectsOverlap(box, ob, 6))) continue;
      if (placedBoxes.some((pb) => rectsOverlap(box, pb, 6))) continue;
      chosen = { cx, cy, box };
      break;
    }
    if (chosen) {
      placed.push(Object.assign({}, cand, { x: chosen.cx, y: chosen.cy }));
      placedBoxes.push(chosen.box);
    } else {
      culledCount++;
    }
  }
  return { placed, culledCount };
}

// ---- Dynamic Canvas & Layout Computation ----

function computeDynamicCanvas(layout, g) {
  const n = (g.nodes || []).length || 1;
  if (layout === 'layered') {
    const leftN = g.nodes.filter((x) => LEFT_KINDS.has(x.kind)).length;
    const rightN = n - leftN;
    const maxCol = Math.max(leftN, rightN, 1);
    return { W: Math.max(1240, n >= 12 ? 1480 : 1240), H: Math.max(700, 190 + maxCol * 84) };
  }
  if (layout === 'bus') {
    const half = Math.ceil(n / 2);
    return { W: Math.max(1180, 220 + half * 206), H: Math.max(700, n >= 12 ? 800 : 700) };
  }
  if (layout === 'ring' || layout === 'star') {
    const scale = Math.max(1, n / 9);
    return { W: Math.round(1180 * scale), H: Math.round(740 * scale) };
  }
  if (layout === 'tree') {
    const maxTier = Math.max(1, n - 2);
    return { W: Math.max(1180, 240 + maxTier * 192), H: 780 };
  }
  if (layout === 'trust') {
    const scale = Math.max(1, n / 8);
    return { W: Math.round(1260 * scale), H: Math.round(820 * scale) };
  }
  if (layout === 'sankey') {
    return { W: 1180, H: Math.max(680, 140 + n * 52) };
  }
  if (layout === 'mesh' || layout === 'force' || layout === 'hybrid') {
    const scale = Math.max(1, Math.sqrt(n / 7));
    return { W: Math.round(1220 * scale), H: Math.round(760 * scale) };
  }
  return { W: 1180, H: 700 };
}

function computeLayout(layout, ag, edges, baseW, baseH, tok, opts = {}) {
  const pos = {};
  const fixedObstacles = [];
  const tierBoxes = [];
  let bgSvg = '';
  let fgBadgeSvg = '';
  let W = baseW;
  let H = baseH;
  const nodeW = 170;
  const nodeH = 66;
  const host = escHtml(window.BUNDLE?.snapshot?.hostname || 'firewall');
  const groupedMode = !!opts.grouped;

  if (layout === 'layered') {
    const leftRaw = ag.nodes.filter((n) => TIER_BY_ID[nodeTierId(n)]?.side === 'left');
    const rightRaw = ag.nodes.filter((n) => !leftRaw.includes(n));
    if (!rightRaw.length && leftRaw.length > 1) rightRaw.push(...leftRaw.splice(Math.ceil(leftRaw.length / 2)));

    const { left, right } = runSugiyamaOrdering(leftRaw, rightRaw, edges, groupedMode);

    // Pre-estimate outer corridor widths so canvas fits every lane cleanly
    const estLeftSame = edges.filter((e) => left.some((n) => n.id === e.source) && left.some((n) => n.id === e.target)).length;
    const estRightSame = edges.filter((e) => right.some((n) => n.id === e.source) && right.some((n) => n.id === e.target)).length;
    const leftMargin = Math.max(140, 80 + Math.min(28, estLeftSame) * 11);
    const rightMargin = Math.max(140, 80 + Math.min(28, estRightSame) * 11);
    const centerGap = ag.nodes.length >= 12 ? 480 : 380;
    W = Math.max(baseW, leftMargin + nodeW + centerGap + nodeW + rightMargin);
    const leftColX = leftMargin + nodeW / 2;
    const rightColX = W - rightMargin - nodeW / 2;

    const placeCol = (list, x, sideName) => {
      let y = 176;
      let prevTier = null;
      list.forEach((n) => {
        const tid = nodeTierId(n);
        if (groupedMode && prevTier && prevTier !== tid && !n.isTierSummary) {
          y += 50; // Space for next tier container header
        }
        pos[n.id] = { x, y: y + nodeH / 2, side: sideName, node: n, tierId: tid };
        y += nodeH + (groupedMode && !n.isTierSummary ? 22 : 24);
        prevTier = tid;
      });
      return y;
    };

    const maxLeftY = placeCol(left, leftColX, 'left');
    const maxRightY = placeCol(right, rightColX, 'right');
    H = Math.max(baseH, maxLeftY + 56, maxRightY + 56);

    // Vertically center the shorter column
    const centerCol = (list) => {
      if (!list.length) return;
      const topY = pos[list[0].id].y - nodeH / 2;
      const botY = pos[list[list.length - 1].id].y + nodeH / 2;
      const targetTop = 176 + Math.max(0, (H - 56 - 176 - (botY - topY)) / 2);
      const shift = targetTop - topY;
      if (Math.abs(shift) > 1 && !groupedMode) {
        list.forEach((n) => { pos[n.id].y += shift; });
      }
    };
    centerCol(left);
    centerCol(right);

    // Compute tier container boxes per (tier, column side) so split columns stay cleanly bounded
    if (groupedMode) {
      const groupedMembers = new Map();
      ag.nodes.forEach((n) => {
        if (n.isTierSummary) return;
        const tid = nodeTierId(n);
        const side = pos[n.id]?.side || TIER_BY_ID[tid]?.side || 'right';
        const gKey = `${tid}|${side}`;
        if (!groupedMembers.has(gKey)) groupedMembers.set(gKey, { tid, side, members: [] });
        groupedMembers.get(gKey).members.push(n);
      });
      TIER_DEFS.forEach((td) => {
        ['left', 'right'].forEach((side) => {
          const entry = groupedMembers.get(`${td.id}|${side}`);
          if (!entry || !entry.members.length) return;
          const members = entry.members;
          let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
          members.forEach((m) => {
            const p = pos[m.id];
            minX = Math.min(minX, p.x - nodeW / 2);
            maxX = Math.max(maxX, p.x + nodeW / 2);
            minY = Math.min(minY, p.y - nodeH / 2);
            maxY = Math.max(maxY, p.y + nodeH / 2);
          });
          tierBoxes.push({
            tierId: td.id,
            label: td.label,
            side,
            count: members.length,
            x: minX - 18,
            y: minY - 40,
            w: (maxX - minX) + 36,
            h: (maxY - minY) + 54,
          });
        });
      });
    }

    const midX = (leftColX + rightColX) / 2;
    bgSvg += `<text x="${leftColX}" y="132" text-anchor="middle" fill="${tok.muted}" font-size="11" font-weight="600" letter-spacing="1.0">EDGE / INGRESS / UNTRUSTED</text>`;
    bgSvg += `<text x="${rightColX}" y="132" text-anchor="middle" fill="${tok.muted}" font-size="11" font-weight="600" letter-spacing="1.0">TRUSTED / CORE ZONES</text>`;
    bgSvg += `<line x1="${midX}" y1="126" x2="${midX}" y2="${H - 32}" stroke="${tok.accent}" stroke-opacity="0.28" stroke-width="1.4" stroke-dasharray="5 5"/>`;
    fgBadgeSvg += `<rect x="${midX - 88}" y="68" width="176" height="46" rx="8" fill="${tok.nodeBg}" stroke="${tok.accent}" stroke-opacity="0.7" stroke-width="1.4"/>
      <text x="${midX}" y="88" text-anchor="middle" fill="${tok.accent}" font-size="11" font-weight="600" letter-spacing="0.9">PF CORE</text>
      <text class="svg-mono" x="${midX}" y="104" text-anchor="middle" fill="${tok.muted}" font-size="10" font-family="${escHtml(tok.mono)}">${host}</text>`;
    fixedObstacles.push({ x: midX, y: 91, w: 184, h: 54 });
  } else if (layout === 'bus') {
    const n = ag.nodes.length || 1;
    const span = Math.max(760, (Math.ceil(n / 2) - 1) * 206);
    W = Math.max(baseW, span + 260);
    H = Math.max(baseH, 740);
    const busY = H / 2 + 24;
    bgSvg += `<line x1="60" y1="${busY}" x2="${W - 60}" y2="${busY}" stroke="${tok.accent}" stroke-width="3.5" stroke-opacity="0.55" stroke-linecap="round"/>`;
    fgBadgeSvg += `<rect x="${W / 2 - 114}" y="68" width="228" height="34" rx="8" fill="${tok.nodeBg}" stroke="${tok.accent}" stroke-opacity="0.7" stroke-width="1.3"/>
      <text class="svg-mono" x="${W / 2}" y="89" text-anchor="middle" fill="${tok.accent}" font-size="10.5" font-weight="600" font-family="${escHtml(tok.mono)}">PF BACKBONE · ${host}</text>`;
    fixedObstacles.push({ x: W / 2, y: 85, w: 236, h: 42 });
    const startX = (W - span) / 2;
    const busCols = Math.max(1, Math.ceil(n / 2));
    ag.nodes.forEach((node, i) => {
      const col = Math.floor(i / 2);
      const top = i % 2 === 0;
      const x = busCols === 1 ? W / 2 : startX + col * (span / (busCols - 1));
      const y = top ? 186 : H - 122;
      pos[node.id] = { x, y, side: top ? 'top' : 'bottom', node, tierId: nodeTierId(node) };
      bgSvg += `<line x1="${x}" y1="${top ? y + nodeH / 2 : y - nodeH / 2}" x2="${x}" y2="${busY}" stroke="${tok.muted}" stroke-opacity="0.4" stroke-width="1.4"/>`;
      bgSvg += `<circle cx="${x}" cy="${busY}" r="4" fill="${nodeColor(node, tok)}"/>`;
    });
  } else if (layout === 'ring') {
    const n = ag.nodes.length || 1;
    const minRx = Math.max(380, (n * (nodeW + 26)) / (2 * Math.PI) * 1.12);
    const minRy = Math.max(250, minRx * 0.64);
    W = Math.max(baseW, Math.round(minRx * 2 + nodeW + 180));
    H = Math.max(baseH, Math.round(minRy * 2 + nodeH + 220));
    const cx = W / 2;
    const cy = H / 2 + 30;
    bgSvg += `<ellipse cx="${cx}" cy="${cy}" rx="${minRx}" ry="${minRy}" fill="none" stroke="${tok.accent}" stroke-opacity="0.25" stroke-width="1.8" stroke-dasharray="6 6"/>`;
    ag.nodes.forEach((node, i) => {
      const a = (2 * Math.PI * i) / n - Math.PI / 2;
      pos[node.id] = { x: cx + minRx * Math.cos(a), y: cy + minRy * Math.sin(a), side: 'ring', node, tierId: nodeTierId(node) };
    });
    resolveNodeOverlaps(pos, nodeW, nodeH, fixedObstacles, { padX: 22, padY: 18 });
  } else if (layout === 'star') {
    const n = ag.nodes.length || 1;
    const minRx = Math.max(390, (n * (nodeW + 26)) / (2 * Math.PI) * 1.14);
    const minRy = Math.max(260, minRx * 0.64);
    W = Math.max(baseW, Math.round(minRx * 2 + nodeW + 180));
    H = Math.max(baseH, Math.round(minRy * 2 + nodeH + 220));
    const cx = W / 2;
    const cy = H / 2 + 30;
    fixedObstacles.push({ x: cx, y: cy, w: 126, h: 126 });
    ag.nodes.forEach((node, i) => {
      const a = (2 * Math.PI * i) / n - Math.PI / 2;
      const x = cx + minRx * Math.cos(a);
      const y = cy + minRy * Math.sin(a);
      pos[node.id] = { x, y, side: 'star', node, tierId: nodeTierId(node), hub: { x: cx, y: cy } };
      bgSvg += `<line x1="${cx}" y1="${cy}" x2="${x}" y2="${y}" stroke="${tok.muted}" stroke-opacity="0.24" stroke-width="1.2"/>`;
    });
    resolveNodeOverlaps(pos, nodeW, nodeH, fixedObstacles, { padX: 22, padY: 18 });
    fgBadgeSvg += `<circle cx="${cx}" cy="${cy}" r="54" fill="${tok.nodeBg}" stroke="${tok.accent}" stroke-width="2"/>
      <text x="${cx}" y="${cy - 4}" text-anchor="middle" fill="${tok.text}" font-size="12" font-weight="600">PF HUB</text>
      <text class="svg-mono" x="${cx}" y="${cy + 14}" text-anchor="middle" fill="${tok.muted}" font-size="10" font-family="${escHtml(tok.mono)}">${host}</text>`;
  } else if (layout === 'mesh') {
    const n = ag.nodes.length || 1;
    const cols = Math.ceil(Math.sqrt(n));
    const rows = Math.ceil(n / cols);
    const stepX = nodeW + 96;
    const stepY = nodeH + 92;
    W = Math.max(baseW, cols * stepX + 180);
    H = Math.max(baseH, rows * stepY + 220);
    const startX = (W - (cols - 1) * stepX) / 2;
    const startY = 152;
    ag.nodes.forEach((node, i) => {
      const c = i % cols;
      const r = Math.floor(i / cols);
      const jitterX = r % 2 === 1 && cols > 2 ? 26 : 0;
      pos[node.id] = { x: startX + c * stepX + jitterX, y: startY + r * stepY, side: 'mesh', node, tierId: nodeTierId(node) };
    });
    resolveNodeOverlaps(pos, nodeW, nodeH, fixedObstacles, { padX: 24, padY: 20 });
  } else if (layout === 'tree') {
    const tier0 = ag.nodes.filter((n) => n.kind === 'external' || n.kind === 'wan');
    const tier2 = ag.nodes.filter((n) => !LEFT_KINDS.has(n.kind));
    const tier3 = ag.nodes.filter((n) => n.kind === 'untrusted' || n.kind === 'vpn');
    const maxRow = Math.max(tier0.length, tier2.length, tier3.length, 1);
    W = Math.max(baseW, maxRow * (nodeW + 34) + 160);
    H = Math.max(baseH, 760);
    const placeRow = (list, y) => {
      const pad = 130;
      const step = list.length > 1 ? (W - pad * 2) / (list.length - 1) : 0;
      list.forEach((n, i) => {
        pos[n.id] = { x: list.length === 1 ? W / 2 : pad + i * step, y, side: 'tree', node: n, tierId: nodeTierId(n) };
      });
    };
    placeRow(tier0, 148);
    const hubY = 320;
    fixedObstacles.push({ x: W / 2, y: hubY, w: 184, h: 58 });
    placeRow(tier2, 502);
    placeRow(tier3, 668);
    resolveNodeOverlaps(pos, nodeW, nodeH, fixedObstacles, { padX: 20, padY: 18 });
    fgBadgeSvg += `<rect x="${W / 2 - 86}" y="${hubY - 24}" width="172" height="48" rx="8" fill="${tok.nodeBg}" stroke="${tok.accent}" stroke-width="1.6"/>
      <text x="${W / 2}" y="${hubY - 3}" text-anchor="middle" fill="${tok.accent}" font-size="11.5" font-weight="600">PF CORE</text>
      <text class="svg-mono" x="${W / 2}" y="${hubY + 13}" text-anchor="middle" fill="${tok.muted}" font-size="10" font-family="${escHtml(tok.mono)}">${host}</text>`;
    tier0.forEach((n) => {
      const p = pos[n.id];
      bgSvg += `<line x1="${p.x}" y1="${p.y + nodeH / 2}" x2="${W / 2}" y2="${hubY - 24}" stroke="${tok.muted}" stroke-opacity="0.34" stroke-width="1.3"/>`;
    });
    [...tier2, ...tier3].forEach((n) => {
      const p = pos[n.id];
      bgSvg += `<line x1="${W / 2}" y1="${hubY + 24}" x2="${p.x}" y2="${p.y - nodeH / 2}" stroke="${tok.muted}" stroke-opacity="0.28" stroke-width="1.1"/>`;
    });
  } else if (layout === 'hybrid') {
    const edgeNodes = ag.nodes.filter((n) => n.kind === 'external' || n.kind === 'wan' || n.kind === 'vpn');
    const coreNodes = ag.nodes.filter((n) => !LEFT_KINDS.has(n.kind));
    const isoNodes = ag.nodes.filter((n) => n.kind === 'untrusted');
    const coreCols = Math.max(1, Math.ceil(coreNodes.length / 2));
    const coreRows = coreNodes.length > 8 ? 3 : 2;
    const edgeSpanH = Math.max(420, edgeNodes.length * (nodeH + 34));
    const coreW = Math.max(540, coreCols * (nodeW + 40));
    const isoRx = Math.max(210, (isoNodes.length * (nodeW + 26)) / (2 * Math.PI) * 1.15);
    W = Math.max(baseW, 560 + Math.max(coreW, isoRx * 2 + nodeW + 100) + 80);
    H = Math.max(baseH, Math.max(edgeSpanH + 220, 780));
    const hubX = 415;
    const hubY = H / 2 + 28;
    fixedObstacles.push({ x: hubX, y: hubY, w: 120, h: 120 });

    edgeNodes.forEach((n, i) => {
      const y = edgeNodes.length === 1 ? hubY : 162 + (i * (H - 250)) / (edgeNodes.length - 1);
      pos[n.id] = { x: 148, y, side: 'left', node: n, tierId: nodeTierId(n) };
    });

    const busStart = hubX + 80;
    const busY = coreRows === 3 ? 286 : 230;
    bgSvg += `<line x1="${busStart}" y1="${busY}" x2="${W - 60}" y2="${busY}" stroke="${tok.cobalt}" stroke-opacity="0.45" stroke-width="3"/>
      <line x1="${hubX + 40}" y1="${hubY - 36}" x2="${busStart}" y2="${busY}" stroke="${tok.cobalt}" stroke-opacity="0.45" stroke-width="2"/>
      <text x="${busStart + (W - 60 - busStart) / 2}" y="96" text-anchor="middle" fill="${tok.muted}" font-size="10.5" font-weight="600">CORE BUS</text>`;

    const perRow = Math.ceil(coreNodes.length / coreRows) || 1;
    coreNodes.forEach((n, i) => {
      const r = Math.floor(i / perRow);
      const c = i % perRow;
      const countInRow = r === coreRows - 1 ? coreNodes.length - r * perRow : perRow;
      const availW = W - busStart - 160;
      const x = countInRow > 1 ? busStart + 80 + (c * availW) / (countInRow - 1) : busStart + 80 + availW / 2;
      const y = 148 + r * (nodeH + 54);
      pos[n.id] = { x, y, side: 'right', node: n, tierId: nodeTierId(n) };
    });

    const rcx = busStart + (W - 60 - busStart) / 2;
    const rcy = H - Math.max(175, isoRx * 0.45 + 90);
    const rry = Math.max(92, Math.min(140, isoRx * 0.42));
    bgSvg += `<ellipse cx="${rcx}" cy="${rcy}" rx="${isoRx}" ry="${rry}" fill="none" stroke="${tok.vpn}" stroke-opacity="0.36" stroke-width="1.5" stroke-dasharray="4 4"/>
      <text x="${rcx}" y="${rcy + 4}" text-anchor="middle" fill="${tok.muted}" font-size="10.5" font-weight="600">ISOLATED RING</text>`;
    isoNodes.forEach((n, i) => {
      const a = (2 * Math.PI * i) / Math.max(1, isoNodes.length) - Math.PI / 4;
      pos[n.id] = { x: rcx + isoRx * Math.cos(a), y: rcy + rry * Math.sin(a), side: 'ring', node: n, tierId: nodeTierId(n) };
    });

    resolveNodeOverlaps(pos, nodeW, nodeH, fixedObstacles, { padX: 22, padY: 18 });
    edgeNodes.forEach((n) => {
      const p = pos[n.id];
      bgSvg += `<line x1="${p.x + nodeW / 2}" y1="${p.y}" x2="${hubX - 50}" y2="${hubY}" stroke="${tok.warn}" stroke-opacity="0.32" stroke-width="1.3"/>`;
    });
    coreNodes.forEach((n) => {
      const p = pos[n.id];
      bgSvg += `<line x1="${p.x}" y1="${p.y}" x2="${p.x}" y2="${busY}" stroke="${tok.cobalt}" stroke-opacity="0.28" stroke-width="1.2"/>`;
    });
    fgBadgeSvg += `<circle cx="${hubX}" cy="${hubY}" r="50" fill="${tok.nodeBg}" stroke="${tok.accent}" stroke-width="1.8"/>
      <text x="${hubX}" y="${hubY - 4}" text-anchor="middle" fill="${tok.accent}" font-size="11.5" font-weight="600">PF CORE</text>
      <text class="svg-mono" x="${hubX}" y="${hubY + 12}" text-anchor="middle" fill="${tok.muted}" font-size="9.5" font-family="${escHtml(tok.mono)}">${host}</text>`;
  } else if (layout === 'trust') {
    const buckets = [[], [], [], []];
    ag.nodes.forEach((n) => buckets[trustTier(n)].push(n));
    // Dynamically size each ring so its perimeter comfortably holds all nodes in that tier
    const rings = [
      { rx: buckets[0].length > 1 ? Math.max(175, (buckets[0].length * (nodeW + 28)) / (2 * Math.PI)) : 120, ry: 80, color: tok.accent },
      { rx: 280, ry: 165, color: tok.cobalt },
      { rx: 430, ry: 255, color: tok.vpn },
      { rx: 575, ry: 340, color: tok.warn },
    ];
    for (let t = 1; t < 4; t++) {
      const minRx = (buckets[t].length * (nodeW + 30)) / (2 * Math.PI) * 1.15;
      rings[t].rx = Math.max(rings[t - 1].rx + nodeW + 36, minRx);
      rings[t].ry = Math.max(rings[t - 1].ry + nodeH + 34, rings[t].rx * 0.60);
    }
    W = Math.max(baseW, Math.round(rings[3].rx * 2 + nodeW + 140));
    H = Math.max(baseH, Math.round(rings[3].ry * 2 + nodeH + 200));
    const cx = W / 2;
    const cy = H / 2 + 34;

    rings.forEach((rg) => {
      bgSvg += `<ellipse cx="${cx}" cy="${cy}" rx="${rg.rx.toFixed(1)}" ry="${rg.ry.toFixed(1)}" fill="none" stroke="${rg.color}" stroke-opacity="0.34" stroke-width="1.4" stroke-dasharray="4 4"/>`;
    });
    bgSvg += `<text x="24" y="88" fill="${tok.muted}" font-size="11" font-weight="600">ZERO-TRUST BULLSEYE · AMBER = INWARD PIERCE</text>`;

    buckets.forEach((list, tier) => {
      if (!list.length) return;
      if (tier === 0 && list.length === 1) {
        pos[list[0].id] = { x: cx, y: cy, side: 'trust', tier, node: list[0], tierId: nodeTierId(list[0]) };
      } else {
        const rg = rings[tier];
        const phase = tier === 1 ? -Math.PI / 2 : tier === 2 ? -Math.PI / 4 : -Math.PI / 2 + 0.35;
        list.forEach((n, i) => {
          const a = (2 * Math.PI * i) / list.length + phase;
          pos[n.id] = { x: cx + rg.rx * Math.cos(a), y: cy + rg.ry * Math.sin(a), side: 'trust', tier, node: n, tierId: nodeTierId(n) };
        });
      }
    });
    resolveNodeOverlaps(pos, nodeW, nodeH, fixedObstacles, { padX: 22, padY: 18 });
  } else if (layout === 'force') {
    const n = ag.nodes.length || 1;
    const initR = Math.max(240, (n * (nodeW + 18)) / (2 * Math.PI));
    W = Math.max(baseW, Math.round(initR * 2 + 280));
    H = Math.max(baseH, Math.round(initR * 1.45 + 280));
    const pts = {};
    const ids = ag.nodes.map((x) => x.id).sort();
    ids.forEach((id, i) => {
      const a = (2 * Math.PI * i) / n;
      pts[id] = { x: W / 2 + initR * Math.cos(a), y: H / 2 + 30 + initR * 0.68 * Math.sin(a), vx: 0, vy: 0 };
    });
    for (let it = 0; it < 160; it++) {
      for (let i = 0; i < ids.length; i++) {
        for (let j = i + 1; j < ids.length; j++) {
          const a = pts[ids[i]];
          const b = pts[ids[j]];
          const dx = a.x - b.x;
          const dy = a.y - b.y;
          const dist = Math.max(70, Math.hypot(dx, dy));
          const rep = 48000 / (dist * dist);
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
        const att = (dist - 300) * 0.011;
        a.vx += (dx / dist) * att;
        a.vy += (dy / dist) * att;
        b.vx -= (dx / dist) * att;
        b.vy -= (dy / dist) * att;
      });
      ids.forEach((id) => {
        const p = pts[id];
        p.vx = (p.vx + (W / 2 - p.x) * 0.0045) * 0.72;
        p.vy = (p.vy + (H / 2 + 30 - p.y) * 0.0045) * 0.72;
        p.x = Math.max(120, Math.min(W - 120, p.x + p.vx));
        p.y = Math.max(120, Math.min(H - 80, p.y + p.vy));
      });
    }
    ag.nodes.forEach((node) => {
      pos[node.id] = { x: pts[node.id].x, y: pts[node.id].y, side: 'force', node, tierId: nodeTierId(node) };
    });
    resolveNodeOverlaps(pos, nodeW, nodeH, fixedObstacles, { padX: 28, padY: 22 });
  }

  // Ensure every node and obstacle stays comfortably inside [margin, W/H - margin]
  let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
  Object.values(pos).forEach((p) => {
    minX = Math.min(minX, p.x - nodeW / 2);
    maxX = Math.max(maxX, p.x + nodeW / 2);
    minY = Math.min(minY, p.y - nodeH / 2);
    maxY = Math.max(maxY, p.y + nodeH / 2);
  });
  tierBoxes.forEach((tb) => {
    minX = Math.min(minX, tb.x);
    maxX = Math.max(maxX, tb.x + tb.w);
    minY = Math.min(minY, tb.y);
    maxY = Math.max(maxY, tb.y + tb.h);
  });
  fixedObstacles.forEach((ob) => {
    minX = Math.min(minX, ob.x - ob.w / 2);
    maxX = Math.max(maxX, ob.x + ob.w / 2);
    minY = Math.min(minY, ob.y - ob.h / 2);
    maxY = Math.max(maxY, ob.y + ob.h / 2);
  });
  if (Number.isFinite(minX)) {
    const padLeft = 36;
    const padTop = 76;
    const shiftX = minX < padLeft ? padLeft - minX : 0;
    const shiftY = minY < padTop ? padTop - minY : 0;
    if (shiftX || shiftY) {
      Object.values(pos).forEach((p) => { p.x += shiftX; p.y += shiftY; });
      tierBoxes.forEach((tb) => { tb.x += shiftX; tb.y += shiftY; });
      fixedObstacles.forEach((ob) => { ob.x += shiftX; ob.y += shiftY; });
      maxX += shiftX;
      maxY += shiftY;
      // Also shift absolute SVG background/badge coords when needed via group wrapper
      if (bgSvg) bgSvg = `<g transform="translate(${shiftX.toFixed(1)},${shiftY.toFixed(1)})">${bgSvg}</g>`;
      if (fgBadgeSvg) fgBadgeSvg = `<g transform="translate(${shiftX.toFixed(1)},${shiftY.toFixed(1)})">${fgBadgeSvg}</g>`;
    }
    W = Math.max(W, Math.ceil(maxX + 42));
    H = Math.max(H, Math.ceil(maxY + 42));
  }

  const obstacles = [...fixedObstacles];
  Object.values(pos).forEach((p) => obstacles.push({ x: p.x, y: p.y, w: nodeW + 8, h: nodeH + 8 }));
  return { pos, bgSvg, fgBadgeSvg, tierBoxes, obstacles, fixedObstacles, nodeW, nodeH, W, H };
}

// ---- Main Render Entrypoint ----

function renderTopology(g) {
  initTopoControls();
  const svg = document.getElementById('topoSvg');
  if (!svg || !g) return;
  ensureTopoDefaults(g);

  const activeEl = document.activeElement;
  const refocusNodeId = activeEl && svg.contains(activeEl) ? activeEl.getAttribute('data-node-id') : null;
  const refocusTierId = activeEl && svg.contains(activeEl) ? activeEl.getAttribute('data-tier-toggle') : null;
  const tok = topoTokens();
  const layout = TOPO_STATE.layout;

  const ag = buildActiveGraph(g, TOPO_STATE.grouped, TOPO_STATE.expandedTiers);
  const nodeById = new Map(ag.nodes.map((n) => [n.id, n]));
  const edgeById = new Map(ag.edges.map((e) => [e.id, e]));
  if (TOPO_STATE.locked && !nodeById.has(TOPO_STATE.locked)) TOPO_STATE.locked = null;
  if (TOPO_STATE.hover && !nodeById.has(TOPO_STATE.hover)) TOPO_STATE.hover = null;
  if (TOPO_STATE.selectedEdgeId && !edgeById.has(TOPO_STATE.selectedEdgeId)) TOPO_STATE.selectedEdgeId = null;

  const focusId = TOPO_STATE.locked || TOPO_STATE.hover;
  const selEdgeId = TOPO_STATE.selectedEdgeId;
  const hasFocus = !!(focusId || selEdgeId);

  const view = TOPO_STATE.view;
  const totalBlockEdges = ag.edges.filter((e) => e.action !== 'pass').length;
  let hiddenBlockCount = 0;
  const violationsMap = new Map();
  let blast = null;
  const matrixStatus = buildMatrixStatusMap(window.BUNDLE?.matrix);

  if (view === 'violations') {
    ag.edges.forEach((e) => {
      const v = classifyViolation(e, nodeById, matrixStatus);
      if (v) violationsMap.set(e.id, v);
    });
  } else if (view === 'blast') {
    blast = computeBlastRadius(focusId, ag, window.BUNDLE?.matrix);
  }

  const visibleEdges = ag.edges.filter((e) => {
    if (TOPO_STATE.action === 'pass' && e.action !== 'pass') return false;
    if (TOPO_STATE.action === 'block' && e.action === 'pass') return false;
    if (view === 'reachability' && e.action !== 'pass') {
      const revealsOnFocus = focusId && (e.source === focusId || e.target === focusId);
      const isSelected = selEdgeId && e.id === selEdgeId;
      if (!revealsOnFocus && !isSelected) {
        hiddenBlockCount++;
        return false;
      }
    }
    if (view === 'violations' && !violationsMap.has(e.id)) {
      return false;
    }
    return true;
  });

  const isEdgeFocused = (e) => {
    if (selEdgeId) return e.id === selEdgeId;
    if (view === 'blast' && blast && blast.sourceId) {
      return blast.reachEdges.has(e.id) || blast.stoppedEdges.has(e.id);
    }
    if (!focusId) return false;
    if (TOPO_STATE.dir === 'out') return e.source === focusId;
    if (TOPO_STATE.dir === 'in') return e.target === focusId;
    return e.source === focusId || e.target === focusId;
  };

  const connectedNodes = new Set();
  if (view === 'blast' && blast && blast.sourceId) {
    for (const nid of blast.hops.keys()) connectedNodes.add(nid);
    blast.stoppedEdges.forEach((eid) => {
      const e = visibleEdges.find((x) => x.id === eid);
      if (e) { connectedNodes.add(e.source); connectedNodes.add(e.target); }
    });
  } else if (hasFocus) {
    if (focusId) connectedNodes.add(focusId);
    visibleEdges.forEach((e) => {
      if (isEdgeFocused(e)) {
        connectedNodes.add(e.source);
        connectedNodes.add(e.target);
      }
    });
  }

  const dims = computeDynamicCanvas(layout, ag);
  const ctx = {
    view,
    hasFocus,
    focusId,
    selEdgeId,
    isEdgeFocused,
    connectedNodes,
    violationsMap,
    blast,
    intraCounts: ag.intraCounts,
    animateFlow: TOPO_STATE.animateFlow && !isReducedMotion() && !document.hidden,
    trafficOverlay: TOPO_STATE.trafficOverlay,
    hasAnyStats: visibleEdges.some((e) => e.has_stats),
    culledPills: 0,
    shownPills: 0,
    totalCandidates: 0,
  };

  let res;
  if (layout === 'sankey') {
    res = renderSankeyLayout(ag, visibleEdges, ctx, dims.W, dims.H, tok);
  } else if (layout === 'chord') {
    res = renderChordLayout(ag, visibleEdges, ctx, dims.W, dims.H, tok);
  } else {
    res = renderNodeEdgeLayout(layout, ag, visibleEdges, ctx, dims.W, dims.H, tok);
  }

  TOPO_STATE.vbW = res.W;
  TOPO_STATE.vbH = res.H;
  TOPO_STATE.lastRenderStats = {
    activeNodes: ag.nodes.length,
    visibleEdges: visibleEdges.length,
    totalBlockEdges,
    hiddenBlockCount,
    violations: violationsMap.size,
    visibleViolations: visibleEdges.filter((e) => violationsMap.has(e.id)).length,
    shownPills: ctx.shownPills,
    culledPills: ctx.culledPills,
    trafficOverlay: ctx.trafficOverlay,
    hasAnyStats: ctx.hasAnyStats,
    zeroHitEdges: visibleEdges.filter((e) => e.all_zero_hit).length,
  };

  svg.setAttribute('viewBox', `0 0 ${res.W} ${res.H}`);
  svg.innerHTML = `<defs>
    <marker id="arr-pass" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M 0 1 L 10 5 L 0 9 z" fill="${tok.allow}"/></marker>
    <marker id="arr-block" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M 0 1 L 10 5 L 0 9 z" fill="${tok.block}"/></marker>
    <marker id="arr-inward" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M 0 1 L 10 5 L 0 9 z" fill="${tok.warn}"/></marker>
  </defs>
  <g id="topoViewport">${res.html}</g>`;

  const cssAttrEsc = (s) => (typeof CSS !== 'undefined' && typeof CSS.escape === 'function'
    ? CSS.escape(s)
    : String(s).replace(/[\\"]/g, '\\$&'));
  if (refocusTierId) {
    svg.querySelector(`[data-tier-toggle="${cssAttrEsc(refocusTierId)}"]`)?.focus();
  } else if (refocusNodeId) {
    svg.querySelector(`[data-node-id="${cssAttrEsc(refocusNodeId)}"]`)?.focus();
  }

  updateTopoStatusBanner(TOPO_STATE.lastRenderStats, view, blast);
  applyTopoTransform();
  renderTopoInspector(g, ag, visibleEdges, focusId, selEdgeId, ctx);
}

function updateTopoStatusBanner(stats, view, blast) {
  const el = document.getElementById('topoStatusChip');
  if (!el || !stats) return;
  const parts = [];
  if (view === 'reachability' && stats.hiddenBlockCount > 0) {
    parts.push(`${stats.hiddenBlockCount} block hidden · focus zone or switch to All`);
  } else if (view === 'violations') {
    const shown = stats.visibleViolations ?? stats.violations;
    const total = stats.violations;
    parts.push(shown !== total
      ? `${shown}/${total} trust ${total === 1 ? 'violation' : 'violations'} shown`
      : `${total} trust ${total === 1 ? 'violation' : 'violations'}`);
  } else if (view === 'blast') {
    if (blast && blast.sourceId) {
      const uniqueStops = new Set([...blast.stoppedEdges].map((eid) => edgePairFromId(eid)));
      parts.push(`Blast from ${blast.sourceId}: ${Math.max(0, blast.hops.size - 1)} reachable, ${uniqueStops.size} blocked`);
    } else {
      parts.push('Blast Radius: click any zone to simulate compromise');
    }
  }
  if (stats.trafficOverlay) {
    if (!stats.hasAnyStats) {
      parts.push('Traffic/Decay: no live counters in snapshot (uniform width)');
    } else if (stats.zeroHitEdges > 0) {
      parts.push(`Traffic/Decay: ${stats.zeroHitEdges} zero-hit ghost ${stats.zeroHitEdges === 1 ? 'edge' : 'edges'}`);
    } else {
      parts.push('Traffic/Decay: log-weighted by live hits');
    }
  }
  if (stats.culledPills > 0) {
    parts.push(`${stats.shownPills}/${stats.shownPills + stats.culledPills} labels shown`);
  }
  if (!parts.length) {
    el.textContent = '';
    el.classList.add('hidden');
  } else {
    el.textContent = parts.join(' · ');
    el.classList.remove('hidden');
  }
}

function renderNodeEdgeLayout(layout, ag, visibleEdges, ctx, baseW, baseH, tok) {
  const { pos, bgSvg, fgBadgeSvg, tierBoxes, obstacles, nodeW, nodeH, W: layW, H: layH } =
    computeLayout(layout, ag, visibleEdges, baseW, baseH, tok, { grouped: TOPO_STATE.grouped });
  let W = layW;
  let H = layH;

  const ports = assignEdgePorts(layout, pos, visibleEdges, nodeW, nodeH);

  // Outer corridor track assignment for layered same-side hairpins
  let leftLanes = { laneMap: new Map(), maxTrack: 0 };
  let rightLanes = { laneMap: new Map(), maxTrack: 0 };
  let shiftForLeftCorridor = 0;
  if (layout === 'layered') {
    leftLanes = assignCorridorLanes(visibleEdges, pos, ports, 'left', 34, 11);
    rightLanes = assignCorridorLanes(visibleEdges, pos, ports, 'right', 34, 11);
    const leftNodes = Object.values(pos).filter((p) => p.side === 'left');
    const rightNodes = Object.values(pos).filter((p) => p.side === 'right');
    if (leftNodes.length && leftLanes.maxTrack > 0) {
      const colLeftEdge = Math.min(...leftNodes.map((p) => p.x)) - nodeW / 2;
      const outermost = colLeftEdge - (34 + (leftLanes.maxTrack - 1) * 11);
      if (outermost < 28) shiftForLeftCorridor = Math.ceil(28 - outermost);
    }
    if (shiftForLeftCorridor) {
      Object.values(pos).forEach((p) => { p.x += shiftForLeftCorridor; });
      tierBoxes.forEach((tb) => { tb.x += shiftForLeftCorridor; });
      obstacles.forEach((ob) => { ob.x += shiftForLeftCorridor; });
      for (const pt of ports.values()) pt.x += shiftForLeftCorridor;
      W += shiftForLeftCorridor;
    }
    if (rightNodes.length && rightLanes.maxTrack > 0) {
      const colRightEdge = Math.max(...rightNodes.map((p) => p.x)) + nodeW / 2;
      const outermostR = colRightEdge + (34 + (rightLanes.maxTrack - 1) * 11);
      if (outermostR + 28 > W) W = Math.ceil(outermostR + 28);
    }
  }

  let html = shiftForLeftCorridor && bgSvg
    ? `<g transform="translate(${shiftForLeftCorridor},0)">${bgSvg}</g>`
    : bgSvg;

  // Render expanded semantic tier container frames behind edges/nodes
  tierBoxes.forEach((tb) => {
    const col = tierColor(tb.tierId, tok);
    html += `<g class="topo-tier-box" data-tier-box="${escHtml(tb.tierId)}">
      <rect x="${tb.x.toFixed(1)}" y="${tb.y.toFixed(1)}" width="${tb.w.toFixed(1)}" height="${tb.h.toFixed(1)}" rx="10" fill="${col}" fill-opacity="0.06" stroke="${col}" stroke-opacity="0.55" stroke-width="1.2" stroke-dasharray="6 4"/>
      <g class="topo-tier-header" data-tier-toggle="${escHtml(tb.tierId)}" tabindex="0" role="button" aria-expanded="true" aria-label="${escHtml(tb.label)} (${tb.count}), collapse tier" style="cursor:pointer">
        <rect x="${(tb.x + 6).toFixed(1)}" y="${(tb.y + 4).toFixed(1)}" width="${(tb.w - 12).toFixed(1)}" height="22" rx="5" fill="${tok.nodeBg}" fill-opacity="0.88" stroke="${col}" stroke-opacity="0.35" stroke-width="0.9"/>
        <text x="${(tb.x + 14).toFixed(1)}" y="${(tb.y + 18.5).toFixed(1)}" fill="${tok.text}" font-size="10.2" font-weight="600">${escHtml(tb.label)} (${tb.count})</text>
        <text x="${(tb.x + tb.w - 14).toFixed(1)}" y="${(tb.y + 18.5).toFixed(1)}" text-anchor="end" fill="${col}" font-size="12" font-weight="700">−</text>
      </g>
    </g>`;
  });

  const pairGroups = {};
  visibleEdges.forEach((e) => {
    const k = [e.source, e.target].sort().join('::');
    (pairGroups[k] ||= []).push(e);
  });

  const orderedEdges = [...visibleEdges].sort((a, b) => (ctx.isEdgeFocused(a) ? 1 : 0) - (ctx.isEdgeFocused(b) ? 1 : 0));
  const pillCandidates = [];
  let busTracks = new Map();
  if (layout === 'bus') {
    const baseBusY = H / 2 + 24;
    // Measure open vertical clearance between top and bottom node rows so tracks never touch nodes
    const topMaxY = Math.max(...Object.values(pos).filter((p) => p.side === 'top').map((p) => p.y + nodeH / 2), baseBusY - 100);
    const botMinY = Math.min(...Object.values(pos).filter((p) => p.side === 'bottom').map((p) => p.y - nodeH / 2), baseBusY + 100);
    const packBus = (list) => {
      const items = list.map((e) => {
        const sp = ports.get(`${e.id}|source`) || pos[e.source];
        const tp = ports.get(`${e.id}|target`) || pos[e.target];
        const xMin = Math.min(sp.x, tp.x);
        const xMax = Math.max(sp.x, tp.x);
        return { e, xMin, xMax, span: xMax - xMin };
      }).sort((a, b) => a.span - b.span || a.xMin - b.xMin || a.e.id.localeCompare(b.e.id));
      const tracks = [];
      const assigned = [];
      items.forEach((it) => {
        let chosen = -1;
        for (let t = 0; t < tracks.length; t++) {
          if (!tracks[t].some(([a, b]) => !(it.xMax + 8 < a || it.xMin - 8 > b))) {
            chosen = t;
            break;
          }
        }
        if (chosen === -1) { chosen = tracks.length; tracks.push([]); }
        tracks[chosen].push([it.xMin, it.xMax]);
        assigned.push([it.e.id, chosen]);
      });
      return { assigned, count: tracks.length };
    };
    const passRes = packBus(visibleEdges.filter((e) => e.action === 'pass'));
    const blockRes = packBus(visibleEdges.filter((e) => e.action !== 'pass'));
    const topClear = Math.max(24, baseBusY - topMaxY - 22);
    const botClear = Math.max(24, botMinY - baseBusY - 22);
    const passStep = Math.min(7, topClear / Math.max(1, passRes.count));
    const blockStep = Math.min(7, botClear / Math.max(1, blockRes.count));
    passRes.assigned.forEach(([eid, t]) => busTracks.set(eid, baseBusY - 10 - t * passStep));
    blockRes.assigned.forEach(([eid, t]) => busTracks.set(eid, baseBusY + 10 + t * blockStep));
  }

  orderedEdges.forEach((e) => {
    const p1 = pos[e.source];
    const p2 = pos[e.target];
    if (!p1 || !p2) return;
    const sp = ports.get(`${e.id}|source`) || { x: p1.x, y: p1.y, side: 'E' };
    const tp = ports.get(`${e.id}|target`) || { x: p2.x, y: p2.y, side: 'W' };
    const isPass = e.action === 'pass';
    const focused = ctx.isEdgeFocused(e);
    const viol = ctx.violationsMap.get(e.id);
    const isBlastReach = ctx.view === 'blast' && ctx.blast && ctx.blast.reachEdges.has(e.id);
    const isBlastStop = ctx.view === 'blast' && ctx.blast && ctx.blast.stoppedEdges.has(e.id);
    const isBlastPartial = ctx.view === 'blast' && ctx.blast && ctx.blast.partialEdges.has(e.id);
    const isInward = !!(viol || (layout === 'trust' && isPass && p1.tier > p2.tier));

    let color = isPass ? tok.allow : tok.block;
    if (ctx.view === 'violations' && viol) {
      color = viol.severity === 'critical' ? tok.block : tok.warn;
    } else if (isBlastStop) {
      color = tok.block;
    } else if (isBlastReach) {
      color = tok.warn;
    } else if (isInward) {
      color = tok.warn;
    }

    const isGhostZero = ctx.trafficOverlay && e.has_stats && e.all_zero_hit;
    let opacity = ctx.hasFocus
      ? (focused ? 1.0 : 0.14)
      : (ctx.view === 'violations' || isInward ? 0.88 : 0.68);
    if (isGhostZero) {
      opacity = ctx.hasFocus ? (focused ? 0.72 : 0.12) : 0.38;
    }

    let strokeW;
    if (ctx.trafficOverlay && e.has_stats) {
      if (isGhostZero) {
        strokeW = focused ? 2.1 : 1.5;
      } else {
        const vol = e.packets > 0 ? e.packets : e.bytes;
        const scaled = 1.6 + Math.min(5.2, Math.log10((vol || 0) + 1) * 1.15);
        strokeW = focused ? Math.max(2.6, scaled + 0.6) : scaled;
      }
    } else {
      strokeW = focused ? Math.min(4.2, 2.4 + Math.log10((e.packets || 0) + 1)) : isInward ? 2 : 1.5;
    }

    const k = [e.source, e.target].sort().join('::');
    const siblings = pairGroups[k] || [e];
    const sibIdx = siblings.indexOf(e);
    const spread = siblings.length > 1 ? (sibIdx - (siblings.length - 1) / 2) * 24 : 0;

    let d;
    let lx;
    let ly;
    if (layout === 'layered' && p1.side !== p2.side) {
      const cx1 = sp.x + (tp.x - sp.x) * 0.42;
      const cx2 = sp.x + (tp.x - sp.x) * 0.58;
      d = `M ${sp.x.toFixed(1)} ${sp.y.toFixed(1)} C ${cx1.toFixed(1)} ${(sp.y + spread * 0.35).toFixed(1)}, ${cx2.toFixed(1)} ${(tp.y + spread * 0.35).toFixed(1)}, ${tp.x.toFixed(1)} ${tp.y.toFixed(1)}`;
      lx = (sp.x + tp.x) / 2 + (p1.side === 'left' ? -52 : 52);
      ly = (sp.y + tp.y) / 2 + spread * 0.6;
    } else if (layout === 'layered' && p1.side === p2.side) {
      const isLeft = p1.side === 'left';
      const offset = (isLeft ? leftLanes.laneMap.get(e.id) : rightLanes.laneMap.get(e.id)) || 36;
      const tx = isLeft ? sp.x - offset : sp.x + offset;
      d = roundedOrthoHairpinPath(sp.x, sp.y, tp.x, tp.y, tx);
      lx = tx + (isLeft ? -14 : 14);
      ly = (sp.y + tp.y) / 2;
    } else if (layout === 'bus') {
      const by = busTracks.get(e.id) || (H / 2 + 24);
      d = `M ${sp.x.toFixed(1)} ${sp.y.toFixed(1)} L ${sp.x.toFixed(1)} ${by.toFixed(1)} L ${tp.x.toFixed(1)} ${by.toFixed(1)} L ${tp.x.toFixed(1)} ${tp.y.toFixed(1)}`;
      lx = (sp.x + tp.x) / 2;
      ly = by + (isPass ? -14 : 14);
    } else if (layout === 'star') {
      const hx = W / 2;
      const hy = H / 2 + 30;
      const dx = tp.x - sp.x;
      const dy = tp.y - sp.y;
      const len = Math.max(1, Math.hypot(dx, dy));
      const nx = -dy / len;
      const ny = dx / len;
      const bow = 32 + Math.abs(spread) * 0.9;
      const sign = spread >= 0 ? 1 : -1;
      const cx = hx + nx * sign * bow;
      const cy = hy + ny * sign * bow;
      d = `M ${sp.x.toFixed(1)} ${sp.y.toFixed(1)} Q ${cx.toFixed(1)} ${cy.toFixed(1)} ${tp.x.toFixed(1)} ${tp.y.toFixed(1)}`;
      lx = (sp.x + 2 * cx + tp.x) / 4;
      ly = (sp.y + 2 * cy + tp.y) / 4;
    } else {
      const dx = tp.x - sp.x;
      const dy = tp.y - sp.y;
      const len = Math.max(1, Math.hypot(dx, dy));
      const nx = -dy / len;
      const ny = dx / len;
      const curve = (layout === 'ring' ? -28 : 22) + spread * 1.15;
      const mx = (sp.x + tp.x) / 2 + nx * curve;
      const my = (sp.y + tp.y) / 2 + ny * curve;
      d = `M ${sp.x.toFixed(1)} ${sp.y.toFixed(1)} Q ${mx.toFixed(1)} ${my.toFixed(1)} ${tp.x.toFixed(1)} ${tp.y.toFixed(1)}`;
      lx = (sp.x + 2 * mx + tp.x) / 4;
      ly = (sp.y + 2 * my + tp.y) / 4;
    }

    const dashAttr = isGhostZero
      ? 'stroke-dasharray="3 5"'
      : (!isPass || isBlastStop)
        ? 'stroke-dasharray="5 4"'
        : (isBlastPartial ? 'stroke-dasharray="8 3"' : '');
    const mId = (isInward || isBlastReach) ? 'arr-inward' : (isPass && !isBlastStop) ? 'arr-pass' : 'arr-block';
    const marker = focused ? `marker-end="url(#${mId})"` : '';
    const sw = Math.max(1.5, strokeW);
    const ghostNote = isGhostZero
      ? ` [ZERO-HIT${e.max_decay_days != null ? ' · ' + e.max_decay_days + 'd decay' : ''}]`
      : (ctx.trafficOverlay && e.has_stats ? ` [${e.packets} pkts / ${e.bytes} B]` : '');
    const titleExtra = `${viol ? ` [${viol.severity.toUpperCase()}: ${viol.reason}]` : isBlastStop ? ' [BLOCK BOUNDARY]' : isBlastPartial ? ' [PARTIAL ALLOW]' : ''}${ghostNote}`;

    html += `<g class="topo-edge" data-edge-id="${escHtml(e.id)}" style="cursor:pointer">
      <path d="${d}" fill="none" stroke="transparent" stroke-width="14"/>
      <path d="${d}" fill="none" stroke="${color}" stroke-opacity="${opacity}" stroke-width="${sw}" ${dashAttr} ${marker}>
        <title>${escHtml(e.source)} -&gt; ${escHtml(e.target)} (${escHtml(e.action.toUpperCase())})${escHtml(titleExtra)}: ${e.rule_count} rules on ${escHtml((e.ports || []).join(', ') || 'any')}. Click to inspect.</title>
      </path>`;
    if (ctx.animateFlow && focused && (isPass && !isBlastStop)) {
      html += `<path class="topo-edge-flow" data-edge-flow="1" d="${d}" fill="none" stroke="${color}" stroke-width="${Math.max(2, sw + 0.5)}" stroke-linecap="round" stroke-dasharray="6 14" pointer-events="none"/>`;
    }
    html += `</g>`;

    if (focused) {
      const portTxt = (e.ports || []).slice(0, 2).join(', ') || 'any';
      const pw = Math.max(46, portTxt.length * 6.8 + 14);
      const priority = (ctx.selEdgeId === e.id ? 100 : 0) + (viol ? 30 : 0) + (isPass ? 10 : 0);
      pillCandidates.push({
        x: lx,
        y: ly,
        w: pw,
        h: 20,
        text: portTxt,
        color,
        priority,
        ruleCount: e.rule_count || 0,
        packets: e.packets || 0,
        edgeId: e.id,
      });
    }
  });

  html += shiftForLeftCorridor && fgBadgeSvg
    ? `<g transform="translate(${shiftForLeftCorridor},0)">${fgBadgeSvg}</g>`
    : fgBadgeSvg;

  ag.nodes.forEach((node) => {
    const p = pos[node.id];
    if (!p) return;
    const isFocus = ctx.focusId === node.id;
    const isBlastSrc = ctx.view === 'blast' && ctx.blast && ctx.blast.sourceId === node.id;
    const blastHop = ctx.view === 'blast' && ctx.blast ? ctx.blast.hops.get(node.id) : undefined;
    const isDim = ctx.hasFocus && !ctx.connectedNodes.has(node.id);

    let stroke = nodeColor(node, tok);
    if (isBlastSrc) stroke = tok.block;
    else if (blastHop !== undefined && blastHop > 0) stroke = tok.warn;

    const op = isDim ? 0.28 : 1;
    const sw = (isFocus || isBlastSrc) ? 2.6 : 1.5;
    const bg = (isFocus || isBlastSrc) ? tok.nodeFocusBg : tok.nodeBg;

    if (node.isTierSummary) {
      const internal = ctx.intraCounts.get(node.id) || 0;
      const zWord = node.memberIds.length === 1 ? 'zone' : 'zones';
      const countLbl = `${node.memberIds.length} ${zWord} · +expand`;
      const metaLbl = `${node.rule_count} ${node.rule_count === 1 ? 'rule' : 'rules'}${internal ? ` · ${internal} internal` : ''}`;
      const aria = `${node.label} ${metaLbl} ${countLbl}`;
      html += `<g class="topo-node topo-tier-summary" data-node-id="${escHtml(node.id)}" data-tier-toggle="${escHtml(node.tierId)}" tabindex="0" role="button" aria-expanded="false" aria-label="${escHtml(aria)}" transform="translate(${p.x.toFixed(1)},${p.y.toFixed(1)})" opacity="${op}" style="cursor:pointer">
        <rect x="${-nodeW / 2}" y="${-nodeH / 2}" width="${nodeW}" height="${nodeH}" rx="8" fill="${bg}" stroke="${stroke}" stroke-width="${sw}" stroke-dasharray="5 3"/>
        <text y="-10" text-anchor="middle" fill="${tok.text}" font-size="12" font-weight="600">${escHtml(node.label)}</text>
        <text class="svg-mono" y="6" text-anchor="middle" fill="${tok.muted}" font-size="9.6" font-family="${escHtml(tok.mono)}">${escHtml(metaLbl)}</text>
        <rect x="-56" y="12" width="112" height="16" rx="4" fill="${tok.accentSoft}" stroke="${stroke}" stroke-opacity="0.5" stroke-width="0.9"/>
        <text class="svg-mono" y="23" text-anchor="middle" fill="${stroke}" font-size="9.2" font-weight="600" font-family="${escHtml(tok.mono)}">${escHtml(countLbl)}</text>
      </g>`;
      return;
    }

    const rulesLabel = `${node.rule_count} ${node.rule_count === 1 ? 'rule' : 'rules'}${node.packets ? ' · ' + node.packets + 'p' : ''}`;
    const aria = `${node.label}, ${node.cidr || node.device || ''}, ${node.rule_count} ${node.rule_count === 1 ? 'rule' : 'rules'}`;
    const hopBadge = isBlastSrc
      ? `<g pointer-events="none"><rect x="${nodeW / 2 - 42}" y="${-nodeH / 2 - 12}" width="42" height="14" rx="4" fill="${tok.nodeBg}" stroke="${tok.block}" stroke-width="1.2"/><text class="svg-mono" x="${nodeW / 2 - 21}" y="${-nodeH / 2 - 2}" text-anchor="middle" fill="${tok.block}" font-size="8.2" font-weight="700" font-family="${escHtml(tok.mono)}">SRC</text></g>`
      : (blastHop !== undefined && blastHop > 0)
        ? `<g pointer-events="none"><rect x="${nodeW / 2 - 34}" y="${-nodeH / 2 - 12}" width="34" height="14" rx="4" fill="${tok.nodeBg}" stroke="${tok.warn}" stroke-width="1.2"/><text class="svg-mono" x="${nodeW / 2 - 17}" y="${-nodeH / 2 - 2}" text-anchor="middle" fill="${tok.warn}" font-size="8.2" font-weight="700" font-family="${escHtml(tok.mono)}">H${blastHop}</text></g>`
        : '';

    html += `<g class="topo-node" data-node-id="${escHtml(node.id)}" tabindex="0" role="button" aria-label="${escHtml(aria)}" transform="translate(${p.x.toFixed(1)},${p.y.toFixed(1)})" opacity="${op}" style="cursor:pointer">
      <rect x="${-nodeW / 2}" y="${-nodeH / 2}" width="${nodeW}" height="${nodeH}" rx="8" fill="${bg}" stroke="${stroke}" stroke-width="${sw}"/>
      <text y="-10" text-anchor="middle" fill="${tok.text}" font-size="11.8" font-weight="600">${escHtml(node.label)}</text>
      <text class="svg-mono" y="5" text-anchor="middle" fill="${tok.muted}" font-size="9.8" font-family="${escHtml(tok.mono)}">${escHtml(node.cidr || node.device)}</text>
      <g data-popout-node="${escHtml(node.id)}" style="cursor:pointer">
        <rect x="-50" y="12" width="100" height="15" rx="4" fill="${tok.accentSoft}" stroke="${tok.accent}" stroke-opacity="0.45" stroke-width="0.8"/>
        <text class="svg-mono" y="22.5" text-anchor="middle" fill="${tok.accent}" font-size="9.2" font-weight="600" font-family="${escHtml(tok.mono)}">${escHtml(rulesLabel)} ↗</text>
      </g>
      ${hopBadge}
    </g>`;
  });

  const { placed, culledCount } = placeAndCullPills(pillCandidates, obstacles, W, H, 14);
  ctx.shownPills = placed.length;
  ctx.culledPills = culledCount;
  ctx.totalCandidates = pillCandidates.length;

  placed.forEach((lp) => {
    html += `<g class="topo-pill" data-pill-edge="${escHtml(lp.edgeId)}" transform="translate(${lp.x.toFixed(1)},${lp.y.toFixed(1)})" pointer-events="none">
      <rect x="${(-lp.w / 2).toFixed(1)}" y="-10" width="${lp.w.toFixed(1)}" height="20" rx="5" fill="${tok.nodeBg}" stroke="${lp.color}" stroke-width="1.1"/>
      <text class="svg-mono" y="3.5" text-anchor="middle" fill="${tok.text}" font-size="9.8" font-family="${escHtml(tok.mono)}">${escHtml(lp.text)}</text>
    </g>`;
  });

  return { html, W, H };
}

function renderSankeyLayout(ag, edges, ctx, W, H, tok) {
  const leftX = 200;
  const rightX = W - 200;
  const barW = 18;
  const srcIds = [...new Set(edges.map((e) => e.source))];
  const dstIds = [...new Set(edges.map((e) => e.target))];
  const nodeOf = (id) => ag.nodes.find((n) => n.id === id) || { id, label: id, kind: 'lan' };
  const labelOf = (id) => nodeOf(id).label || id;

  const layoutCol = (ids, isSrc) => {
    const totals = {};
    ids.forEach((id) => {
      totals[id] = edges
        .filter((e) => (isSrc ? e.source : e.target) === id)
        .reduce((acc, e) => acc + Math.max(1, e.rule_count), 0);
    });
    const sum = Object.values(totals).reduce((a, b) => a + b, 0) || 1;
    const gap = 16;
    const padTop = 98;
    const avail = Math.max(120, H - padTop - 36 - gap * Math.max(0, ids.length - 1));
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
  const obstacles = [];
  let html = `<text x="${leftX}" y="76" text-anchor="middle" fill="${tok.muted}" font-size="11" font-weight="600" letter-spacing="1">SOURCE ZONES</text>
    <text x="${rightX}" y="76" text-anchor="middle" fill="${tok.muted}" font-size="11" font-weight="600" letter-spacing="1">DESTINATION ZONES</text>`;

  const pillCandidates = [];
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
    const focused = ctx.isEdgeFocused(e);
    const viol = ctx.violationsMap.get(e.id);
    const isBlastReach = ctx.view === 'blast' && ctx.blast && ctx.blast.reachEdges.has(e.id);
    const isBlastStop = ctx.view === 'blast' && ctx.blast && ctx.blast.stoppedEdges.has(e.id);
    const color = viol ? (viol.severity === 'critical' ? tok.block : tok.warn)
      : isBlastStop ? tok.block
        : isBlastReach ? tok.warn
          : e.action === 'pass' ? tok.allow : tok.block;
    const op = ctx.hasFocus ? (focused ? 0.84 : 0.08) : 0.34;
    const x1 = leftX + barW / 2;
    const x2 = rightX - barW / 2;
    const c1 = x1 + (x2 - x1) * 0.45;
    const c2 = x1 + (x2 - x1) * 0.55;
    const d = `M ${x1} ${y1} C ${c1} ${y1}, ${c2} ${y2}, ${x2} ${y2}`;
    html += `<g class="topo-edge" data-edge-id="${escHtml(e.id)}" style="cursor:pointer">
      <path d="${d}" fill="none" stroke="${color}" stroke-opacity="${op}" stroke-width="${Math.max(4, (sh + dh) / 2)}">
        <title>Click to inspect: ${escHtml(labelOf(e.source))} -&gt; ${escHtml(labelOf(e.target))} (${escHtml(e.action)}) | ${escHtml((e.ports || []).join(', ') || 'any')}</title>
      </path>`;
    if (ctx.animateFlow && focused && e.action === 'pass' && !isBlastStop) {
      html += `<path class="topo-edge-flow" data-edge-flow="1" d="${d}" fill="none" stroke="${color}" stroke-width="2.5" stroke-dasharray="6 14" pointer-events="none"/>`;
    }
    html += `</g>`;
    if (focused) {
      const txt = (e.ports || []).slice(0, 2).join(', ') || 'any';
      pillCandidates.push({ x: W / 2, y: (y1 + y2) / 2, w: Math.max(46, txt.length * 6.8 + 14), h: 20, text: txt, color, ruleCount: e.rule_count || 0, packets: e.packets || 0, edgeId: e.id });
    }
  });

  const drawBars = (ids, map, x, align) => {
    ids.forEach((id) => {
      const m = map[id];
      const nd = nodeOf(id);
      const isBlastSrc = ctx.view === 'blast' && ctx.blast && ctx.blast.sourceId === id;
      const blastHop = ctx.view === 'blast' && ctx.blast ? ctx.blast.hops.get(id) : undefined;
      const col = isBlastSrc ? tok.block : (blastHop > 0 ? tok.warn : nodeColor(nd, tok));
      const isF = ctx.focusId === id;
      const lbl = nd.isTierSummary ? `${labelOf(id)} (+)` : labelOf(id);
      const toggleAttr = nd.isTierSummary ? `data-tier-toggle="${escHtml(nd.tierId)}" aria-expanded="false"` : '';
      const bx = x - barW / 2;
      html += `<g class="topo-node" data-node-id="${escHtml(id)}" data-bbox="${bx.toFixed(1)},${m.y.toFixed(1)},${barW.toFixed(1)},${m.h.toFixed(1)}" ${toggleAttr} tabindex="0" role="button" aria-label="${escHtml(lbl)}" style="cursor:pointer">
        <rect x="${bx}" y="${m.y}" width="${barW}" height="${m.h}" rx="4" fill="${col}" fill-opacity="${isF ? 1 : 0.84}"/>
        <text x="${align === 'left' ? x - 18 : x + 18}" y="${m.y + m.h / 2 + 4}" text-anchor="${align === 'left' ? 'end' : 'start'}" fill="${tok.text}" font-size="12" font-weight="600">${escHtml(lbl)}</text>
      </g>`;
      obstacles.push({ x, y: m.y + m.h / 2, w: barW + 10, h: m.h + 8 });
    });
  };
  drawBars(srcIds, srcMap, leftX, 'left');
  drawBars(dstIds, dstMap, rightX, 'right');

  const { placed, culledCount } = placeAndCullPills(pillCandidates, obstacles, W, H, 14);
  ctx.shownPills = placed.length;
  ctx.culledPills = culledCount;
  placed.forEach((lp) => {
    html += `<g class="topo-pill" data-pill-edge="${escHtml(lp.edgeId)}" transform="translate(${lp.x.toFixed(1)},${lp.y.toFixed(1)})" pointer-events="none">
      <rect x="${(-lp.w / 2).toFixed(1)}" y="-10" width="${lp.w.toFixed(1)}" height="20" rx="5" fill="${tok.nodeBg}" stroke="${lp.color}" stroke-width="1"/>
      <text class="svg-mono" y="3.5" text-anchor="middle" fill="${tok.text}" font-size="9.8" font-family="${escHtml(tok.mono)}">${escHtml(lp.text)}</text>
    </g>`;
  });
  return { html, W, H };
}

function renderChordLayout(ag, edges, ctx, W, H, tok) {
  const cx = W / 2;
  const cy = H / 2 + 28;
  const R = Math.min(250, Math.min(W, H) * 0.34);
  const n = ag.nodes.length || 1;
  const gap = 0.08;
  const span = Math.max(0.05, (2 * Math.PI - n * gap) / n);
  const arcs = {};
  const chordObstacles = [];
  let html = '';

  ag.nodes.forEach((node, i) => {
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
    const isBlastSrc = ctx.view === 'blast' && ctx.blast && ctx.blast.sourceId === node.id;
    const blastHop = ctx.view === 'blast' && ctx.blast ? ctx.blast.hops.get(node.id) : undefined;
    const col = isBlastSrc ? tok.block : (blastHop > 0 ? tok.warn : nodeColor(node, tok));
    const op = ctx.hasFocus && !ctx.connectedNodes.has(node.id) ? 0.25 : 1;
    const lbl = node.isTierSummary ? `${node.label} (+)` : node.label;
    const toggleAttr = node.isTierSummary ? `data-tier-toggle="${escHtml(node.tierId)}" aria-expanded="false"` : '';
    const lw = Math.max(48, lbl.length * 7.2 + 8);
    const lh = 18;
    const lbx = anchor === 'start' ? lx : (anchor === 'end' ? lx - lw : lx - lw / 2);
    const lby = ly - 10;
    chordObstacles.push({ x: lbx + lw / 2, y: lby + lh / 2, w: lw + 6, h: lh + 6 });
    const ax = cx + R * Math.cos(mid);
    const ay = cy + R * Math.sin(mid);
    chordObstacles.push({ x: ax, y: ay, w: 20, h: 20 });

    html += `<g class="topo-node" data-node-id="${escHtml(node.id)}" data-bbox="${lbx.toFixed(1)},${lby.toFixed(1)},${lw.toFixed(1)},${lh.toFixed(1)}" ${toggleAttr} tabindex="0" role="button" aria-label="${escHtml(lbl)}" opacity="${op}" style="cursor:pointer">
      <path d="M ${x0} ${y0} A ${R} ${R} 0 0 1 ${x1} ${y1}" fill="none" stroke="${col}" stroke-width="${ctx.focusId === node.id ? 16 : 11}" stroke-linecap="round"/>
      <text x="${lx}" y="${ly + 4}" text-anchor="${anchor}" fill="${tok.text}" font-size="12" font-weight="600">${escHtml(lbl)}</text>
    </g>`;
  });

  // Spread chord endpoints evenly along each node's arc sorted by peer angle (edgeports principle)
  const chordEndAngles = new Map();
  const arcGroups = new Map();
  edges.forEach((e) => {
    if (!arcs[e.source] || !arcs[e.target]) return;
    if (!arcGroups.has(e.source)) arcGroups.set(e.source, []);
    if (!arcGroups.has(e.target)) arcGroups.set(e.target, []);
    arcGroups.get(e.source).push({ edge: e, end: 'source', peer: e.target });
    arcGroups.get(e.target).push({ edge: e, end: 'target', peer: e.source });
  });
  for (const [nid, list] of arcGroups.entries()) {
    const a = arcs[nid];
    list.sort((x, y) => {
      const px = arcs[x.peer]?.mid ?? 0;
      const py = arcs[y.peer]?.mid ?? 0;
      const relX = (px - a.mid + 2 * Math.PI) % (2 * Math.PI);
      const relY = (py - a.mid + 2 * Math.PI) % (2 * Math.PI);
      if (Math.abs(relX - relY) > 1e-6) return relX - relY;
      if (x.edge.action !== y.edge.action) return x.edge.action === 'pass' ? -1 : 1;
      return x.edge.id.localeCompare(y.edge.id);
    });
    const k = list.length;
    const pad = Math.min(span * 0.1, span / (k + 1));
    list.forEach((item, i) => {
      const ang = k === 1 ? a.mid : (a.a0 + pad) + (i / (k - 1)) * (span - 2 * pad);
      chordEndAngles.set(`${item.edge.id}|${item.end}`, ang);
    });
  }

  const pillCandidates = [];
  edges.forEach((e) => {
    const s = arcs[e.source];
    const t = arcs[e.target];
    if (!s || !t) return;
    const focused = ctx.isEdgeFocused(e);
    const viol = ctx.violationsMap.get(e.id);
    const isBlastReach = ctx.view === 'blast' && ctx.blast && ctx.blast.reachEdges.has(e.id);
    const isBlastStop = ctx.view === 'blast' && ctx.blast && ctx.blast.stoppedEdges.has(e.id);
    const color = viol ? (viol.severity === 'critical' ? tok.block : tok.warn)
      : isBlastStop ? tok.block
        : isBlastReach ? tok.warn
          : e.action === 'pass' ? tok.allow : tok.block;
    const op = ctx.hasFocus ? (focused ? 0.92 : 0.05) : 0.28;
    const sa = chordEndAngles.get(`${e.id}|source`) ?? s.mid;
    const ta = chordEndAngles.get(`${e.id}|target`) ?? t.mid;
    const x1 = cx + (R - 12) * Math.cos(sa);
    const y1 = cy + (R - 12) * Math.sin(sa);
    const x2 = cx + (R - 12) * Math.cos(ta);
    const y2 = cy + (R - 12) * Math.sin(ta);
    const d = `M ${x1} ${y1} Q ${cx} ${cy} ${x2} ${y2}`;
    html += `<g class="topo-edge" data-edge-id="${escHtml(e.id)}" style="cursor:pointer">
      <path d="${d}" fill="none" stroke="${color}" stroke-opacity="${op}" stroke-width="${focused ? 3.2 : 1.7}" ${e.action !== 'pass' ? 'stroke-dasharray="5 4"' : ''}>
        <title>Click to inspect: ${escHtml(s.node.label)} -&gt; ${escHtml(t.node.label)} (${escHtml(e.action)}) | ${escHtml((e.ports || []).join(', ') || 'any')}</title>
      </path>`;
    if (ctx.animateFlow && focused && e.action === 'pass' && !isBlastStop) {
      html += `<path class="topo-edge-flow" data-edge-flow="1" d="${d}" fill="none" stroke="${color}" stroke-width="2.5" stroke-dasharray="6 14" pointer-events="none"/>`;
    }
    html += `</g>`;
    if (focused) {
      const txt = (e.ports || []).slice(0, 2).join(', ') || 'any';
      pillCandidates.push({ x: (x1 + 2 * cx + x2) / 4, y: (y1 + 2 * cy + y2) / 4, w: Math.max(46, txt.length * 6.8 + 14), h: 20, text: txt, color, ruleCount: e.rule_count || 0, packets: e.packets || 0, edgeId: e.id });
    }
  });

  const { placed, culledCount } = placeAndCullPills(pillCandidates, chordObstacles, W, H, 14);
  ctx.shownPills = placed.length;
  ctx.culledPills = culledCount;
  placed.forEach((lp) => {
    html += `<g class="topo-pill" data-pill-edge="${escHtml(lp.edgeId)}" transform="translate(${lp.x.toFixed(1)},${lp.y.toFixed(1)})" pointer-events="none">
      <rect x="${(-lp.w / 2).toFixed(1)}" y="-10" width="${lp.w.toFixed(1)}" height="20" rx="5" fill="${tok.nodeBg}" stroke="${lp.color}" stroke-width="1"/>
      <text class="svg-mono" y="3.5" text-anchor="middle" fill="${tok.text}" font-size="9.8" font-family="${escHtml(tok.mono)}">${escHtml(lp.text)}</text>
    </g>`;
  });
  return { html, W, H };
}

// ---- Editable .drawio (mxGraph XML) Export ----

function safeDrawioId(raw, used) {
  let id = String(raw || 'item').replace(/[^A-Za-z0-9_-]/g, '_');
  if (!id || id === '0' || id === '1') id = `item_${id}`;
  let out = id;
  let n = 2;
  while (used.has(out)) out = `${id}_${n++}`;
  used.add(out);
  return out;
}

function snapGrid(v, grid = 10) {
  return Math.round(v / grid) * grid;
}

function buildDrawioXml(graph, opts = {}) {
  if (!graph || !Array.isArray(graph.nodes)) {
    throw new Error('Invalid graph payload for .drawio export');
  }
  const hostname = opts.hostname || window.BUNDLE?.snapshot?.hostname || 'gateview';
  const tok = opts.tokens || {
    nodeBg: '#f8fafc', text: '#0f172a', muted: '#475569',
    accent: '#115e59', cobalt: '#075985', allow: '#065f46',
    block: '#9f1239', warn: '#92400e', vpn: '#6d28d9',
  };
  const lightFill = (tid) => ({
    wan_edge: '#fef3c7',
    vpn: '#ede9fe',
    dmz: '#fce7f3',
    user_vlans: '#e0f2fe',
    app_data: '#dbeafe',
    mgmt: '#ccfbf1',
  }[tid] || '#f1f5f9');
  const lightStroke = (tid) => ({
    wan_edge: '#b45309',
    vpn: '#6d28d9',
    dmz: '#9d174d',
    user_vlans: '#0369a1',
    app_data: '#1d4ed8',
    mgmt: '#0f766e',
  }[tid] || '#475569');

  const ag = buildActiveGraph(graph, true, new Set(TIER_DEFS.map((t) => t.id)));
  const edges = ag.edges;
  const dims = computeDynamicCanvas('layered', ag);
  const lay = computeLayout('layered', ag, edges, dims.W, dims.H, tok, { grouped: true });
  const ports = assignEdgePorts('layered', lay.pos, edges, lay.nodeW, lay.nodeH);
  const leftLanes = assignCorridorLanes(edges, lay.pos, ports, 'left', 48, 12);
  const rightLanes = assignCorridorLanes(edges, lay.pos, ports, 'right', 48, 12);

  // Snap nodes & compute exact tier container boxes first
  const absRects = {};
  ag.nodes.forEach((n) => {
    const p = lay.pos[n.id];
    absRects[n.id] = {
      x: snapGrid(p.x - lay.nodeW / 2),
      y: snapGrid(p.y - lay.nodeH / 2),
      w: snapGrid(lay.nodeW),
      h: snapGrid(lay.nodeH),
      side: p.side,
      tierId: nodeTierId(n),
    };
  });

  // Shift right so outermost left corridor clears x >= 20
  let minCorridorX = Infinity;
  let maxCorridorX = -Infinity;
  let minY = Infinity;
  let maxY = -Infinity;
  const edgeWaypoints = new Map();

  // Compute tier boxes per (tier, actual column side) so corridors clear borders even on all-left graphs
  const tierGroups = new Map();
  ag.nodes.forEach((n) => {
    const r = absRects[n.id];
    const gKey = `${r.tierId}|${r.side}`;
    if (!tierGroups.has(gKey)) tierGroups.set(gKey, { tierId: r.tierId, side: r.side, members: [] });
    tierGroups.get(gKey).members.push(n);
  });

  const tierRects = new Map();
  TIER_DEFS.forEach((td) => {
    ['left', 'right'].forEach((side) => {
      const gKey = `${td.id}|${side}`;
      const entry = tierGroups.get(gKey);
      if (!entry || !entry.members.length) return;
      const members = entry.members;
      let bx0 = Infinity, by0 = Infinity, bx1 = -Infinity, by1 = -Infinity;
      members.forEach((m) => {
        const r = absRects[m.id];
        bx0 = Math.min(bx0, r.x);
        by0 = Math.min(by0, r.y);
        bx1 = Math.max(bx1, r.x + r.w);
        by1 = Math.max(by1, r.y + r.h);
      });
      tierRects.set(gKey, {
        key: gKey,
        id: td.id,
        side,
        label: td.label,
        count: members.length,
        x: snapGrid(bx0 - 20),
        y: snapGrid(by0 - 30),
        w: snapGrid((bx1 - bx0) + 40),
        h: snapGrid((by1 - by0) + 50),
      });
      minCorridorX = Math.min(minCorridorX, bx0 - 20);
      maxCorridorX = Math.max(maxCorridorX, bx1 + 20);
      minY = Math.min(minY, by0 - 30);
      maxY = Math.max(maxY, by1 + 20);
    });
  });

  // Route same-side hairpins outside the actual column tier border; cross-side edges via central vertical channel
  const leftTiers = [...tierRects.values()].filter((t) => t.side === 'left');
  const rightTiers = [...tierRects.values()].filter((t) => t.side === 'right');
  const leftRects = Object.values(absRects).filter((r) => r.side === 'left');
  const rightRects = Object.values(absRects).filter((r) => r.side === 'right');
  const leftOuterEdge = leftTiers.length
    ? Math.min(...leftTiers.map((t) => t.x))
    : (leftRects.length ? Math.min(...leftRects.map((r) => r.x)) : 200);
  const rightOuterEdge = rightTiers.length
    ? Math.max(...rightTiers.map((t) => t.x + t.w))
    : (rightRects.length ? Math.max(...rightRects.map((r) => r.x + r.w)) : 800);
  const leftInnerEdge = leftTiers.length
    ? Math.max(...leftTiers.map((t) => t.x + t.w))
    : (leftRects.length ? Math.max(...leftRects.map((r) => r.x + r.w)) : 360);
  const rightInnerEdge = rightTiers.length
    ? Math.min(...rightTiers.map((t) => t.x))
    : (rightRects.length ? Math.min(...rightRects.map((r) => r.x)) : 680);

  const crossEdges = edges.filter((e) => absRects[e.source] && absRects[e.target] && absRects[e.source].side !== absRects[e.target].side);
  const crossItems = crossEdges.map((e) => {
    const sr = absRects[e.source];
    const tr = absRects[e.target];
    const sp = ports.get(`${e.id}|source`);
    const tp = ports.get(`${e.id}|target`);
    const sy = sr.y + (sp?.py ?? 0.5) * sr.h;
    const ty = tr.y + (tp?.py ?? 0.5) * tr.h;
    return { e, sy, ty, yMin: Math.min(sy, ty), yMax: Math.max(sy, ty) };
  });
  // Group parallel cross-side edges onto ordered midX lanes (downward: smaller sy closer to target side)
  crossItems.sort((a, b) => (a.yMax - a.yMin) - (b.yMax - b.yMin) || a.yMin - b.yMin || (a.e.action === 'pass' ? -1 : 1));
  const crossTracks = [];
  const crossLaneMap = new Map();
  crossItems.forEach((it) => {
    let chosen = -1;
    for (let t = 0; t < crossTracks.length; t++) {
      if (!crossTracks[t].some(([a, b]) => !(it.yMax + 4 < a || it.yMin - 4 > b))) {
        chosen = t;
        break;
      }
    }
    if (chosen === -1) { chosen = crossTracks.length; crossTracks.push([]); }
    crossTracks[chosen].push([it.yMin, it.yMax]);
    crossLaneMap.set(it.e.id, chosen);
  });
  const totalCrossTracks = Math.max(1, crossTracks.length);

  edges.forEach((e) => {
    const sr = absRects[e.source];
    const tr = absRects[e.target];
    if (!sr || !tr) return;
    const sp = ports.get(`${e.id}|source`);
    const tp = ports.get(`${e.id}|target`);
    if (!sp || !tp) return;
    const sy = sr.y + sp.py * sr.h;
    const ty = tr.y + tp.py * tr.h;
    if (sr.side === tr.side) {
      const isLeft = sr.side === 'left';
      const off = (isLeft ? leftLanes.laneMap.get(e.id) : rightLanes.laneMap.get(e.id)) || 40;
      const tx = snapGrid(isLeft ? leftOuterEdge - off : rightOuterEdge + off);
      edgeWaypoints.set(e.id, [[tx, Math.round(sy)], [tx, Math.round(ty)]]);
      minCorridorX = Math.min(minCorridorX, tx);
      maxCorridorX = Math.max(maxCorridorX, tx);
    } else {
      const gap = Math.max(80, rightInnerEdge - leftInnerEdge - 40);
      const lane = crossLaneMap.get(e.id) ?? 0;
      const midX = Math.round(leftInnerEdge + 20 + ((lane + 0.5) / totalCrossTracks) * gap);
      edgeWaypoints.set(e.id, [[midX, Math.round(sy)], [midX, Math.round(ty)]]);
    }
  });

  if (!Number.isFinite(minCorridorX) || !Number.isFinite(maxCorridorX)) {
    minCorridorX = 40;
    maxCorridorX = 800;
  }
  if (!Number.isFinite(minY) || !Number.isFinite(maxY)) {
    minY = 40;
    maxY = 600;
  }
  const shiftX = snapGrid(Math.max(0, 40 - minCorridorX));
  const shiftY = snapGrid(Math.max(0, 40 - minY));
  const pageW = Math.max(800, snapGrid(maxCorridorX + shiftX + 60));
  const pageH = Math.max(600, snapGrid(maxY + shiftY + 60));

  const usedIds = new Set(['0', '1']);
  const tierCellIds = new Map();
  const nodeCellIds = new Map();
  const xmlParts = [
    `<mxfile host="gateview" modified="${escXml(new Date().toISOString())}" version="1.0">`,
    `  <diagram id="gateview-topology" name="${escXml(`${hostname} Topology`)}">`,
    `    <mxGraphModel dx="${pageW}" dy="${pageH}" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" fold="1" page="1" pageScale="1" pageWidth="${pageW}" pageHeight="${pageH}" math="0" shadow="0">`,
    `      <root>`,
    `        <mxCell id="0"/>`,
    `        <mxCell id="1" parent="0"/>`,
  ];

  // Emit tier swimlane containers (plain-text html=0 for XSS safety)
  for (const tr of tierRects.values()) {
    const cid = safeDrawioId(`tier_${tr.id}${tr.side !== TIER_BY_ID[tr.id]?.side ? '_' + tr.side : ''}`, usedIds);
    tierCellIds.set(tr.key, cid);
    const fill = lightFill(tr.id);
    const stroke = lightStroke(tr.id);
    const style = `swimlane;startSize=26;rounded=1;dashed=1;dashPattern=6 4;html=0;fillColor=${fill};strokeColor=${stroke};fontColor=${stroke};fontStyle=1;fontSize=11;collapsible=1;`;
    xmlParts.push(
      `        <object id="${escXml(cid)}" label="${escXml(`${tr.label} (${tr.count})`)}" data-tier="${escXml(tr.id)}" data-node-count="${tr.count}">`,
      `          <mxCell style="${escXml(style)}" vertex="1" parent="1">`,
      `            <mxGeometry x="${tr.x + shiftX}" y="${tr.y + shiftY}" width="${tr.w}" height="${tr.h}" as="geometry"/>`,
      `          </mxCell>`,
      `        </object>`,
    );
  }

  // Emit node vertices inside their tier container (relative coordinates, html=0 plain text)
  ag.nodes.forEach((n) => {
    const r = absRects[n.id];
    const tKey = `${r.tierId}|${r.side}`;
    const tr = tierRects.get(tKey);
    const parentId = tierCellIds.get(tKey) || '1';
    const cid = safeDrawioId(`node_${n.id}`, usedIds);
    nodeCellIds.set(n.id, cid);
    const stroke = lightStroke(r.tierId);
    const label = `${n.label}\n${n.cidr || n.device || ''} (${n.rule_count || 0} rules)`;
    const style = `rounded=1;whiteSpace=wrap;html=0;arcSize=12;fillColor=#ffffff;strokeColor=${stroke};strokeWidth=1.5;fontColor=#0f172a;fontSize=11;`;
    const rx = tr ? (r.x - tr.x) : (r.x + shiftX);
    const ry = tr ? (r.y - tr.y) : (r.y + shiftY);
    xmlParts.push(
      `        <object id="${escXml(cid)}" label="${escXml(label)}" data-model-id="${escXml(n.id)}" data-kind="${escXml(n.kind || '')}" data-tier="${escXml(r.tierId)}" data-cidr="${escXml(n.cidr || '')}" data-device="${escXml(n.device || '')}" data-rule-count="${n.rule_count || 0}" data-packets="${n.packets || 0}">`,
      `          <mxCell style="${escXml(style)}" vertex="1" parent="${escXml(parentId)}">`,
      `            <mxGeometry x="${rx}" y="${ry}" width="${r.w}" height="${r.h}" as="geometry"/>`,
      `          </mxCell>`,
      `        </object>`,
    );
  });

  // Emit edges with spread ports and obstacle-free orthogonal waypoints (html=0 plain text)
  edges.forEach((e) => {
    const srcId = nodeCellIds.get(e.source);
    const dstId = nodeCellIds.get(e.target);
    if (!srcId || !dstId) return;
    const cid = safeDrawioId(`edge_${e.id}`, usedIds);
    const sp = ports.get(`${e.id}|source`) || { px: 0.5, py: 0.5 };
    const tp = ports.get(`${e.id}|target`) || { px: 0.5, py: 0.5 };
    const isPass = e.action === 'pass';
    const stroke = isPass ? '#065f46' : '#9f1239';
    const style = [
      'edgeStyle=none',
      'rounded=1',
      'html=0',
      `strokeColor=${stroke}`,
      `strokeWidth=${isPass ? '1.5' : '1.2'}`,
      isPass ? '' : 'dashed=1',
      'endArrow=blockThin',
      'endFill=1',
      `exitX=${sp.px.toFixed(3)}`,
      `exitY=${sp.py.toFixed(3)}`,
      'exitDx=0',
      'exitDy=0',
      `entryX=${tp.px.toFixed(3)}`,
      `entryY=${tp.py.toFixed(3)}`,
      'entryDx=0',
      'entryDy=0',
    ].filter(Boolean).join(';') + ';';
    const wps = edgeWaypoints.get(e.id) || [];
    const ptsAttr = (e.ports || []).join(', ');
    xmlParts.push(
      `        <object id="${escXml(cid)}" label="${escXml(ptsAttr)}" data-model-id="${escXml(e.id)}" data-action="${escXml(e.action)}" data-ports="${escXml(ptsAttr)}" data-rule-count="${e.rule_count || 0}" data-packets="${e.packets || 0}">`,
      `          <mxCell style="${escXml(style)}" edge="1" parent="1" source="${escXml(srcId)}" target="${escXml(dstId)}">`,
    );
    if (wps.length) {
      xmlParts.push(
        `            <mxGeometry relative="1" as="geometry">`,
        `              <Array as="points">`,
        ...wps.map(([wx, wy]) => `                <mxPoint x="${wx + shiftX}" y="${wy + shiftY}"/>`),
        `              </Array>`,
        `            </mxGeometry>`,
      );
    } else {
      xmlParts.push(`            <mxGeometry relative="1" as="geometry"/>`);
    }
    xmlParts.push(`          </mxCell>`, `        </object>`);
  });

  xmlParts.push(`      </root>`, `    </mxGraphModel>`, `  </diagram>`, `</mxfile>`, '');
  return xmlParts.join('\n');
}

function exportTopoDrawio() {
  if (!window.BUNDLE?.graph) return;
  const xml = buildDrawioXml(window.BUNDLE.graph, {
    hostname: window.BUNDLE?.snapshot?.hostname || 'gateview',
  });
  const blob = new Blob([xml], { type: 'application/xml;charset=utf-8' });
  const a = document.createElement('a');
  const url = URL.createObjectURL(blob);
  a.href = url;
  const host = (window.BUNDLE?.snapshot?.hostname || 'gateview').replace(/[^a-zA-Z0-9_-]/g, '_');
  a.download = `gateview-${host}-topology.drawio`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

// ---- Deterministic routeScore() Geometry Harness ----

function _samplePathD(d, steps = 12) {
  const tokens = String(d || '').match(/[A-Za-z]|-?\d*\.?\d+(?:e[-+]?\d+)?/g) || [];
  let i = 0;
  let cmd = '';
  let cx = 0;
  let cy = 0;
  const pts = [];
  const num = () => Number(tokens[i++]);
  while (i < tokens.length) {
    if (/^[A-Za-z]$/.test(tokens[i])) cmd = tokens[i++];
    if (cmd === 'M') {
      cx = num();
      cy = num();
      pts.push([cx, cy]);
      cmd = 'L';
    } else if (cmd === 'L') {
      const x = num();
      const y = num();
      pts.push([x, y]);
      cx = x;
      cy = y;
    } else if (cmd === 'Q') {
      const qx = num();
      const qy = num();
      const x = num();
      const y = num();
      for (let s = 1; s <= steps; s++) {
        const t = s / steps;
        const u = 1 - t;
        pts.push([
          u * u * cx + 2 * u * t * qx + t * t * x,
          u * u * cy + 2 * u * t * qy + t * t * y,
        ]);
      }
      cx = x;
      cy = y;
    } else if (cmd === 'C') {
      const c1x = num();
      const c1y = num();
      const c2x = num();
      const c2y = num();
      const x = num();
      const y = num();
      for (let s = 1; s <= steps; s++) {
        const t = s / steps;
        const u = 1 - t;
        pts.push([
          u * u * u * cx + 3 * u * u * t * c1x + 3 * u * t * t * c2x + t * t * t * x,
          u * u * u * cy + 3 * u * u * t * c1y + 3 * u * t * t * c2y + t * t * t * y,
        ]);
      }
      cx = x;
      cy = y;
    } else {
      i++;
    }
  }
  return pts;
}

function _orient(a, b, c) {
  const v = (b[0] - a[0]) * (c[1] - a[1]) - (b[1] - a[1]) * (c[0] - a[0]);
  return Math.abs(v) < 1e-9 ? 0 : (v > 0 ? 1 : -1);
}

function _segCross(a, b, c, d) {
  const o1 = _orient(a, b, c);
  const o2 = _orient(a, b, d);
  const o3 = _orient(c, d, a);
  const o4 = _orient(c, d, b);
  return o1 !== o2 && o3 !== o4 && o1 !== 0 && o2 !== 0 && o3 !== 0 && o4 !== 0;
}

function _segHitsBox(a, b, box, eps = 1.5) {
  const x = box.x + eps;
  const y = box.y + eps;
  const w = box.w - 2 * eps;
  const h = box.h - 2 * eps;
  if (w <= 0 || h <= 0) return false;
  if ((a[0] > x && a[0] < x + w && a[1] > y && a[1] < y + h) ||
      (b[0] > x && b[0] < x + w && b[1] > y && b[1] < y + h)) return true;
  const corners = [[x, y], [x + w, y], [x + w, y + h], [x, y + h]];
  for (let i = 0; i < 4; i++) {
    if (_segCross(a, b, corners[i], corners[(i + 1) % 4])) return true;
  }
  return false;
}

function _decodeXml(s) {
  return String(s ?? '')
    .replace(/&apos;|&#39;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/&gt;/g, '>')
    .replace(/&lt;/g, '<')
    .replace(/&amp;/g, '&');
}

function routeScore(svgInput, opts = {}) {
  const html = typeof svgInput === 'string'
    ? svgInput
    : (svgInput && typeof svgInput.innerHTML === 'string' ? svgInput.innerHTML : '');
  const nodeW = opts.nodeW ?? 170;
  const nodeH = opts.nodeH ?? 66;
  const steps = opts.curveSteps ?? 12;

  const nodes = [];
  const nodeTagRe = /<g class="topo-node[^"]*"([^>]*)>/g;
  let m;
  while ((m = nodeTagRe.exec(html))) {
    const attrs = m[1];
    const idM = /data-node-id="([^"]+)"/.exec(attrs);
    if (!idM) continue;
    const id = _decodeXml(idM[1]);
    const bboxM = /data-bbox="([^"]+)"/.exec(attrs);
    if (bboxM) {
      const [x, y, w, h] = bboxM[1].split(',').map(Number);
      if ([x, y, w, h].every(Number.isFinite)) {
        nodes.push({ id, x, y, w, h });
        continue;
      }
    }
    const trM = /transform="translate\(([^,]+),([^)]+)\)"/.exec(attrs);
    if (trM) {
      const cx = Number(trM[1]);
      const cy = Number(trM[2]);
      nodes.push({ id, x: cx - nodeW / 2, y: cy - nodeH / 2, w: nodeW, h: nodeH });
    }
  }

  const edges = [];
  const edgeRe = /<g class="topo-edge"[^>]*data-edge-id="([^"]+)"[^>]*>[\s\S]*?<path d="([^"]+)"/g;
  while ((m = edgeRe.exec(html))) {
    const id = _decodeXml(m[1]);
    const pair = edgePairFromId(id);
    const arrow = pair.indexOf('->');
    const source = arrow > 0 ? pair.slice(0, arrow) : '';
    const target = arrow > 0 ? pair.slice(arrow + 2) : '';
    edges.push({ id, source, target, pts: _samplePathD(m[2], steps) });
  }

  const pills = [];
  const pillRe = /<g class="topo-pill"[^>]*transform="translate\(([^,]+),([^)]+)\)"[^>]*>\s*<rect x="([^"]+)" y="([^"]+)" width="([^"]+)" height="([^"]+)"/g;
  while ((m = pillRe.exec(html))) {
    const tx = Number(m[1]);
    const ty = Number(m[2]);
    pills.push({ x: tx + Number(m[3]), y: ty + Number(m[4]), w: Number(m[5]), h: Number(m[6]) });
  }

  let nodeOverlaps = 0;
  for (let i = 0; i < nodes.length; i++) {
    for (let j = i + 1; j < nodes.length; j++) {
      if (rectsOverlap(nodes[i], nodes[j], -0.5)) nodeOverlaps++;
    }
  }

  let edgeThroughVertex = 0;
  for (const e of edges) {
    for (const n of nodes) {
      if (n.id === e.source || n.id === e.target) continue;
      for (let i = 0; i < e.pts.length - 1; i++) {
        if (_segHitsBox(e.pts[i], e.pts[i + 1], n)) {
          edgeThroughVertex++;
          break;
        }
      }
    }
  }

  let edgeCrossings = 0;
  const eBbox = edges.map((e) => {
    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    for (const [x, y] of e.pts) {
      if (x < minX) minX = x;
      if (y < minY) minY = y;
      if (x > maxX) maxX = x;
      if (y > maxY) maxY = y;
    }
    return { minX, minY, maxX, maxY };
  });
  for (let i = 0; i < edges.length; i++) {
    for (let j = i + 1; j < edges.length; j++) {
      const a = eBbox[i];
      const b = eBbox[j];
      if (a.maxX < b.minX || b.maxX < a.minX || a.maxY < b.minY || b.maxY < a.minY) continue;
      let hit = false;
      for (let p = 0; p < edges[i].pts.length - 1 && !hit; p++) {
        for (let q = 0; q < edges[j].pts.length - 1; q++) {
          if (_segCross(edges[i].pts[p], edges[i].pts[p + 1], edges[j].pts[q], edges[j].pts[q + 1])) {
            hit = true;
            break;
          }
        }
      }
      if (hit) edgeCrossings++;
    }
  }

  const portHits = new Map();
  for (const e of edges) {
    if (!e.pts.length) continue;
    const s = e.pts[0];
    const t = e.pts[e.pts.length - 1];
    const sk = `${e.source}@${s[0].toFixed(1)},${s[1].toFixed(1)}`;
    const tk = `${e.target}@${t[0].toFixed(1)},${t[1].toFixed(1)}`;
    portHits.set(sk, (portHits.get(sk) || 0) + 1);
    portHits.set(tk, (portHits.get(tk) || 0) + 1);
  }
  let stackedPorts = 0;
  for (const c of portHits.values()) if (c > 1) stackedPorts += (c - 1);

  let pillOverlaps = 0;
  for (let i = 0; i < pills.length; i++) {
    for (let j = i + 1; j < pills.length; j++) {
      if (rectsOverlap(pills[i], pills[j], 0)) pillOverlaps++;
    }
    for (const n of nodes) {
      if (rectsOverlap(pills[i], n, 0)) pillOverlaps++;
    }
  }

  const score = 20 * edgeThroughVertex + 10 * edgeCrossings + 5 * nodeOverlaps + 10 * pillOverlaps;
  return {
    nodes: nodes.length,
    edges: edges.length,
    pills: pills.length,
    nodeOverlaps,
    edgeThroughVertex,
    edgeCrossings,
    stackedPorts,
    pillOverlaps,
    score,
  };
}

// ---- Inspector ----

function sheetHeaderHtml(title, targetId) {
  return `<div class="sheet-handle">
    <h2 class="insp-title">${escHtml(title)}</h2>
    <button type="button" class="btn btn-icon-sm" data-toggle-side="${escHtml(targetId)}" aria-label="Close inspector">×</button>
  </div>`;
}

function renderTopoInspector(rawGraph, ag, edges, focusId, selEdgeId, ctx) {
  const el = document.getElementById('topoInspector');
  if (!el) return;
  const labelOf = (id) => ag.nodes.find((n) => n.id === id)?.label || rawGraph.nodes.find((n) => n.id === id)?.label || id;

  if (selEdgeId) {
    const e = edges.find((x) => x.id === selEdgeId);
    if (e) {
      const rules = (!e.aggregated && typeof findBackingRules === 'function')
        ? findBackingRules(e.source, e.target, e.action)
        : [];
      const firstPort = e.ports[0] && /^\d+$/.test(e.ports[0]) ? parseInt(e.ports[0], 10) : 443;
      const viol = ctx.violationsMap.get(e.id);
      const fmtHostInline = (spec) => {
        const h = typeof window.lookupHost === 'function' ? window.lookupHost(spec) : null;
        return h ? `${escHtml(spec)} <span class="host-badge">${escHtml(h.hostname)}</span>` : escHtml(spec);
      };
      const trafficCard = e.has_stats
        ? `<div class="flow-row mono" style="font-size:11px;">
            <div style="display:flex; justify-content:space-between; gap:6px; margin-bottom:3px;">
              <strong>Traffic &amp; Decay</strong>
              <span class="badge ${e.all_zero_hit ? 'b-medium' : 'b-pass'}">${e.all_zero_hit ? 'ZERO-HIT' : 'ACTIVE'}</span>
            </div>
            <div>Packets: <strong>${Number(e.packets || 0).toLocaleString()}</strong> · Bytes: <strong>${Number(e.bytes || 0).toLocaleString()}</strong></div>
            <div class="text-muted">Active rules: ${escHtml(Number(e.active_rules || 0))} · Zero-hit rules: ${escHtml(Number(e.zero_hit_rules || 0))}${e.max_decay_days != null ? ` · Max decay: ${escHtml(Number(e.max_decay_days))}d` : ''}</div>
          </div>`
        : `<div class="flow-row text-muted" style="font-size:11px;">Traffic stats: <strong>Unknown</strong> (no live pf counters in this snapshot)</div>`;
      el.innerHTML = `
        ${sheetHeaderHtml('Flow Inspector', 'topoInspector')}
        <div class="insp-title">
          <h2 class="insp-title-desktop">${escHtml(labelOf(e.source))} → ${escHtml(labelOf(e.target))}</h2>
          <span class="badge b-${escHtml(e.action)}">${escHtml(e.action)}</span>
        </div>
        ${viol ? `<div class="flow-row"><span class="badge b-${viol.severity === 'critical' ? 'block' : 'reject'}">${escHtml(viol.severity)}</span> ${escHtml(viol.reason)}</div>` : ''}
        ${trafficCard}
        <div class="text-muted" style="font-size:11.5px;">Ports: ${(e.ports || []).map((p) => `<span class="chip">${escHtml(p)}</span>`).join('') || '<span class="chip">any</span>'}</div>
        ${e.aggregated
          ? `<div class="text-secondary" style="font-size:12px;">Aggregated tier flow (${e.memberEdgeIds?.length || 1} zone pairs, ${e.rule_count} rules). Expand either tier to inspect individual backing rules.</div>`
          : `<button type="button" class="btn btn-primary" data-sim-src="${escHtml(e.source)}" data-sim-dst="${escHtml(e.target)}" data-sim-port="${firstPort}">Simulate This Flow →</button>
             <div>
               <h3 class="insp-sec">Backing Rules (${rules.length})</h3>
               ${rules.map((r) => `
                 <button type="button" class="flow-row flow-row-btn" data-jump-rule="${escHtml(r.id)}">
                   <div style="display:flex; justify-content:space-between; margin-bottom:3px; gap:6px;">
                     <span class="mono" style="font-weight:600;">#${escHtml(r.order)} ${r.floating ? '(FLT)' : escHtml(r.interface)}</span>
                     <span class="badge b-${escHtml(r.action)}">${escHtml(r.action)}</span>
                   </div>
                   <div class="mono text-accent" style="font-size:11px;">${fmtHostInline(r.src)} → ${fmtHostInline(r.dst)}${r.dst_port ? ':' + escHtml(r.dst_port) : ''}</div>
                   <div class="text-muted" style="font-size:11px; margin-top:2px;">${escHtml(r.description || '-')}</div>
                 </button>`).join('') || '<div class="text-muted" style="font-size:12px;">No direct rules matched.</div>'}
             </div>`}`;
      return;
    }
  }

  if (ctx.view === 'blast' && ctx.blast && ctx.blast.sourceId) {
    const srcNode = ag.nodes.find((n) => n.id === ctx.blast.sourceId);
    const reachable = [...ctx.blast.hops.entries()]
      .filter(([, h]) => h > 0)
      .sort((a, b) => a[1] - b[1] || a[0].localeCompare(b[0]));
    const stoppedByPair = new Map();
    [...ctx.blast.stoppedEdges]
      .map((eid) => ag.edges.find((x) => x.id === eid))
      .filter(Boolean)
      .forEach((be) => {
        const pk = `${be.source}->${be.target}`;
        const prev = stoppedByPair.get(pk);
        if (!prev) stoppedByPair.set(pk, { source: be.source, target: be.target, shadowed: be.action === 'pass' });
        else if (be.action === 'pass') prev.shadowed = true;
      });
    const blockedPairs = [...stoppedByPair.values()];
    const hasCollapsedTiers = TOPO_STATE.grouped && ag.nodes.some((n) => n.isTierSummary);
    el.innerHTML = `
      ${sheetHeaderHtml('Blast Radius', 'topoInspector')}
      <div class="insp-title">
        <h2 class="insp-title-desktop">${escHtml(srcNode?.label || ctx.blast.sourceId)}</h2>
        <span class="badge b-block">SOURCE</span>
      </div>
      <div class="text-secondary" style="font-size:12px;">What-if lateral reachability from <strong class="text-block">${escHtml(srcNode?.label || ctx.blast.sourceId)}</strong>. Explicit block boundaries stop propagation. Transit back through Internet or WAN edge is blocked.</div>
      ${hasCollapsedTiers ? `<div class="text-muted" style="font-size:11.5px;">Collapsed tiers aggregate member zones. Expand tiers for per-VLAN blast precision.</div>` : ''}
      <div>
        <h3 class="insp-sec">Reachable Zones (${reachable.length})</h3>
        ${reachable.map(([id, hop]) => `<div class="flow-row" style="display:flex; justify-content:space-between; align-items:center;"><span>${escHtml(labelOf(id))}</span><span class="chip text-warn mono">H${hop}</span></div>`).join('') || '<div class="text-muted" style="font-size:12px;">No lateral reachability found.</div>'}
      </div>
      <div>
        <h3 class="insp-sec">Block Boundaries (${blockedPairs.length})</h3>
        ${blockedPairs.slice(0, 20).map((be) => `<div class="flow-row" style="display:flex; justify-content:space-between; align-items:center;"><span>${escHtml(labelOf(be.source))} → ${escHtml(labelOf(be.target))}</span><span class="badge b-block">${be.shadowed ? 'shadowed' : 'stop'}</span></div>`).join('') || '<div class="text-muted" style="font-size:12px;">None hit.</div>'}
      </div>
      <button type="button" class="btn" data-action="topo-reset">Clear Blast Source</button>`;
    return;
  }

  if (!focusId) {
    const passCount = ag.edges.filter((e) => e.action === 'pass').length;
    const blockCount = ag.edges.filter((e) => e.action !== 'pass').length;
    const viewLabel = { all: 'All Flows', reachability: 'Allow / Reachability', violations: 'Trust Violations', blast: 'Blast Radius' }[ctx.view] || ctx.view;
    const hiddenNote = ctx.view === 'reachability' && blockCount > 0
      ? `<div class="text-muted" style="font-size:11.5px;">${blockCount} block edges hidden for clarity. Focus a zone or choose <strong style="font-weight:600;">All</strong> to reveal them.</div>`
      : '';
    const violNote = ctx.view === 'violations'
      ? `<div class="flow-row"><span class="text-warn mono" style="font-weight:600;">${ctx.violationsMap.size}</span> inward-piercing or broad allow flows</div>`
      : '';
    const blastNote = ctx.view === 'blast'
      ? `<div class="text-secondary" style="font-size:12px;">Click any zone card to simulate compromise and trace lateral reachability.</div>`
      : '';
    el.innerHTML = `
      ${sheetHeaderHtml('Topology Overview', 'topoInspector')}
      <div class="insp-title"><h2 class="insp-title-desktop">Topology Overview</h2><span class="chip">${rawGraph.nodes.length} zones</span></div>
      <div class="text-secondary" style="font-size:12px;">Layout: <strong class="text-accent mono" style="text-transform:uppercase; font-weight:600;">${escHtml(TOPO_STATE.layout)}</strong> · View: <strong style="font-weight:600;">${escHtml(viewLabel)}</strong>${TOPO_STATE.grouped ? ' · Tiered' : ''}.</div>
      <div class="flow-row"><span class="text-allow mono" style="font-weight:600;">${passCount}</span> allow flows${TOPO_STATE.grouped ? ' (active view)' : ''}</div>
      <div class="flow-row"><span class="text-block mono" style="font-weight:600;">${blockCount}</span> block flows${TOPO_STATE.grouped ? ' (active view)' : ''}</div>
      ${violNote}${hiddenNote}${blastNote}
      <div class="text-muted" style="font-size:11.5px;">Scroll zooms toward your cursor. Drag background to pan. Double-click to fit. Click a dashed tier card to expand.</div>`;
    return;
  }

  const node = ag.nodes.find((n) => n.id === focusId);
  const outEdges = edges.filter((e) => e.source === focusId);
  const inEdges = edges.filter((e) => e.target === focusId);
  const labelNote = ctx.culledPills > 0
    ? `<div class="text-muted" style="font-size:11px;">Showing ${ctx.shownPills} of ${ctx.shownPills + ctx.culledPills} edge labels on canvas to prevent overlap; all flows are listed below.</div>`
    : '';

  const fmtRows = (list, dir) =>
    list.length
      ? list.map((e) => {
          const fp = e.ports[0] && /^\d+$/.test(e.ports[0]) ? parseInt(e.ports[0], 10) : 443;
          return `
    <div class="flow-row">
      <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:4px; gap:6px;">
        <button type="button" class="btn-ghost" style="padding:0; border:none; color:var(--text); font-weight:600; cursor:pointer; font-size:12px; text-align:left;" data-select-edge="${escHtml(e.id)}">${dir === 'out' ? '→ ' + escHtml(labelOf(e.target)) : '← ' + escHtml(labelOf(e.source))}</button>
        <span class="badge b-${escHtml(e.action)}">${escHtml(e.action)}</span>
      </div>
      <div style="display:flex; justify-content:space-between; align-items:center; gap:6px; flex-wrap:wrap;">
        <div>${(e.ports || []).map((p) => `<span class="chip">${escHtml(p)}</span>`).join('') || '<span class="chip">any</span>'}</div>
        ${e.aggregated ? '' : `<button type="button" class="btn btn-sm" data-sim-src="${escHtml(e.source)}" data-sim-dst="${escHtml(e.target)}" data-sim-port="${fp}">Test</button>`}
      </div>
    </div>`;
        }).join('')
      : '<div class="text-muted" style="font-size:12px; margin-bottom:8px;">None</div>';

  const zoneHosts = (node?.cidr && typeof window.hostsForCidr === 'function')
    ? window.hostsForCidr(node.cidr)
    : [];
  const hostsSec = zoneHosts.length
    ? `<div><h3 class="insp-sec">Resolved Hosts (${zoneHosts.length})</h3>${zoneHosts
        .slice(0, 12)
        .map((h) => `<div class="flow-row mono" style="display:flex; justify-content:space-between; gap:6px; font-size:11px;"><span><strong>${escHtml(h.hostname)}</strong>${h.domain ? `<span class="text-muted">.${escHtml(h.domain)}</span>` : ''}</span><span class="text-accent">${escHtml(h.ip)}</span></div>`)
        .join('')}${zoneHosts.length > 12 ? `<div class="text-muted" style="font-size:11px;">+${zoneHosts.length - 12} more in Host Directory</div>` : ''}</div>`
    : '';

  el.innerHTML = `
    ${sheetHeaderHtml('Zone Inspector', 'topoInspector')}
    <div class="insp-title">
      <h2 class="insp-title-desktop">${escHtml(node ? node.label : focusId)}</h2>
      ${TOPO_STATE.locked ? '<span class="chip text-accent">LOCKED</span>' : '<span class="chip">PREVIEW</span>'}
    </div>
    <div class="mono text-muted" style="font-size:11.5px;">${escHtml(node?.cidr || node?.device || '')} · ${node?.rule_count || 0} rules</div>
    ${labelNote}
    ${hostsSec}
    <div><h3 class="insp-sec">Outbound Flows (${outEdges.length})</h3>${fmtRows(outEdges, 'out')}</div>
    <div><h3 class="insp-sec">Inbound Flows (${inEdges.length})</h3>${fmtRows(inEdges, 'in')}</div>
    ${focusId !== 'any' && !focusId.startsWith('tier:') ? `<button type="button" class="btn btn-primary" data-filter-node="${escHtml(focusId)}">Inspect ${escHtml(node?.label || focusId)} Rules</button>` : ''}`;
}

window.routeScore = routeScore;
window.buildDrawioXml = buildDrawioXml;
window.exportTopoDrawio = exportTopoDrawio;
window.setTopoView = setTopoView;
window.setTopoGrouped = setTopoGrouped;
window.toggleTopoTier = toggleTopoTier;
window.toggleExpandAllTiers = toggleExpandAllTiers;
window.setTopoAnimateFlow = setTopoAnimateFlow;
window.setTopoTrafficOverlay = setTopoTrafficOverlay;
