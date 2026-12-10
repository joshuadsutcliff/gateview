// Gateview Geo-IP World Map (2D SVG) + 3D Orthographic Globe + Live Log Stream (100% Offline)

const GEO_STATE = {
  view: 'split',          // split | map | logs
  mode: '2d',             // 2d | 3d
  demo: true,             // true = synthetic RFC 5737 demo, false = live OPNsense
  polling: false,
  pollTimer: null,
  logFilter: 'all',       // all | pass | block | staged
  countryFilter: null,    // ISO code or null
  data: null,
  blocked: new Set(),
  stageHistory: [],       // stack of previous blocked country arrays for Undo
  pushMode: 'alias_only', // alias_only | alias_and_rule
  lastPushPreview: null,
  home: { lat: 39.7, lon: -104.9, label: 'Firewall' },
  // 2D pan/zoom state (world coords 1000 x 500)
  zoom2d: 1,
  panX: 0,
  panY: 0,
  panning2d: false,
  panStartX: 0,
  panStartY: 0,
  panOrigX: 0,
  panOrigY: 0,
  didDrag2d: false,
  // 3D globe state
  globeRotLon: -35,
  globeRotLat: 22,
  globeZoom: 1,
  globeSpin: true,
  globeRaf: null,
  dragging3d: false,
  didDrag3d: false,
  dragX: 0,
  dragY: 0,
  globeHits: [],          // [{ x, y, r, code }] for 3D hover & click
};

const GEO_LAT_MAX = 84;
const GEO_LAT_MIN = -60;

function getGeoPalette() {
  const styles = getComputedStyle(document.documentElement);
  const isLight = document.documentElement.getAttribute('data-theme') === 'light';
  const v = (name, fallback) => (styles.getPropertyValue(name) || '').trim() || fallback;
  return {
    isLight,
    canvas: v('--bg-canvas', isLight ? '#eef3f9' : '#06090f'),
    ocean: isLight ? '#dce7f4' : '#09101d',
    land: isLight ? '#c5d5e8' : '#182438',
    landStroke: isLight ? 'rgba(30, 41, 59, 0.36)' : 'rgba(148, 163, 184, 0.32)',
    graticule: isLight ? 'rgba(15, 23, 42, 0.08)' : 'rgba(56, 189, 248, 0.07)',
    globeRim: isLight ? 'rgba(14, 116, 144, 0.42)' : 'rgba(56, 189, 248, 0.36)',
    text: v('--text', isLight ? '#0f172a' : '#e6edf7'),
    muted: v('--muted', isLight ? '#475569' : '#8b9bb4'),
    cyan: v('--cyan', isLight ? '#0e7490' : '#38bdf8'),
    emerald: v('--emerald', isLight ? '#047857' : '#34d399'),
    rose: v('--rose', isLight ? '#be123c' : '#fb7185'),
    amber: v('--amber', isLight ? '#b45309' : '#fbbf24'),
    markerIdle: isLight ? '#64748b' : '#475569',
    labelBg: isLight ? 'rgba(255, 255, 255, 0.88)' : 'rgba(8, 12, 19, 0.82)',
  };
}

async function loadGeoTraffic() {
  const res = await fetch(`/api/geoip/traffic?demo=${GEO_STATE.demo ? 1 : 0}`);
  if (!res.ok) return;
  GEO_STATE.data = await res.json();
  GEO_STATE.blocked = new Set(GEO_STATE.data.blocked_countries || []);
  renderGeoAll();
}

function setGeoView(view, btn) {
  GEO_STATE.view = view;
  document.querySelectorAll('#geoViewGroup .pill').forEach(p => p.classList.remove('active'));
  if (btn) btn.classList.add('active');
  document.getElementById('geoMapPane')?.classList.toggle('hidden', view === 'logs');
  document.getElementById('geoSplitter')?.classList.toggle('hidden', view !== 'split');
  document.getElementById('geoLogPane')?.classList.toggle('hidden', view === 'map');
  if (view !== 'logs') renderGeoMap();
}

function setGeoMode(mode, btn) {
  GEO_STATE.mode = mode;
  document.querySelectorAll('#geoModeGroup .pill').forEach(p => p.classList.remove('active'));
  if (btn) btn.classList.add('active');
  document.getElementById('geoSvg')?.classList.toggle('hidden', mode !== '2d');
  document.getElementById('geoGlobeCanvas')?.classList.toggle('hidden', mode !== '3d');
  document.getElementById('geoSpinBtn')?.classList.toggle('hidden', mode !== '3d');
  hideGeoTooltip();
  updateGeoZoomReadout();
  if (mode === '3d') startGlobeLoop();
  else stopGlobeLoop();
  renderGeoMap();
}

function setGeoSourceMode(mode, btn) {
  GEO_STATE.demo = mode !== 'live';
  document.querySelectorAll('#geoSourceGroup .pill').forEach(p => {
    p.classList.toggle('active', p.dataset.src === (GEO_STATE.demo ? 'demo' : 'live'));
  });
  if (btn) btn.classList.add('active');
  loadGeoTraffic();
}

function toggleGeoPoll() {
  GEO_STATE.polling = !GEO_STATE.polling;
  if (GEO_STATE.pollTimer) {
    clearInterval(GEO_STATE.pollTimer);
    GEO_STATE.pollTimer = null;
  }
  if (GEO_STATE.polling) {
    GEO_STATE.pollTimer = setInterval(loadGeoTraffic, 5000);
  }
  renderGeoSourceState();
}

function setGeoLogFilter(f, btn) {
  GEO_STATE.logFilter = f;
  document.querySelectorAll('#geoLogFilterGroup .pill').forEach(p => p.classList.remove('active'));
  if (btn) btn.classList.add('active');
  renderGeoLogs();
}

function setGeoCountryFilter(code) {
  GEO_STATE.countryFilter = (GEO_STATE.countryFilter === code) ? null : code;
  renderCountrySummaryBar();
  renderGeoLogs();
}

function clearGeoCountryFilter() {
  GEO_STATE.countryFilter = null;
  renderCountrySummaryBar();
  renderGeoLogs();
}

function pushStageUndoSnapshot() {
  GEO_STATE.stageHistory.push([...GEO_STATE.blocked]);
  if (GEO_STATE.stageHistory.length > 25) GEO_STATE.stageHistory.shift();
}

async function toggleCountryBlock(code) {
  if (!code || code === 'LOCAL' || code === 'UNKNOWN') return;
  pushStageUndoSnapshot();
  if (GEO_STATE.blocked.has(code)) GEO_STATE.blocked.delete(code);
  else GEO_STATE.blocked.add(code);
  await persistGeoBlocklist();
  renderGeoAll();
}

async function undoGeoStage() {
  if (!GEO_STATE.stageHistory.length) return;
  const prev = GEO_STATE.stageHistory.pop();
  GEO_STATE.blocked = new Set(prev);
  await persistGeoBlocklist();
  renderGeoAll();
}

async function clearGeoStage() {
  if (!GEO_STATE.blocked.size) return;
  pushStageUndoSnapshot();
  GEO_STATE.blocked.clear();
  await persistGeoBlocklist();
  renderGeoAll();
}

async function persistGeoBlocklist() {
  await fetch('/api/geoip/blocklist', {
    method: 'PUT',
    headers: csrfHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ countries: [...GEO_STATE.blocked] }),
  });
}

// ---- Push Preview Modal ----
async function openGeoPushModal(focusPush) {
  const countries = [...GEO_STATE.blocked].sort();
  if (!countries.length) {
    const bar = document.getElementById('geoImpactBar');
    if (bar) {
      bar.innerHTML = `<span style="color:var(--amber); font-weight:600;">Stage at least one country first (click a country card or map marker).</span>`;
    }
    return;
  }
  const msgEl = document.getElementById('geoPushStatusMsg');
  if (msgEl) msgEl.textContent = '';
  openModal('geoPushModal');
  await refreshGeoPushPreview();
  if (focusPush) {
    document.getElementById('geoExecutePushBtn')?.focus();
  }
}

async function setGeoPushMode(mode) {
  GEO_STATE.pushMode = mode === 'alias_and_rule' ? 'alias_and_rule' : 'alias_only';
  document.querySelectorAll('#geoPushModeGroup .pill').forEach(p => {
    p.classList.toggle('active', p.dataset.pmode === GEO_STATE.pushMode);
  });
  await refreshGeoPushPreview();
}

async function refreshGeoPushPreview() {
  const countries = [...GEO_STATE.blocked].sort();
  const outEl = document.getElementById('geoPushOutput');
  const diffEl = document.getElementById('geoPushDiffBox');
  const scopeBadge = document.getElementById('geoPushScopeBadge');
  const pushBtn = document.getElementById('geoExecutePushBtn');
  if (outEl) outEl.textContent = 'Computing dry-run diff...';

  const res = await fetch('/api/geoip/push-opnsense', {
    method: 'POST',
    headers: csrfHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({
      countries,
      dry_run: true,
      push_mode: GEO_STATE.pushMode,
    }),
  });
  if (!res.ok) {
    if (outEl) outEl.textContent = `Dry-run preview failed: ${await res.text()}`;
    return;
  }
  const body = await res.json();
  GEO_STATE.lastPushPreview = body;

  const isBoth = body.push_mode === 'alias_and_rule';
  if (scopeBadge) {
    scopeBadge.textContent = isBoth ? 'Alias + WAN Block Rule' : 'Alias Only';
    scopeBadge.style.color = isBoth ? 'var(--amber)' : 'var(--cyan)';
  }

  const d = body.diff || { added: [], removed: [], unchanged: [], diff_source: 'new_alias' };
  const sourceLabel = d.diff_source === 'live_opnsense_alias'
    ? 'Live OPNsense Alias'
    : d.diff_source === 'snapshot_alias'
      ? 'Active Snapshot Alias'
      : 'New Alias';
  const fmtList = (arr, color, prefix) => arr.length
    ? `<span style="color:${color}; font-family:var(--mono); font-weight:700;">${prefix}${escHtml(arr.join(', '))}</span>`
    : `<span style="color:var(--muted); font-family:var(--mono);">None</span>`;

  if (diffEl) {
    diffEl.innerHTML = `
      <div style="width:100%; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:6px;">
        <span><strong>Dry-Run Diff</strong> <span style="color:var(--muted);">(vs ${escHtml(sourceLabel)})</span></span>
        <span style="font-family:var(--mono); font-size:11px; color:var(--muted);">
          Alias: <strong style="color:var(--emerald);">Yes</strong> · WAN Rule: <strong style="color:${isBoth ? 'var(--amber)' : 'var(--muted)'};">${isBoth ? 'Yes' : 'No (alias only)'}</strong>
        </span>
      </div>
      <div><span style="color:var(--muted);">Added:</span> ${fmtList(d.added, 'var(--emerald)', '+')}</div>
      <div><span style="color:var(--muted);">Removed:</span> ${fmtList(d.removed, 'var(--rose)', '−')}</div>
      <div><span style="color:var(--muted);">Unchanged:</span> ${fmtList(d.unchanged, 'var(--muted)', '=')}</div>
    `;
  }

  if (outEl) {
    outEl.textContent = body.opnsense_snippet || JSON.stringify(body, null, 2);
  }
  if (pushBtn) {
    pushBtn.disabled = !body.target_configured;
    pushBtn.title = body.target_configured
      ? `Push to ${body.target_url}`
      : 'Configure an OPNsense fleet target in Fleet & Snapshots first';
    pushBtn.textContent = isBoth ? 'Push Alias + WAN Rule' : 'Push Alias to OPNsense';
  }
}

async function copyGeoPushSnippet() {
  const txt = document.getElementById('geoPushOutput')?.textContent || '';
  if (!txt) return;
  try {
    await navigator.clipboard.writeText(txt);
    const btn = document.getElementById('geoCopySnippetBtn');
    if (btn) {
      btn.textContent = 'Copied';
      setTimeout(() => { btn.textContent = 'Copy Snippet'; }, 1500);
    }
  } catch (e) {
    // Fallback if clipboard API unavailable
  }
}

async function executeGeoIpPush() {
  const countries = [...GEO_STATE.blocked].sort();
  if (!countries.length) return;
  const scopeTxt = GEO_STATE.pushMode === 'alias_and_rule'
    ? 'Gateview_GeoIP_Block alias AND WAN inbound block rule'
    : 'Gateview_GeoIP_Block alias only';
  if (!confirm(`Push ${scopeTxt} (${countries.join(', ')}) to live OPNsense?`)) return;

  const msgEl = document.getElementById('geoPushStatusMsg');
  if (msgEl) {
    msgEl.style.color = 'var(--cyan)';
    msgEl.textContent = 'Pushing to OPNsense...';
  }
  const res = await fetch('/api/geoip/push-opnsense', {
    method: 'POST',
    headers: csrfHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({
      countries,
      dry_run: false,
      push_mode: GEO_STATE.pushMode,
    }),
  });
  if (!res.ok) {
    if (msgEl) {
      msgEl.style.color = 'var(--rose)';
      msgEl.textContent = `Push failed: ${await res.text()}`;
    }
    return;
  }
  const body = await res.json();
  if (msgEl) {
    msgEl.style.color = 'var(--emerald)';
    msgEl.textContent = `Pushed ${countries.length} countries (${body.push_mode}) to ${body.target}.`;
  }
  document.getElementById('geoPushOutput').textContent = JSON.stringify(body, null, 2);
}

// ---- Top-Level Render ----
function renderGeoAll() {
  renderGeoSourceState();
  renderGeoNoticeBar();
  renderGeoImpactBar();
  renderCountrySummaryBar();
  renderGeoMap();
  renderGeoLogs();
}

function renderGeoSourceState() {
  const d = GEO_STATE.data;
  const isDemo = !d || d.source_mode === 'demo' || d.demo_mode;
  const badge = document.getElementById('geoSourceBadge');
  if (badge) {
    badge.className = `geo-status-pill ${isDemo ? 'geo-status-demo' : 'geo-status-live'}`;
    badge.innerHTML = `<span class="geo-status-dot"></span><span>${isDemo ? 'Synthetic Demo · RFC 5737' : 'Live OPNsense Filter Logs'}</span>`;
  }
  document.querySelectorAll('#geoSourceGroup .pill').forEach(p => {
    p.classList.toggle('active', p.dataset.src === (GEO_STATE.demo ? 'demo' : 'live'));
  });
  const pollBtn = document.getElementById('geoPollBtn');
  if (pollBtn) {
    pollBtn.textContent = GEO_STATE.polling ? 'Pause Poll (5s)' : 'Resume Poll (5s)';
    pollBtn.style.borderColor = GEO_STATE.polling ? 'var(--emerald)' : '';
    pollBtn.style.color = GEO_STATE.polling ? 'var(--emerald)' : '';
  }
  const freshEl = document.getElementById('geoFreshness');
  if (freshEl && d?.fetched_at) {
    const dt = new Date(d.fetched_at);
    const ts = isNaN(dt.getTime()) ? d.fetched_at.slice(11, 19) : dt.toTimeString().slice(0, 8);
    freshEl.textContent = `Updated ${ts}`;
  }
}

function renderGeoNoticeBar() {
  const el = document.getElementById('geoNoticeBar');
  if (!el || !GEO_STATE.data) return;
  const d = GEO_STATE.data;
  const parts = [];

  if (d.fallback_reason && !GEO_STATE.demo) {
    parts.push(`<span style="color:var(--amber); font-weight:600;">${escHtml(d.fallback_reason)}</span>`);
  }
  const mmdb = d.mmdb_status;
  if (mmdb && !mmdb.loaded) {
    const unk = d.unknown_count ? ` (${d.unknown_count} unresolved live flows)` : '';
    parts.push(
      `<span>GeoIP MMDB not installed${escHtml(unk)}. Live public IPs resolve to <code>UNKNOWN</code> (never guessed). Drop free <code>GeoLite2-Country.mmdb</code> into <code>${escHtml(mmdb.expected_path)}</code> or set <code>${escHtml(mmdb.env_var)}</code>.</span>`
    );
  } else if (mmdb && mmdb.loaded) {
    parts.push(`<span style="color:var(--emerald);">GeoIP MMDB active: <code>${escHtml(mmdb.path || mmdb.expected_path)}</code></span>`);
  }

  if (!parts.length) {
    el.classList.add('hidden');
    el.innerHTML = '';
    return;
  }
  el.classList.remove('hidden');
  el.innerHTML = `<div style="display:flex; flex-wrap:wrap; gap:10px; align-items:center;">${parts.join(' · ')}</div>`;
}

function renderGeoImpactBar() {
  const el = document.getElementById('geoImpactBar');
  const undoBtn = document.getElementById('geoUndoBtn');
  const clearBtn = document.getElementById('geoClearBtn');
  if (undoBtn) undoBtn.disabled = GEO_STATE.stageHistory.length === 0;
  if (clearBtn) clearBtn.disabled = GEO_STATE.blocked.size === 0;
  if (!el || !GEO_STATE.data) return;

  const codes = [...GEO_STATE.blocked].sort();
  if (!codes.length) {
    el.innerHTML = `<span style="color:var(--muted);">Click a country card to filter logs, or click <b>Stage</b> / a map marker to stage a Geo-IP blocklist.</span>`;
    return;
  }
  const flows = (GEO_STATE.data.flows_by_country || []).filter(f => GEO_STATE.blocked.has(f.code));
  const dropPass = flows.reduce((a, f) => a + f.pass_count, 0);
  const dropBlock = flows.reduce((a, f) => a + f.block_count, 0);
  const passColor = dropPass > 0 ? 'var(--amber)' : 'var(--emerald)';
  el.innerHTML = `<span style="color:var(--amber); font-weight:700;">Staged Block (${codes.length}):</span> `
    + `<span style="font-family:var(--mono); font-weight:700;">${escHtml(codes.join(', '))}</span>`
    + ` · Blocking ${escHtml(codes.join(', '))} affects <strong style="color:${passColor};">${dropPass} allowed</strong> flows and <strong style="color:var(--rose);">${dropBlock} blocked</strong> flows`;
}

function renderCountrySummaryBar() {
  const el = document.getElementById('geoCountryBar');
  if (!el || !GEO_STATE.data) return;
  const flows = [...(GEO_STATE.data.flows_by_country || [])];
  const byCode = new Map(flows.map(f => [f.code, f]));

  // Include staged countries that have 0 active flows so operator can always unstage them
  const countryLookup = new Map((GEO_STATE.data.countries || []).map(c => [c.code, c]));
  for (const code of GEO_STATE.blocked) {
    if (!byCode.has(code)) {
      const meta = countryLookup.get(code) || { code, name: code };
      flows.push({
        code,
        name: meta.name,
        pass_count: 0,
        block_count: 0,
        sample_ips: [],
        sample_ports: [],
        sample_asns: [],
      });
    }
  }

  flows.sort((a, b) => {
    const aStaged = GEO_STATE.blocked.has(a.code) ? 1 : 0;
    const bStaged = GEO_STATE.blocked.has(b.code) ? 1 : 0;
    if (b.block_count !== a.block_count) return b.block_count - a.block_count;
    const totDiff = (b.block_count + b.pass_count) - (a.block_count + a.pass_count);
    if (totDiff !== 0) return totDiff;
    if (bStaged !== aStaged) return bStaged - aStaged;
    return a.code.localeCompare(b.code);
  });

  if (!flows.length) {
    el.innerHTML = `<span style="font-size:11.5px; color:var(--muted);">No geo-resolved country flows in current window.</span>`;
    return;
  }

  el.innerHTML = flows.map(f => {
    const staged = GEO_STATE.blocked.has(f.code);
    const activeFilter = GEO_STATE.countryFilter === f.code;
    return `<div class="geo-cc-card ${staged ? 'is-staged' : ''} ${activeFilter ? 'filter-active' : ''}" onclick="setGeoCountryFilter('${escJs(f.code)}')" title="Click to filter logs by ${escHtml(f.name)}">
      <div class="geo-cc-meta">
        <div class="geo-cc-title">
          <span>${escHtml(f.code)}</span>
          <span style="font-weight:500; font-family:var(--sans); color:var(--muted);">${escHtml(f.name)}</span>
        </div>
        <div class="geo-cc-counts">
          <span style="color:${f.block_count ? 'var(--rose)' : 'var(--muted)'};">${f.block_count} blk</span> ·
          <span style="color:${f.pass_count ? 'var(--emerald)' : 'var(--muted)'};">${f.pass_count} pass</span>
        </div>
      </div>
      <button class="geo-stage-btn ${staged ? 'staged' : ''}" onclick="event.stopPropagation(); toggleCountryBlock('${escJs(f.code)}')" title="${staged ? 'Remove from staged blocklist' : 'Stage country for blocklist'}">
        ${staged ? 'Staged' : 'Stage'}
      </button>
    </div>`;
  }).join('');
}

// ---- Map Zoom / Pan Controls ----
function updateGeoZoomReadout() {
  const el = document.getElementById('geoZoomPct');
  if (!el) return;
  const z = GEO_STATE.mode === '2d' ? GEO_STATE.zoom2d : GEO_STATE.globeZoom;
  el.textContent = `${Math.round(z * 100)}%`;
}

function zoomGeoView(factor) {
  if (GEO_STATE.mode === '2d') {
    const prev = GEO_STATE.zoom2d;
    const next = Math.max(1, Math.min(5, prev * factor));
    // Zoom around center of current viewBox
    const W = 1000, H = 500;
    const cx = GEO_STATE.panX + (W / prev) / 2;
    const cy = GEO_STATE.panY + (H / prev) / 2;
    GEO_STATE.zoom2d = next;
    GEO_STATE.panX = cx - (W / next) / 2;
    GEO_STATE.panY = cy - (H / next) / 2;
    clamp2DPan();
    apply2DViewBox();
  } else {
    GEO_STATE.globeZoom = Math.max(0.75, Math.min(2.6, GEO_STATE.globeZoom * factor));
    renderGeo3D();
  }
  updateGeoZoomReadout();
}

function resetGeoView() {
  if (GEO_STATE.mode === '2d') {
    GEO_STATE.zoom2d = 1;
    GEO_STATE.panX = 0;
    GEO_STATE.panY = 0;
    apply2DViewBox();
  } else {
    GEO_STATE.globeRotLon = -35;
    GEO_STATE.globeRotLat = 22;
    GEO_STATE.globeZoom = 1;
    renderGeo3D();
  }
  updateGeoZoomReadout();
}

function toggleGlobeSpin() {
  GEO_STATE.globeSpin = !GEO_STATE.globeSpin;
  const btn = document.getElementById('geoSpinBtn');
  if (btn) btn.textContent = GEO_STATE.globeSpin ? 'Pause Spin' : 'Spin';
}

function clamp2DPan() {
  const W = 1000, H = 500;
  const vw = W / GEO_STATE.zoom2d;
  const vh = H / GEO_STATE.zoom2d;
  GEO_STATE.panX = Math.max(0, Math.min(W - vw, GEO_STATE.panX));
  GEO_STATE.panY = Math.max(0, Math.min(H - vh, GEO_STATE.panY));
}

function apply2DViewBox() {
  const svg = document.getElementById('geoSvg');
  if (!svg) return;
  const vw = 1000 / GEO_STATE.zoom2d;
  const vh = 500 / GEO_STATE.zoom2d;
  svg.setAttribute('viewBox', `${GEO_STATE.panX.toFixed(1)} ${GEO_STATE.panY.toFixed(1)} ${vw.toFixed(1)} ${vh.toFixed(1)}`);
}

// ---- Rich Non-Overlapping Hover Tooltip ----
function showGeoTooltip(code, clientX, clientY) {
  const tt = document.getElementById('geoTooltip');
  const wrap = document.getElementById('geoCanvasWrap');
  if (!tt || !wrap || !GEO_STATE.data) return;

  const flow = (GEO_STATE.data.flows_by_country || []).find(f => f.code === code);
  const meta = (GEO_STATE.data.countries || []).find(c => c.code === code);
  const name = flow?.name || meta?.name || code;
  const continent = flow?.continent || meta?.continent || '';
  const staged = GEO_STATE.blocked.has(code);
  const pass = flow?.pass_count || 0;
  const blk = flow?.block_count || 0;
  const ports = flow?.sample_ports?.length ? flow.sample_ports.join(', ') : 'None';
  const asns = flow?.sample_asns?.length ? flow.sample_asns.join(', ') : '—';
  const ips = flow?.sample_ips?.length ? flow.sample_ips.join(', ') : '—';

  tt.innerHTML = `
    <div class="geo-tt-head">
      <div>
        <div class="geo-tt-name">${escHtml(name)} <span style="font-family:var(--mono); color:var(--muted); font-size:11px;">${escHtml(code)}</span></div>
        ${continent ? `<div style="font-size:10px; color:var(--muted);">${escHtml(continent)}</div>` : ''}
      </div>
      ${staged ? `<span class="badge" style="background:rgba(251,191,36,0.2); color:var(--amber); border:1px solid var(--amber);">STAGED</span>` : ''}
    </div>
    <div class="geo-tt-grid">
      <div class="geo-tt-stat"><div style="font-size:9.5px; color:var(--muted);">ALLOWED</div><div style="font-size:13px; font-weight:700; color:var(--emerald);">${pass}</div></div>
      <div class="geo-tt-stat"><div style="font-size:9.5px; color:var(--muted);">BLOCKED</div><div style="font-size:13px; font-weight:700; color:var(--rose);">${blk}</div></div>
    </div>
    <div class="geo-tt-row"><strong>Top Ports:</strong> ${escHtml(ports)}</div>
    <div class="geo-tt-row"><strong>ASN:</strong> ${escHtml(asns)}</div>
    <div class="geo-tt-row"><strong>Sample IPs:</strong> ${escHtml(ips)}</div>
    <div class="geo-tt-hint">${staged ? 'Click marker to unstage block' : 'Click marker to stage Geo-IP block'}</div>
  `;
  tt.classList.remove('hidden');

  const rect = wrap.getBoundingClientRect();
  const ttW = tt.offsetWidth || 250;
  const ttH = tt.offsetHeight || 160;
  let left = clientX - rect.left + 14;
  let top = clientY - rect.top - 12;
  if (left + ttW > rect.width - 10) left = clientX - rect.left - ttW - 14;
  if (top + ttH > rect.height - 10) top = rect.height - ttH - 10;
  left = Math.max(8, left);
  top = Math.max(8, top);
  tt.style.left = `${left}px`;
  tt.style.top = `${top}px`;
}

function hideGeoTooltip() {
  document.getElementById('geoTooltip')?.classList.add('hidden');
}

// ---- 2D SVG Vector World Map ----
function proj2D(lat, lon, W = 1000, H = 500) {
  const clampedLat = Math.max(GEO_LAT_MIN, Math.min(GEO_LAT_MAX, lat));
  return {
    x: ((lon + 180) / 360) * W,
    y: ((GEO_LAT_MAX - clampedLat) / (GEO_LAT_MAX - GEO_LAT_MIN)) * H,
  };
}

function build2DLandPath(poly, W = 1000, H = 500) {
  if (!poly || poly.length < 3) return '';
  let d = '';
  let prevLon = null;
  for (let i = 0; i < poly.length; i++) {
    const [lon, lat] = poly[i];
    const p = proj2D(lat, lon, W, H);
    if (i === 0 || (prevLon !== null && Math.abs(lon - prevLon) > 180)) {
      d += `M${p.x.toFixed(1)} ${p.y.toFixed(1)}`;
    } else {
      d += `L${p.x.toFixed(1)} ${p.y.toFixed(1)}`;
    }
    prevLon = lon;
  }
  return d + 'Z';
}

function bind2DInteractions() {
  const svg = document.getElementById('geoSvg');
  if (!svg || svg.dataset.bound) return;
  svg.dataset.bound = '1';

  svg.addEventListener('wheel', (ev) => {
    ev.preventDefault();
    const factor = ev.deltaY < 0 ? 1.18 : 0.84;
    const rect = svg.getBoundingClientRect();
    const rx = (ev.clientX - rect.left) / rect.width;
    const ry = (ev.clientY - rect.top) / rect.height;
    const prev = GEO_STATE.zoom2d;
    const next = Math.max(1, Math.min(5, prev * factor));
    const worldX = GEO_STATE.panX + rx * (1000 / prev);
    const worldY = GEO_STATE.panY + ry * (500 / prev);
    GEO_STATE.zoom2d = next;
    GEO_STATE.panX = worldX - rx * (1000 / next);
    GEO_STATE.panY = worldY - ry * (500 / next);
    clamp2DPan();
    apply2DViewBox();
    updateGeoZoomReadout();
  }, { passive: false });

  svg.addEventListener('mousedown', (ev) => {
    if (ev.button !== 0) return;
    GEO_STATE.panning2d = true;
    GEO_STATE.didDrag2d = false;
    GEO_STATE.panStartX = ev.clientX;
    GEO_STATE.panStartY = ev.clientY;
    GEO_STATE.panOrigX = GEO_STATE.panX;
    GEO_STATE.panOrigY = GEO_STATE.panY;
    svg.style.cursor = 'grabbing';
  });

  window.addEventListener('mousemove', (ev) => {
    if (!GEO_STATE.panning2d) return;
    const dx = ev.clientX - GEO_STATE.panStartX;
    const dy = ev.clientY - GEO_STATE.panStartY;
    if (Math.hypot(dx, dy) > 4) GEO_STATE.didDrag2d = true;
    const rect = svg.getBoundingClientRect();
    const scaleX = (1000 / GEO_STATE.zoom2d) / Math.max(1, rect.width);
    const scaleY = (500 / GEO_STATE.zoom2d) / Math.max(1, rect.height);
    GEO_STATE.panX = GEO_STATE.panOrigX - dx * scaleX;
    GEO_STATE.panY = GEO_STATE.panOrigY - dy * scaleY;
    clamp2DPan();
    apply2DViewBox();
  });

  window.addEventListener('mouseup', () => {
    if (!GEO_STATE.panning2d) return;
    GEO_STATE.panning2d = false;
    svg.style.cursor = 'grab';
  });

  svg.addEventListener('mousemove', (ev) => {
    if (GEO_STATE.panning2d) return;
    const target = ev.target.closest('[data-cc]');
    if (target) {
      showGeoTooltip(target.getAttribute('data-cc'), ev.clientX, ev.clientY);
    } else {
      hideGeoTooltip();
    }
  });
  svg.addEventListener('mouseleave', hideGeoTooltip);
  svg.addEventListener('click', (ev) => {
    if (GEO_STATE.didDrag2d) return;
    const target = ev.target.closest('[data-cc]');
    if (target) {
      toggleCountryBlock(target.getAttribute('data-cc'));
    }
  });
}

function renderGeoMap() {
  if (!GEO_STATE.data) return;
  if (GEO_STATE.mode === '2d') renderGeo2D();
  else renderGeo3D();
}

function renderGeo2D() {
  const svg = document.getElementById('geoSvg');
  if (!svg) return;
  bind2DInteractions();
  const pal = getGeoPalette();
  const W = 1000, H = 500;
  apply2DViewBox();
  updateGeoZoomReadout();

  let html = `<rect x="0" y="0" width="${W}" height="${H}" fill="${pal.ocean}"/>`;

  // Subtle graticule lines
  for (let lon = -150; lon <= 150; lon += 30) {
    const x = proj2D(0, lon, W, H).x;
    html += `<line x1="${x.toFixed(1)}" y1="0" x2="${x.toFixed(1)}" y2="${H}" stroke="${pal.graticule}" stroke-width="0.8"/>`;
  }
  for (let lat = -30; lat <= 60; lat += 30) {
    const y = proj2D(lat, 0, W, H).y;
    html += `<line x1="0" y1="${y.toFixed(1)}" x2="${W}" y2="${y.toFixed(1)}" stroke="${pal.graticule}" stroke-width="0.8"/>`;
  }

  // Natural Earth 110m vector coastlines
  const polys = typeof WORLD_LAND_POLYS !== 'undefined' ? WORLD_LAND_POLYS : [];
  let landPaths = '';
  for (let i = 0; i < polys.length; i++) {
    const d = build2DLandPath(polys[i], W, H);
    if (d) landPaths += d;
  }
  html += `<path d="${landPaths}" fill="${pal.land}" stroke="${pal.landStroke}" stroke-width="0.65" stroke-linejoin="round"/>`;

  const home = proj2D(GEO_STATE.home.lat, GEO_STATE.home.lon, W, H);
  const flows = GEO_STATE.data.flows_by_country || [];
  const flowMap = {};
  flows.forEach(f => { flowMap[f.code] = f; });
  const maxVol = Math.max(1, ...flows.map(f => f.pass_count + f.block_count));

  // Solid volume-encoded arcs (zero fake animated dashes)
  flows.forEach(f => {
    const p = proj2D(f.lat, f.lon, W, H);
    const total = f.pass_count + f.block_count;
    const volRatio = total / maxVol;
    const isStaged = GEO_STATE.blocked.has(f.code);
    const isBlockDom = f.block_count >= f.pass_count;
    const col = isBlockDom ? pal.rose : pal.emerald;
    const sw = (1.3 + Math.log2(total + 1) * 0.95).toFixed(2);
    const op = (0.42 + volRatio * 0.44).toFixed(2);
    const dist = Math.hypot(p.x - home.x, p.y - home.y);
    const mx = (p.x + home.x) / 2;
    const my = Math.min(p.y, home.y) - Math.min(105, dist * 0.22);
    const pathD = `M ${p.x.toFixed(1)} ${p.y.toFixed(1)} Q ${mx.toFixed(1)} ${my.toFixed(1)} ${home.x.toFixed(1)} ${home.y.toFixed(1)}`;
    if (isStaged) {
      html += `<path d="${pathD}" fill="none" stroke="${pal.amber}" stroke-opacity="0.45" stroke-width="${(Number(sw) + 2.4).toFixed(2)}" stroke-linecap="round"/>`;
    }
    html += `<path d="${pathD}" data-cc="${escHtml(f.code)}" fill="none" stroke="${col}" stroke-opacity="${op}" stroke-width="${sw}" stroke-linecap="round" style="cursor:pointer"/>`;
  });

  // Strict collision-free minimal ISO tags for highest-volume countries only
  const placedLabels = [{ x: home.x, y: home.y + 18, w: 72, h: 18 }];
  const canPlaceLabel = (x, y, w = 34, h = 15) => {
    for (const b of placedLabels) {
      if (Math.abs(x - b.x) < (w + b.w) / 2 + 6 && Math.abs(y - b.y) < (h + b.h) / 2 + 4) return false;
    }
    placedLabels.push({ x, y, w, h });
    return true;
  };

  // Draw inactive countries softly first, then active/staged on top
  const countries = [...(GEO_STATE.data.countries || [])].sort((a, b) => {
    const fa = flowMap[a.code];
    const fb = flowMap[b.code];
    const sa = (fa ? fa.pass_count + fa.block_count : 0) + (GEO_STATE.blocked.has(a.code) ? 50 : 0);
    const sb = (fb ? fb.pass_count + fb.block_count : 0) + (GEO_STATE.blocked.has(b.code) ? 50 : 0);
    return sa - sb;
  });

  countries.forEach(c => {
    const p = proj2D(c.lat, c.lon, W, H);
    const f = flowMap[c.code];
    const isStaged = GEO_STATE.blocked.has(c.code);
    if (!f && !isStaged) {
      // Subtle clickable dot for non-active countries
      html += `<circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="2.4" data-cc="${escHtml(c.code)}" fill="${pal.markerIdle}" fill-opacity="0.45" style="cursor:pointer"/>`;
      return;
    }
    const total = f ? (f.pass_count + f.block_count) : 0;
    const r = f ? Math.min(9.5, 4.8 + Math.log2(total + 1) * 1.45) : 4.5;
    const isBlockDom = f ? f.block_count >= f.pass_count : true;
    const fill = f ? (isBlockDom ? pal.rose : pal.emerald) : pal.amber;
    const stroke = isStaged ? pal.amber : pal.canvas;
    const showLabel = canPlaceLabel(p.x, p.y - r - 9);

    html += `<g transform="translate(${p.x.toFixed(1)},${p.y.toFixed(1)})" data-cc="${escHtml(c.code)}" style="cursor:pointer">
      ${isStaged ? `<circle r="${(r + 4.5).toFixed(1)}" fill="none" stroke="${pal.amber}" stroke-width="2" stroke-dasharray="3 2"/>` : ''}
      <circle r="${r.toFixed(1)}" fill="${fill}" stroke="${stroke}" stroke-width="${isStaged ? 1.8 : 1.2}"/>
      ${showLabel ? `<rect x="-13" y="${(-r - 16).toFixed(1)}" width="26" height="13" rx="3" fill="${pal.labelBg}" stroke="${isStaged ? pal.amber : pal.landStroke}" stroke-width="0.7"/>
      <text y="${(-r - 6.5).toFixed(1)}" text-anchor="middle" fill="${isStaged ? pal.amber : pal.text}" font-size="8.5" font-weight="700" font-family="monospace">${escHtml(c.code)}</text>` : ''}
    </g>`;
  });

  // Home Firewall Beacon
  html += `<g transform="translate(${home.x.toFixed(1)},${home.y.toFixed(1)})">
    <circle r="10" fill="${pal.cyan}" fill-opacity="0.18" stroke="${pal.cyan}" stroke-width="1.4"/>
    <circle r="4" fill="${pal.cyan}"/>
    <rect x="-28" y="12" width="56" height="14" rx="3" fill="${pal.labelBg}" stroke="${pal.cyan}" stroke-width="0.8"/>
    <text y="22" text-anchor="middle" fill="${pal.cyan}" font-size="8.5" font-weight="700" font-family="monospace">FIREWALL</text>
  </g>`;

  svg.innerHTML = html;
}

// ---- 3D Orthographic Globe on High-DPI Canvas ----
function bindGlobeInteractions() {
  const c = document.getElementById('geoGlobeCanvas');
  if (!c || c.dataset.bound) return;
  c.dataset.bound = '1';

  c.addEventListener('wheel', (ev) => {
    ev.preventDefault();
    const factor = ev.deltaY < 0 ? 1.12 : 0.89;
    GEO_STATE.globeZoom = Math.max(0.75, Math.min(2.6, GEO_STATE.globeZoom * factor));
    updateGeoZoomReadout();
    renderGeo3D();
  }, { passive: false });

  c.addEventListener('mousedown', (ev) => {
    GEO_STATE.dragging3d = true;
    GEO_STATE.didDrag3d = false;
    GEO_STATE.globeSpin = false;
    const btn = document.getElementById('geoSpinBtn');
    if (btn) btn.textContent = 'Spin';
    GEO_STATE.dragX = ev.clientX;
    GEO_STATE.dragY = ev.clientY;
    c.style.cursor = 'grabbing';
  });

  window.addEventListener('mousemove', (ev) => {
    if (!GEO_STATE.dragging3d) return;
    const dx = ev.clientX - GEO_STATE.dragX;
    const dy = ev.clientY - GEO_STATE.dragY;
    if (Math.hypot(dx, dy) > 3) GEO_STATE.didDrag3d = true;
    GEO_STATE.globeRotLon += dx * 0.42;
    GEO_STATE.globeRotLat = Math.max(-65, Math.min(65, GEO_STATE.globeRotLat + dy * 0.34));
    GEO_STATE.dragX = ev.clientX;
    GEO_STATE.dragY = ev.clientY;
    renderGeo3D();
  });

  window.addEventListener('mouseup', () => {
    if (!GEO_STATE.dragging3d) return;
    GEO_STATE.dragging3d = false;
    c.style.cursor = 'grab';
  });

  c.addEventListener('mousemove', (ev) => {
    if (GEO_STATE.dragging3d) return;
    const rect = c.getBoundingClientRect();
    const mx = ev.clientX - rect.left;
    const my = ev.clientY - rect.top;
    const hit = findGlobeHit(mx, my);
    if (hit) {
      c.style.cursor = 'pointer';
      showGeoTooltip(hit.code, ev.clientX, ev.clientY);
    } else {
      c.style.cursor = 'grab';
      hideGeoTooltip();
    }
  });
  c.addEventListener('mouseleave', hideGeoTooltip);
  c.addEventListener('click', (ev) => {
    if (GEO_STATE.didDrag3d) return;
    const rect = c.getBoundingClientRect();
    const hit = findGlobeHit(ev.clientX - rect.left, ev.clientY - rect.top);
    if (hit) toggleCountryBlock(hit.code);
  });
}

function findGlobeHit(mx, my) {
  for (let i = GEO_STATE.globeHits.length - 1; i >= 0; i--) {
    const h = GEO_STATE.globeHits[i];
    if (Math.hypot(mx - h.x, my - h.y) <= h.r + 5) return h;
  }
  return null;
}

function startGlobeLoop() {
  bindGlobeInteractions();
  stopGlobeLoop();
  const btn = document.getElementById('geoSpinBtn');
  if (btn) btn.textContent = GEO_STATE.globeSpin ? 'Pause Spin' : 'Spin';
  const tick = () => {
    if (GEO_STATE.mode !== '3d') return;
    if (GEO_STATE.globeSpin && !GEO_STATE.dragging3d) {
      GEO_STATE.globeRotLon = (GEO_STATE.globeRotLon + 0.18) % 360;
    }
    renderGeo3D();
    GEO_STATE.globeRaf = requestAnimationFrame(tick);
  };
  GEO_STATE.globeRaf = requestAnimationFrame(tick);
}

function stopGlobeLoop() {
  if (GEO_STATE.globeRaf) {
    cancelAnimationFrame(GEO_STATE.globeRaf);
    GEO_STATE.globeRaf = null;
  }
}

function proj3D(lat, lon, cx, cy, R) {
  const rad = Math.PI / 180;
  const phi = lat * rad, lam = lon * rad;
  const phi0 = GEO_STATE.globeRotLat * rad, lam0 = GEO_STATE.globeRotLon * rad;
  const x = Math.cos(phi) * Math.sin(lam - lam0);
  const y = Math.cos(phi0) * Math.sin(phi) - Math.sin(phi0) * Math.cos(phi) * Math.cos(lam - lam0);
  const z = Math.sin(phi0) * Math.sin(phi) + Math.cos(phi0) * Math.cos(phi) * Math.cos(lam - lam0);
  return { x: cx + R * x, y: cy - R * y, visible: z > 0, z };
}

function renderGeo3D() {
  const canvas = document.getElementById('geoGlobeCanvas');
  if (!canvas || !GEO_STATE.data) return;
  const pal = getGeoPalette();
  const rect = canvas.parentElement.getBoundingClientRect();
  const cssW = Math.max(380, Math.floor(rect.width));
  const cssH = Math.max(320, Math.floor(rect.height));
  const dpr = Math.min(2, window.devicePixelRatio || 1);
  if (canvas.width !== Math.floor(cssW * dpr) || canvas.height !== Math.floor(cssH * dpr)) {
    canvas.width = Math.floor(cssW * dpr);
    canvas.height = Math.floor(cssH * dpr);
  }
  const ctx = canvas.getContext('2d');
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, cssW, cssH);

  const cx = cssW / 2;
  const cy = cssH / 2;
  const R = Math.min(cssW, cssH) * 0.41 * GEO_STATE.globeZoom;

  // Clip all interior drawing cleanly to sphere boundary
  ctx.save();
  ctx.beginPath();
  ctx.arc(cx, cy, R, 0, Math.PI * 2);
  ctx.fillStyle = pal.ocean;
  ctx.fill();
  ctx.clip();

  // Graticule meridians & parallels
  ctx.strokeStyle = pal.graticule;
  ctx.lineWidth = 0.9;
  for (let lon = -180; lon < 180; lon += 30) {
    ctx.beginPath();
    let started = false;
    for (let lat = -85; lat <= 85; lat += 5) {
      const p = proj3D(lat, lon, cx, cy, R);
      if (p.visible) {
        if (!started) { ctx.moveTo(p.x, p.y); started = true; }
        else ctx.lineTo(p.x, p.y);
      } else started = false;
    }
    ctx.stroke();
  }
  for (let lat = -60; lat <= 60; lat += 30) {
    ctx.beginPath();
    let started = false;
    for (let lon = -180; lon <= 180; lon += 5) {
      const p = proj3D(lat, lon, cx, cy, R);
      if (p.visible) {
        if (!started) { ctx.moveTo(p.x, p.y); started = true; }
        else ctx.lineTo(p.x, p.y);
      } else started = false;
    }
    ctx.stroke();
  }

  // Natural Earth 110m coastlines on visible hemisphere
  const polys = typeof WORLD_LAND_POLYS !== 'undefined' ? WORLD_LAND_POLYS : [];
  ctx.fillStyle = pal.land;
  ctx.strokeStyle = pal.landStroke;
  ctx.lineWidth = 0.75;
  for (let i = 0; i < polys.length; i++) {
    const poly = polys[i];
    ctx.beginPath();
    let visibleCount = 0;
    let started = false;
    for (let j = 0; j < poly.length; j++) {
      const [lon, lat] = poly[j];
      const p = proj3D(lat, lon, cx, cy, R);
      if (p.visible) {
        visibleCount++;
        if (!started) { ctx.moveTo(p.x, p.y); started = true; }
        else ctx.lineTo(p.x, p.y);
      } else {
        started = false;
      }
    }
    if (visibleCount >= 3) {
      ctx.closePath();
      ctx.fill();
      ctx.stroke();
    }
  }
  ctx.restore();

  // Crisp sphere rim
  ctx.beginPath();
  ctx.arc(cx, cy, R, 0, Math.PI * 2);
  ctx.strokeStyle = pal.globeRim;
  ctx.lineWidth = 1.4;
  ctx.stroke();

  // Traffic arcs + interactive hit targets (clipped cleanly to sphere silhouette)
  const home = proj3D(GEO_STATE.home.lat, GEO_STATE.home.lon, cx, cy, R);
  const flows = GEO_STATE.data.flows_by_country || [];
  const maxVol = Math.max(1, ...flows.map(f => f.pass_count + f.block_count));
  GEO_STATE.globeHits = [];

  ctx.save();
  ctx.beginPath();
  ctx.arc(cx, cy, R + 1, 0, Math.PI * 2);
  ctx.clip();

  flows.forEach(f => {
    const p = proj3D(f.lat, f.lon, cx, cy, R);
    if (!p.visible && !home.visible) return;
    const total = f.pass_count + f.block_count;
    const isStaged = GEO_STATE.blocked.has(f.code);
    const isBlockDom = f.block_count >= f.pass_count;
    const col = isBlockDom ? pal.rose : pal.emerald;
    const sw = 1.2 + Math.log2(total + 1) * 0.85;
    const mx = (p.x + home.x) / 2;
    const my = (p.y + home.y) / 2 - Math.min(50, Math.hypot(p.x - home.x, p.y - home.y) * 0.22);

    if (isStaged) {
      ctx.beginPath();
      ctx.moveTo(p.x, p.y);
      ctx.quadraticCurveTo(mx, my, home.x, home.y);
      ctx.strokeStyle = pal.amber;
      ctx.globalAlpha = 0.42;
      ctx.lineWidth = sw + 2.2;
      ctx.stroke();
    }
    ctx.beginPath();
    ctx.moveTo(p.x, p.y);
    ctx.quadraticCurveTo(mx, my, home.x, home.y);
    ctx.strokeStyle = col;
    ctx.globalAlpha = 0.45 + (total / maxVol) * 0.45;
    ctx.lineWidth = sw;
    ctx.stroke();
    ctx.globalAlpha = 1;
  });
  ctx.restore();

  // Collision-free 3D country markers & labels
  const placed3D = [];
  if (home.visible) {
    placed3D.push({ x: home.x - 16, y: home.y + 14, w: 30, h: 14 });
  }
  const canPlace3D = (x, y, w = 26, h = 13) => {
    for (const b of placed3D) {
      if (Math.abs(x - b.x) < (w + b.w) / 2 + 4 && Math.abs(y - b.y) < (h + b.h) / 2 + 3) return false;
    }
    placed3D.push({ x, y, w, h });
    return true;
  };

  flows.forEach(f => {
    const p = proj3D(f.lat, f.lon, cx, cy, R);
    if (!p.visible) return;
    const total = f.pass_count + f.block_count;
    const isStaged = GEO_STATE.blocked.has(f.code);
    const isBlockDom = f.block_count >= f.pass_count;
    const col = isBlockDom ? pal.rose : pal.emerald;
    const r = Math.min(8, 4.2 + Math.log2(total + 1) * 1.1);
    if (isStaged) {
      ctx.beginPath();
      ctx.arc(p.x, p.y, r + 3.5, 0, Math.PI * 2);
      ctx.strokeStyle = pal.amber;
      ctx.lineWidth = 1.8;
      ctx.stroke();
    }
    ctx.beginPath();
    ctx.arc(p.x, p.y, r, 0, Math.PI * 2);
    ctx.fillStyle = col;
    ctx.fill();
    ctx.strokeStyle = isStaged ? pal.amber : pal.canvas;
    ctx.lineWidth = 1.2;
    ctx.stroke();

    const lx = p.x + r + 11;
    const ly = p.y;
    if (canPlace3D(lx, ly)) {
      ctx.fillStyle = isStaged ? pal.amber : pal.text;
      ctx.font = 'bold 9.5px monospace';
      ctx.fillText(f.code, p.x + r + 4, p.y + 3);
    }
    GEO_STATE.globeHits.push({ x: p.x, y: p.y, r, code: f.code });
  });

  if (home.visible) {
    ctx.beginPath();
    ctx.arc(home.x, home.y, 6, 0, Math.PI * 2);
    ctx.fillStyle = pal.cyan;
    ctx.fill();
    ctx.fillStyle = pal.cyan;
    ctx.font = 'bold 10px monospace';
    ctx.fillText('FW', home.x - 10, home.y + 16);
  }
}

// ---- Right-Hand Traffic Log Table ----
function renderGeoLogs() {
  const tbody = document.getElementById('geoLogTbody');
  const chipEl = document.getElementById('geoCountryFilterChip');
  if (chipEl) {
    if (GEO_STATE.countryFilter) {
      chipEl.classList.remove('hidden');
      chipEl.innerHTML = `<button class="btn" style="padding:2px 8px; font-size:10.5px; border-color:var(--cyan); color:var(--cyan);" onclick="clearGeoCountryFilter()" title="Clear country filter">Country: ${escHtml(GEO_STATE.countryFilter)} ×</button>`;
    } else {
      chipEl.classList.add('hidden');
      chipEl.innerHTML = '';
    }
  }
  if (!tbody || !GEO_STATE.data) return;

  const q = (document.getElementById('geoLogSearch')?.value || '').toLowerCase().trim();
  const events = (GEO_STATE.data.events || []).filter(ev => {
    if (GEO_STATE.logFilter === 'pass' && ev.action !== 'pass') return false;
    if (GEO_STATE.logFilter === 'block' && ev.action === 'pass') return false;
    if (GEO_STATE.logFilter === 'staged' && !GEO_STATE.blocked.has(ev.country_code)) return false;
    if (GEO_STATE.countryFilter && ev.country_code !== GEO_STATE.countryFilter) return false;
    if (q) {
      const hay = `${ev.src_ip} ${ev.dst_ip} ${ev.dst_port} ${ev.country_code} ${ev.country_name} ${ev.asn || ''} ${ev.rule_label} ${ev.interface}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  tbody.innerHTML = events.map(ev => {
    const staged = GEO_STATE.blocked.has(ev.country_code);
    const clickable = ev.country_code !== 'LOCAL' && ev.country_code !== 'UNKNOWN';
    const geoCell = clickable
      ? `<button class="chip" style="cursor:pointer; border-color:${staged ? 'var(--amber)' : 'var(--border)'}; color:${staged ? 'var(--amber)' : 'var(--text)'};" onclick="setGeoCountryFilter('${escJs(ev.country_code)}')" title="Filter logs by ${escHtml(ev.country_name)}">${escHtml(ev.country_code)}${staged ? ' ★' : ''}</button>`
      : `<span class="chip" style="color:var(--muted);">${escHtml(ev.country_code)}</span>`;
    return `<tr>
      <td><span class="badge b-${escHtml(ev.action)}">${escHtml(ev.action)}</span></td>
      <td>${geoCell}</td>
      <td style="font-size:11px; line-height:1.35; overflow:hidden; text-overflow:ellipsis;">
        <div>${escHtml(ev.src_ip)}</div>
        <div style="color:var(--muted);">→ ${escHtml(ev.dst_ip)}:${escHtml(ev.dst_port || '*')}</div>
      </td>
      <td style="font-family:var(--sans); color:var(--muted); font-size:11px; word-break:break-word; line-height:1.3;">${escHtml(ev.rule_label || '-')}</td>
      <td><button class="btn" style="padding:2px 7px; font-size:10.5px;" onclick="explainLogEvent('${escJs(ev.interface)}','${escJs(ev.src_ip)}','${escJs(ev.dst_ip)}','${escJs(ev.protocol)}','${escJs(ev.dst_port)}')">Trace</button></td>
    </tr>`;
  }).join('') || `<tr><td colspan="5" style="color:var(--muted); text-align:center; padding:18px;">No events match the current filter. Clear search or switch filter chips.</td></tr>`;
}

function explainLogEvent(iface, src, dst, proto, port) {
  switchTabByName('sim');
  if (zoneObj(iface)) document.getElementById('simIface').value = iface;
  document.getElementById('simSrc').value = src;
  document.getElementById('simDst').value = dst;
  document.getElementById('simProto').value = (proto === 'udp' || proto === 'icmp') ? proto : 'tcp';
  document.getElementById('simPort').value = port || '';
  runSim();
}
