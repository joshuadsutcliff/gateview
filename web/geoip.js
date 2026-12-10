// Gateview Geo-IP World Map (2D SVG) + 3D Orthographic Globe + Live Log Stream (100% Offline)

const GEO_STATE = {
  view: 'split',   // split | map | logs
  mode: '2d',      // 2d | 3d
  demo: true,
  polling: false,
  pollTimer: null,
  logFilter: 'all',
  data: null,
  blocked: new Set(),
  home: { lat: 39.7, lon: -104.9, label: 'Firewall' },
  globeRotLon: -35,
  globeRotLat: 22,
  globeSpin: true,
  globeRaf: null,
  dragging: false,
  dragX: 0,
  dragY: 0,
};

// Simplified clean continent polygon outlines [lon, lat] for 100% offline 2D & 3D rendering
const LAND_POLYS = [
  // North America
  [[-168,65],[-140,70],[-115,69],[-95,62],[-78,52],[-60,46],[-75,35],[-81,25],[-90,21],[-97,22],[-105,20],[-117,32],[-124,48],[-138,59],[-160,56],[-168,65]],
  // Greenland
  [[-45,60],[-20,70],[-25,82],[-55,81],[-60,72],[-45,60]],
  // South America
  [[-80,10],[-62,10],[-50,0],[-35,-8],[-40,-22],[-54,-34],[-68,-54],[-74,-46],[-72,-18],[-81,-4],[-80,10]],
  // Europe
  [[-10,36],[0,43],[-5,48],[5,53],[10,58],[28,70],[42,66],[58,60],[45,46],[30,41],[22,37],[12,42],[2,42],[-10,36]],
  // Africa
  [[-17,15],[-6,36],[10,37],[32,31],[43,12],[51,11],[40,-10],[32,-26],[20,-35],[12,-18],[9,4],[-8,5],[-17,15]],
  // Asia
  [[30,41],[45,46],[58,60],[75,72],[115,73],[145,70],[170,65],[160,52],[140,42],[130,34],[120,22],[105,10],[100,14],[90,22],[77,8],[67,25],[55,25],[44,13],[35,31],[30,41]],
  // Japan
  [[130,31],[136,35],[141,41],[145,44],[140,36],[130,31]],
  // Australia
  [[114,-22],[130,-12],[142,-11],[153,-28],[148,-38],[136,-35],[115,-34],[114,-22]],
];

const CONTINENTS = ['North America', 'Europe', 'Asia', 'South America', 'Africa', 'Oceania'];

async function loadGeoTraffic() {
  const res = await fetch(`/api/live/traffic?demo=${GEO_STATE.demo ? 1 : 0}`);
  if (!res.ok) return;
  GEO_STATE.data = await res.json();
  GEO_STATE.blocked = new Set(GEO_STATE.data.blocked_countries || []);
  renderGeoAll();
}

function setGeoView(view, btn) {
  GEO_STATE.view = view;
  document.querySelectorAll('#geoViewGroup .pill').forEach(p => p.classList.remove('active'));
  if (btn) btn.classList.add('active');
  document.getElementById('geoMapPane').classList.toggle('hidden', view === 'logs');
  document.getElementById('geoSplitter').classList.toggle('hidden', view !== 'split');
  document.getElementById('geoLogPane').classList.toggle('hidden', view === 'map');
  if (view !== 'logs') renderGeoMap();
}

function setGeoMode(mode, btn) {
  GEO_STATE.mode = mode;
  document.querySelectorAll('#geoModeGroup .pill').forEach(p => p.classList.remove('active'));
  if (btn) btn.classList.add('active');
  document.getElementById('geoSvg').classList.toggle('hidden', mode !== '2d');
  document.getElementById('geoGlobeCanvas').classList.toggle('hidden', mode !== '3d');
  if (mode === '3d') startGlobeLoop();
  else stopGlobeLoop();
  renderGeoMap();
}

function toggleGeoDemo(checked) {
  GEO_STATE.demo = checked;
  loadGeoTraffic();
}

function toggleGeoPoll(checked) {
  GEO_STATE.polling = checked;
  if (GEO_STATE.pollTimer) { clearInterval(GEO_STATE.pollTimer); GEO_STATE.pollTimer = null; }
  if (checked) GEO_STATE.pollTimer = setInterval(loadGeoTraffic, 5000);
}

function setGeoLogFilter(f, btn) {
  GEO_STATE.logFilter = f;
  document.querySelectorAll('#geoLogFilterGroup .pill').forEach(p => p.classList.remove('active'));
  if (btn) btn.classList.add('active');
  renderGeoLogs();
}

async function toggleCountryBlock(code) {
  if (GEO_STATE.blocked.has(code)) GEO_STATE.blocked.delete(code);
  else GEO_STATE.blocked.add(code);
  await persistGeoBlocklist();
  renderGeoAll();
}

async function toggleContinentBlock(continent) {
  const list = (GEO_STATE.data?.countries || []).filter(c => c.continent === continent).map(c => c.code);
  const allBlocked = list.length && list.every(c => GEO_STATE.blocked.has(c));
  list.forEach(c => {
    if (allBlocked) GEO_STATE.blocked.delete(c);
    else GEO_STATE.blocked.add(c);
  });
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

async function previewOrPushGeoIp(dryRun) {
  const countries = [...GEO_STATE.blocked];
  if (!countries.length) {
    alert('Select at least one country or continent on the map first.');
    return;
  }
  if (!dryRun && !confirm(`Push Gateview_GeoIP_Block (${countries.join(', ')}) to live OPNsense?`)) return;
  const res = await fetch('/api/geoip/push-opnsense', {
    method: 'POST',
    headers: csrfHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ countries, dry_run: dryRun }),
  });
  const body = await res.json();
  const box = document.getElementById('geoPushOutput');
  box.textContent = JSON.stringify(body, null, 2);
  openModal('geoPushModal');
}

function renderGeoAll() {
  renderContinentChips();
  renderGeoImpactBar();
  renderGeoMap();
  renderGeoLogs();
}

function renderContinentChips() {
  const el = document.getElementById('geoContinentBar');
  if (!el || !GEO_STATE.data) return;
  el.innerHTML = CONTINENTS.map(cont => {
    const codes = GEO_STATE.data.countries.filter(c => c.continent === cont).map(c => c.code);
    const blockedN = codes.filter(c => GEO_STATE.blocked.has(c)).length;
    const active = blockedN > 0;
    return `<button class="btn" style="padding:3px 9px; font-size:11px; ${active ? 'border-color:var(--rose); background:rgba(251,113,133,0.16); color:var(--rose);' : ''}" onclick="toggleContinentBlock('${escJs(cont)}')">
      ${escHtml(cont)}${blockedN ? ` (${blockedN}/${codes.length})` : ''}
    </button>`;
  }).join('');
}

function renderGeoImpactBar() {
  const el = document.getElementById('geoImpactBar');
  if (!el || !GEO_STATE.data) return;
  const codes = [...GEO_STATE.blocked];
  if (!codes.length) {
    el.innerHTML = `<span style="color:var(--muted);">Click any country marker or continent chip to stage a Geo-IP blocklist.</span>`;
    return;
  }
  const flows = GEO_STATE.data.flows_by_country.filter(f => GEO_STATE.blocked.has(f.code));
  const dropPass = flows.reduce((a, f) => a + f.pass_count, 0);
  const dropBlock = flows.reduce((a, f) => a + f.block_count, 0);
  el.innerHTML = `<span style="color:var(--rose); font-weight:700;">Staged Block (${codes.length}):</span> <span style="font-family:var(--mono);">${escHtml(codes.join(', '))}</span> &nbsp;•&nbsp; Would impact <b>${dropPass + dropBlock}</b> flows (${dropBlock} already blocked, <span style="color:var(--amber);">${dropPass} currently allowed</span>)`;
}

function renderGeoMap() {
  if (!GEO_STATE.data) return;
  if (GEO_STATE.mode === '2d') renderGeo2D();
  else renderGeo3D();
}

function proj2D(lat, lon, W, H) {
  return {
    x: ((lon + 180) / 360) * W,
    y: ((90 - lat) / 180) * H,
  };
}

function renderGeo2D() {
  const svg = document.getElementById('geoSvg');
  if (!svg) return;
  const W = 1000, H = 500;
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`);

  let html = '';
  // Subtle graticule lines
  for (let lon = -150; lon <= 150; lon += 30) {
    const x = proj2D(0, lon, W, H).x;
    html += `<line x1="${x}" y1="0" x2="${x}" y2="${H}" stroke="rgba(56,189,248,0.06)" stroke-width="1"/>`;
  }
  for (let lat = -60; lat <= 60; lat += 30) {
    const y = proj2D(lat, 0, W, H).y;
    html += `<line x1="0" y1="${y}" x2="${W}" y2="${y}" stroke="rgba(56,189,248,0.06)" stroke-width="1"/>`;
  }

  // Land polygons
  LAND_POLYS.forEach(poly => {
    const pts = poly.map(([lon, lat]) => {
      const p = proj2D(lat, lon, W, H);
      return `${p.x.toFixed(1)},${p.y.toFixed(1)}`;
    }).join(' ');
    html += `<polygon points="${pts}" fill="rgba(30, 41, 59, 0.55)" stroke="rgba(148, 163, 184, 0.25)" stroke-width="1"/>`;
  });

  const home = proj2D(GEO_STATE.home.lat, GEO_STATE.home.lon, W, H);
  const flowMap = {};
  (GEO_STATE.data.flows_by_country || []).forEach(f => { flowMap[f.code] = f; });

  // Traffic arcs
  (GEO_STATE.data.flows_by_country || []).forEach(f => {
    const p = proj2D(f.lat, f.lon, W, H);
    const blocked = GEO_STATE.blocked.has(f.code);
    const isBlock = blocked || f.block_count > f.pass_count;
    const col = isBlock ? '#fb7185' : '#34d399';
    const mx = (p.x + home.x) / 2;
    const my = Math.min(p.y, home.y) - Math.min(110, Math.hypot(p.x - home.x, p.y - home.y) * 0.22);
    const sw = Math.min(4, 1.4 + Math.log2(f.pass_count + f.block_count + 1));
    html += `<path d="M ${p.x.toFixed(1)} ${p.y.toFixed(1)} Q ${mx.toFixed(1)} ${my.toFixed(1)} ${home.x.toFixed(1)} ${home.y.toFixed(1)}" fill="none" stroke="${col}" stroke-opacity="0.72" stroke-width="${sw}" class="edge-flow">
      <title>${escHtml(f.name)} (${escHtml(f.code)}): ${f.pass_count} pass, ${f.block_count} block | ports: ${escHtml(f.sample_ports.join(', '))}</title>
    </path>`;
  });

  // Country interactive markers with simple bounding-box label collision culling
  const placedLabels = [{ x: home.x, y: home.y + 18, w: 68, h: 18 }];
  const canPlaceLabel = (x, y, w = 44, h = 14) => {
    for (const b of placedLabels) {
      if (Math.abs(x - b.x) < (w + b.w) / 2 && Math.abs(y - b.y) < (h + b.h) / 2) return false;
    }
    placedLabels.push({ x, y, w, h });
    return true;
  };

  (GEO_STATE.data.countries || []).forEach(c => {
    const p = proj2D(c.lat, c.lon, W, H);
    const f = flowMap[c.code];
    const isBlocked = GEO_STATE.blocked.has(c.code);
    const r = f ? Math.min(10, 5.5 + Math.log2(f.pass_count + f.block_count + 1)) : 4;
    const fill = isBlocked ? '#fb7185' : f ? (f.block_count > f.pass_count ? '#fb7185' : '#34d399') : '#475569';
    const stroke = isBlocked ? '#fff' : fill;
    const showLabel = (f || isBlocked) && canPlaceLabel(p.x, p.y - r - 8);
    html += `<g transform="translate(${p.x.toFixed(1)},${p.y.toFixed(1)})" style="cursor:pointer" onclick="toggleCountryBlock('${escJs(c.code)}')">
      ${isBlocked ? `<circle r="${r + 5}" fill="rgba(251,113,133,0.22)" stroke="#fb7185" stroke-width="1"/>` : ''}
      <circle r="${r}" fill="${fill}" stroke="${stroke}" stroke-width="${isBlocked ? 1.6 : 1}"/>
      ${showLabel ? `<text y="${-r - 5}" text-anchor="middle" fill="${isBlocked ? '#fda4af' : 'var(--text)'}" font-size="9.5" font-weight="700" font-family="monospace">${escHtml(c.code)}${f ? ' (' + (f.pass_count + f.block_count) + ')' : ''}</text>` : ''}
      <title>${escHtml(c.name)} (${escHtml(c.code)})${f ? `: ${f.pass_count} allowed, ${f.block_count} blocked` : ''}. Click to stage block.</title>
    </g>`;
  });

  // Home Firewall Beacon
  html += `<g transform="translate(${home.x.toFixed(1)},${home.y.toFixed(1)})">
    <circle r="11" fill="rgba(56,189,248,0.2)" stroke="#38bdf8" stroke-width="1.5"/>
    <circle r="4.5" fill="#38bdf8"/>
    <text y="22" text-anchor="middle" fill="#38bdf8" font-size="10" font-weight="700" font-family="monospace">FIREWALL</text>
  </g>`;

  svg.innerHTML = html;
}

// 3D Orthographic Globe on HTML5 Canvas
function bindGlobeDrag() {
  const c = document.getElementById('geoGlobeCanvas');
  if (!c || c.dataset.bound) return;
  c.dataset.bound = '1';
  c.addEventListener('mousedown', (ev) => {
    GEO_STATE.dragging = true;
    GEO_STATE.globeSpin = false;
    GEO_STATE.dragX = ev.clientX;
    GEO_STATE.dragY = ev.clientY;
  });
  window.addEventListener('mousemove', (ev) => {
    if (!GEO_STATE.dragging) return;
    GEO_STATE.globeRotLon += (ev.clientX - GEO_STATE.dragX) * 0.45;
    GEO_STATE.globeRotLat = Math.max(-65, Math.min(65, GEO_STATE.globeRotLat + (ev.clientY - GEO_STATE.dragY) * 0.35));
    GEO_STATE.dragX = ev.clientX;
    GEO_STATE.dragY = ev.clientY;
    renderGeo3D();
  });
  window.addEventListener('mouseup', () => { GEO_STATE.dragging = false; });
}

function startGlobeLoop() {
  bindGlobeDrag();
  stopGlobeLoop();
  const tick = () => {
    if (GEO_STATE.mode !== '3d') return;
    if (GEO_STATE.globeSpin && !GEO_STATE.dragging) {
      GEO_STATE.globeRotLon = (GEO_STATE.globeRotLon + 0.22) % 360;
    }
    renderGeo3D();
    GEO_STATE.globeRaf = requestAnimationFrame(tick);
  };
  GEO_STATE.globeRaf = requestAnimationFrame(tick);
}

function stopGlobeLoop() {
  if (GEO_STATE.globeRaf) { cancelAnimationFrame(GEO_STATE.globeRaf); GEO_STATE.globeRaf = null; }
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
  const rect = canvas.parentElement.getBoundingClientRect();
  const W = Math.max(400, Math.floor(rect.width));
  const H = Math.max(360, Math.floor(rect.height));
  if (canvas.width !== W || canvas.height !== H) { canvas.width = W; canvas.height = H; }
  const ctx = canvas.getContext('2d');
  ctx.clearRect(0, 0, W, H);

  const cx = W / 2, cy = H / 2, R = Math.min(W, H) * 0.42;

  // Globe sphere
  ctx.beginPath();
  ctx.arc(cx, cy, R, 0, Math.PI * 2);
  ctx.fillStyle = '#0a1120';
  ctx.fill();
  ctx.strokeStyle = 'rgba(56, 189, 248, 0.35)';
  ctx.lineWidth = 1.6;
  ctx.stroke();

  // Graticule meridians & parallels
  ctx.strokeStyle = 'rgba(56, 189, 248, 0.08)';
  ctx.lineWidth = 1;
  for (let lon = -180; lon < 180; lon += 30) {
    ctx.beginPath();
    let started = false;
    for (let lat = -85; lat <= 85; lat += 5) {
      const p = proj3D(lat, lon, cx, cy, R);
      if (p.visible) { if (!started) { ctx.moveTo(p.x, p.y); started = true; } else ctx.lineTo(p.x, p.y); }
      else started = false;
    }
    ctx.stroke();
  }
  for (let lat = -60; lat <= 60; lat += 30) {
    ctx.beginPath();
    let started = false;
    for (let lon = -180; lon <= 180; lon += 5) {
      const p = proj3D(lat, lon, cx, cy, R);
      if (p.visible) { if (!started) { ctx.moveTo(p.x, p.y); started = true; } else ctx.lineTo(p.x, p.y); }
      else started = false;
    }
    ctx.stroke();
  }

  // Land polygons on visible hemisphere
  ctx.fillStyle = 'rgba(30, 41, 59, 0.72)';
  ctx.strokeStyle = 'rgba(148, 163, 184, 0.32)';
  ctx.lineWidth = 1;
  LAND_POLYS.forEach(poly => {
    ctx.beginPath();
    let started = false;
    poly.forEach(([lon, lat]) => {
      const p = proj3D(lat, lon, cx, cy, R);
      if (p.visible) { if (!started) { ctx.moveTo(p.x, p.y); started = true; } else ctx.lineTo(p.x, p.y); }
    });
    if (started) { ctx.closePath(); ctx.fill(); ctx.stroke(); }
  });

  // Arcs from active countries to home beacon
  const home = proj3D(GEO_STATE.home.lat, GEO_STATE.home.lon, cx, cy, R);
  (GEO_STATE.data.flows_by_country || []).forEach(f => {
    const p = proj3D(f.lat, f.lon, cx, cy, R);
    if (!p.visible && !home.visible) return;
    const isBlock = GEO_STATE.blocked.has(f.code) || f.block_count > f.pass_count;
    ctx.beginPath();
    ctx.moveTo(p.x, p.y);
    const mx = (p.x + home.x) / 2, my = (p.y + home.y) / 2 - 42;
    ctx.quadraticCurveTo(mx, my, home.x, home.y);
    ctx.strokeStyle = isBlock ? 'rgba(251, 113, 133, 0.8)' : 'rgba(52, 211, 153, 0.8)';
    ctx.lineWidth = 2;
    ctx.stroke();

    if (p.visible) {
      ctx.beginPath();
      ctx.arc(p.x, p.y, 5, 0, Math.PI * 2);
      ctx.fillStyle = isBlock ? '#fb7185' : '#34d399';
      ctx.fill();
      ctx.fillStyle = '#e2e8f0';
      ctx.font = 'bold 10px monospace';
      ctx.fillText(f.code, p.x + 7, p.y + 3);
    }
  });

  if (home.visible) {
    ctx.beginPath();
    ctx.arc(home.x, home.y, 7, 0, Math.PI * 2);
    ctx.fillStyle = '#38bdf8';
    ctx.fill();
    ctx.fillStyle = '#38bdf8';
    ctx.font = 'bold 10.5px monospace';
    ctx.fillText('FW', home.x + 9, home.y + 3);
  }
}

function renderGeoLogs() {
  const tbody = document.getElementById('geoLogTbody');
  if (!tbody || !GEO_STATE.data) return;
  const q = (document.getElementById('geoLogSearch')?.value || '').toLowerCase();
  const events = (GEO_STATE.data.events || []).filter(ev => {
    if (GEO_STATE.logFilter === 'pass' && ev.action !== 'pass') return false;
    if (GEO_STATE.logFilter === 'block' && ev.action === 'pass') return false;
    if (q) {
      const hay = `${ev.src_ip} ${ev.dst_ip} ${ev.dst_port} ${ev.country_code} ${ev.country_name} ${ev.rule_label} ${ev.interface}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  tbody.innerHTML = events.map(ev => {
    const blockedBadge = GEO_STATE.blocked.has(ev.country_code) ? ' <span class="chip" style="color:var(--rose);">BLK</span>' : '';
    return `<tr>
      <td><span class="badge b-${escHtml(ev.action)}">${escHtml(ev.action)}</span></td>
      <td>${escHtml(ev.country_code)}${blockedBadge}</td>
      <td style="font-size:11px; line-height:1.35;"><div>${escHtml(ev.src_ip)}</div><div style="color:var(--muted);">→ ${escHtml(ev.dst_ip)}:${escHtml(ev.dst_port || '*')}</div></td>
      <td style="font-family:var(--sans); color:var(--muted); font-size:11.5px; word-break:break-word;">${escHtml(ev.rule_label || '-')}</td>
      <td><button class="btn" style="padding:2px 7px; font-size:10.5px;" onclick="explainLogEvent('${escJs(ev.interface)}','${escJs(ev.src_ip)}','${escJs(ev.dst_ip)}','${escJs(ev.protocol)}','${escJs(ev.dst_port)}')">Trace</button></td>
    </tr>`;
  }).join('') || `<tr><td colspan="5" style="color:var(--muted); text-align:center; padding:18px;">No events match the filter. Clear search or switch action filter to All.</td></tr>`;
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
